#![forbid(unsafe_code)]

//! Pure-Rust Crypto-ISA mathematical primitives and `icicle-vm` SLEIGH `CALLOTHER`
//! (`PcodeOp`) handlers for hardware cryptographic instructions.
//!
//! Covers:
//! - x86 / x86-64 AES-NI & VAES (`aesenc`, `aesenclast`, `aesdec`, `aesdeclast`, `aesimc`,
//!   `aeskeygenassist`, `vaesenc_vaes`, `vaesenclast_vaes`, `vaesdec_vaes`, `vaesdeclast_vaes`)
//! - x86 / x86-64 carry-less multiply (`pclmulqdq`, `vpclmulqdq_vpclmulqdq`)
//! - x86 / x86-64 SSE4.2 CRC32C (`crc32` 8/16/32/64-bit Castagnoli)
//! - x86 / x86-64 SHA-NI (`sha256rnds2_sha`, `sha256msg1_sha`, `sha256msg2_sha`)
//! - x86 / x86-64 SSE2/SSSE3/SSE4.1 integer SIMD (`psllw`, `psraw`, `pshufb`,
//!   `pmovzx{bw,bd,bq,wd,wq,dq}`, `pmovsx{bw,bd,bq,wd,wq,dq}`, `pmulld`, `pmuldq`,
//!   `pmulhw`, `pmulhuw`, `packsswb`, `packssdw`, `packusdw`, `pblendw`, `pblendvb`)
//! - AArch64-only Crypto AES (`NEON_aese`, `NEON_aesd`, `NEON_aesmc`, `NEON_aesimc`)
//! - AArch64-only Polynomial multiply (`NEON_pmull`, `NEON_pmull2`)
//! - AArch64-only CRC32 & CRC32C (`crc32b`, `crc32h`, `crc32w`, `crc32x`)
//! - AArch64-only SHA-256 (`NEON_sha256h`, `NEON_sha256h2`, `NEON_sha256su0`, `NEON_sha256su1`)
//!
//! Note: the ARM crypto userop handlers are AArch64-only; AArch32 uses different SLEIGH userop
//! names and cleanly reports unsupported.
//!
//! All core mathematical transforms are exposed as pure functional Rust helpers so symbolic
//! lifters and solvers can reuse the exact same semantics as `icicle-vm` execution.

use icicle_vm::Vm;
use icicle_vm::cpu::exec::helpers::PcodeOpHelper;
use icicle_vm::cpu::{Cpu, ExceptionCode, ValueSource};
use pcode::{Value, VarNode};

/// Reflected IEEE 802.3 CRC-32 polynomial (`0x04C1_1DB7` bit-reversed).
pub const CRC32_IEEE_POLY_REFLECTED: u32 = 0xEDB8_8320;

/// Reflected Castagnoli CRC-32C polynomial (`0x1EDC_6F41` bit-reversed).
pub const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

// ---------------------------------------------------------------------------
// FIPS-197 AES primitives (GF(2^8) mod x^8 + x^4 + x^3 + x + 1)
// ---------------------------------------------------------------------------

/// Standard FIPS-197 AES forward S-box.
#[rustfmt::skip]
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// Standard FIPS-197 AES inverse S-box.
#[rustfmt::skip]
const INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

#[inline]
const fn xtime(a: u8) -> u8 {
    let shifted = a << 1;
    if (a & 0x80) != 0 {
        shifted ^ 0x1b
    } else {
        shifted
    }
}

#[inline]
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        a = xtime(a);
        b >>= 1;
        i += 1;
    }
    res
}

#[inline]
const fn xor16(a: [u8; 16], b: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = a[i] ^ b[i];
        i += 1;
    }
    out
}

#[inline]
const fn sub_bytes(s: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = SBOX[s[i] as usize];
        i += 1;
    }
    out
}

#[inline]
const fn inv_sub_bytes(s: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = INV_SBOX[s[i] as usize];
        i += 1;
    }
    out
}

/// FIPS-197 ShiftRows on column-major 4x4 state `s[col * 4 + row]`.
#[inline]
const fn shift_rows(s: [u8; 16]) -> [u8; 16] {
    [
        s[0], s[5], s[10], s[15], // col 0
        s[4], s[9], s[14], s[3], // col 1
        s[8], s[13], s[2], s[7], // col 2
        s[12], s[1], s[6], s[11], // col 3
    ]
}

/// FIPS-197 InvShiftRows on column-major 4x4 state `s[col * 4 + row]`.
#[inline]
const fn inv_shift_rows(s: [u8; 16]) -> [u8; 16] {
    [
        s[0], s[13], s[10], s[7], // col 0
        s[4], s[1], s[14], s[11], // col 1
        s[8], s[5], s[2], s[15], // col 2
        s[12], s[9], s[6], s[3], // col 3
    ]
}

/// FIPS-197 MixColumns on column-major 4x4 state.
#[inline]
const fn mix_columns(s: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut c = 0;
    while c < 4 {
        let i = c * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        out[i] = gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3;
        out[i + 1] = a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3;
        out[i + 2] = a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3);
        out[i + 3] = gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2);
        c += 1;
    }
    out
}

/// FIPS-197 InvMixColumns on column-major 4x4 state.
#[inline]
const fn inv_mix_columns(s: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut c = 0;
    while c < 4 {
        let i = c * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        out[i] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
        out[i + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
        out[i + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
        out[i + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14);
        c += 1;
    }
    out
}

/// x86 AES-NI `AESENC`: `MixColumns(SubBytes(ShiftRows(state))) ^ round_key`.
pub const fn aesenc(state: [u8; 16], round_key: [u8; 16]) -> [u8; 16] {
    xor16(mix_columns(sub_bytes(shift_rows(state))), round_key)
}

/// x86 AES-NI `AESENCLAST`: `SubBytes(ShiftRows(state)) ^ round_key`.
pub const fn aesenclast(state: [u8; 16], round_key: [u8; 16]) -> [u8; 16] {
    xor16(sub_bytes(shift_rows(state)), round_key)
}

/// x86 AES-NI `AESDEC`: `InvMixColumns(InvSubBytes(InvShiftRows(state))) ^ round_key`.
pub const fn aesdec(state: [u8; 16], round_key: [u8; 16]) -> [u8; 16] {
    xor16(
        inv_mix_columns(inv_sub_bytes(inv_shift_rows(state))),
        round_key,
    )
}

/// x86 AES-NI `AESDECLAST`: `InvSubBytes(InvShiftRows(state)) ^ round_key`.
pub const fn aesdeclast(state: [u8; 16], round_key: [u8; 16]) -> [u8; 16] {
    xor16(inv_sub_bytes(inv_shift_rows(state)), round_key)
}

/// x86 AES-NI `AESIMC`: `InvMixColumns(src)`.
pub const fn aesimc(src: [u8; 16]) -> [u8; 16] {
    inv_mix_columns(src)
}

#[inline]
const fn sub_word(w: [u8; 4]) -> [u8; 4] {
    [
        SBOX[w[0] as usize],
        SBOX[w[1] as usize],
        SBOX[w[2] as usize],
        SBOX[w[3] as usize],
    ]
}

#[inline]
const fn rot_word(w: [u8; 4]) -> [u8; 4] {
    [w[1], w[2], w[3], w[0]]
}

/// x86 AES-NI `AESKEYGENASSIST`: assists AES key expansion using `X1 = src[4..8]`,
/// `X3 = src[12..16]`, and 8-bit round constant `rcon`.
pub const fn aeskeygenassist(src: [u8; 16], rcon: u8) -> [u8; 16] {
    let x1 = [src[4], src[5], src[6], src[7]];
    let x3 = [src[12], src[13], src[14], src[15]];
    let sx1 = sub_word(x1);
    let rx1 = rot_word(sx1);
    let sx3 = sub_word(x3);
    let rx3 = rot_word(sx3);
    [
        sx1[0],
        sx1[1],
        sx1[2],
        sx1[3],
        rx1[0] ^ rcon,
        rx1[1],
        rx1[2],
        rx1[3],
        sx3[0],
        sx3[1],
        sx3[2],
        sx3[3],
        rx3[0] ^ rcon,
        rx3[1],
        rx3[2],
        rx3[3],
    ]
}

/// ARMv8 Crypto `AESE`: `SubBytes(ShiftRows(state ^ round_key))` (AddRoundKey-first, no MixColumns).
pub const fn arm_aese(state: [u8; 16], round_key: [u8; 16]) -> [u8; 16] {
    sub_bytes(shift_rows(xor16(state, round_key)))
}

/// ARMv8 Crypto `AESD`: `InvSubBytes(InvShiftRows(state ^ round_key))` (AddRoundKey-first, no InvMixColumns).
pub const fn arm_aesd(state: [u8; 16], round_key: [u8; 16]) -> [u8; 16] {
    inv_sub_bytes(inv_shift_rows(xor16(state, round_key)))
}

/// ARMv8 Crypto `AESMC`: `MixColumns(state)`.
pub const fn arm_aesmc(state: [u8; 16]) -> [u8; 16] {
    mix_columns(state)
}

/// ARMv8 Crypto `AESIMC`: `InvMixColumns(state)`.
pub const fn arm_aesimc(state: [u8; 16]) -> [u8; 16] {
    inv_mix_columns(state)
}

// ---------------------------------------------------------------------------
// Carry-less polynomial multiplication over GF(2)[x]
// ---------------------------------------------------------------------------

/// 64x64 -> 128-bit carry-less multiplication over GF(2)[x].
pub const fn clmul64(a: u64, b: u64) -> u128 {
    let mut res = 0u128;
    let a128 = a as u128;
    let mut i = 0u32;
    while i < 64 {
        if ((b >> i) & 1) != 0 {
            res ^= a128 << i;
        }
        i += 1;
    }
    res
}

/// 8x8 -> 16-bit carry-less multiplication over GF(2)[x].
pub const fn clmul8(a: u8, b: u8) -> u16 {
    let mut res = 0u16;
    let a16 = a as u16;
    let mut i = 0u32;
    while i < 8 {
        if ((b >> i) & 1) != 0 {
            res ^= a16 << i;
        }
        i += 1;
    }
    res
}

/// x86 `PCLMULQDQ`: carry-less 64x64 -> 128-bit multiply selecting the low/high 64-bit
/// lane of `a` via `imm8 & 0x01` and of `b` via `imm8 & 0x10`.
pub const fn pclmulqdq(a: u128, b: u128, imm8: u8) -> u128 {
    let x = if (imm8 & 0x01) == 0 {
        a as u64
    } else {
        (a >> 64) as u64
    };
    let y = if (imm8 & 0x10) == 0 {
        b as u64
    } else {
        (b >> 64) as u64
    };
    clmul64(x, y)
}

/// ARMv8 `PMULL Vd.1Q, Vn.1D, Vm.1D`: 64x64 -> 128-bit carry-less multiply.
pub const fn arm_pmull(a: u64, b: u64) -> u128 {
    clmul64(a, b)
}

/// ARMv8 `PMULL Vd.8H, Vn.8B, Vm.8B`: 8 lanes of 8x8 -> 16-bit carry-less multiply.
pub const fn arm_pmull_8b(a: u64, b: u64) -> u128 {
    let ab = a.to_le_bytes();
    let bb = b.to_le_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        let p = clmul8(ab[i], bb[i]).to_le_bytes();
        out[2 * i] = p[0];
        out[2 * i + 1] = p[1];
        i += 1;
    }
    u128::from_le_bytes(out)
}

/// ARMv8 `PMULL2 Vd.1Q, Vn.2D, Vm.2D`: upper 64-bit lane 64x64 -> 128-bit carry-less multiply.
pub const fn arm_pmull2(a: u128, b: u128) -> u128 {
    clmul64((a >> 64) as u64, (b >> 64) as u64)
}

/// ARMv8 `PMULL2 Vd.8H, Vn.16B, Vm.16B`: upper 8 bytes, 8 lanes of 8x8 -> 16-bit carry-less multiply.
pub const fn arm_pmull2_16b(a: u128, b: u128) -> u128 {
    arm_pmull_8b((a >> 64) as u64, (b >> 64) as u64)
}

// ---------------------------------------------------------------------------
// CRC32 (IEEE 802.3) and CRC32C (Castagnoli)
// ---------------------------------------------------------------------------

#[inline]
const fn crc32_step_byte(mut crc: u32, byte: u8, poly_reflected: u32) -> u32 {
    crc ^= byte as u32;
    let mut bit = 0;
    while bit < 8 {
        if (crc & 1) != 0 {
            crc = (crc >> 1) ^ poly_reflected;
        } else {
            crc >>= 1;
        }
        bit += 1;
    }
    crc
}

/// Fold `bytes` into `crc` using reflected (LSB-first) polynomial `poly_reflected`.
pub fn crc32_with_poly_bytes(mut crc: u32, bytes: &[u8], poly_reflected: u32) -> u32 {
    for &b in bytes {
        crc = crc32_step_byte(crc, b, poly_reflected);
    }
    crc
}

/// x86 SSE4.2 `CRC32 r32/r64, r/m8` (Castagnoli).
pub const fn crc32_u8(crc: u32, v: u8) -> u32 {
    crc32_step_byte(crc, v, CRC32C_POLY_REFLECTED)
}

/// x86 SSE4.2 `CRC32 r32, r/m16` (Castagnoli, little-endian byte order).
pub const fn crc32_u16(mut crc: u32, v: u16) -> u32 {
    let bytes = v.to_le_bytes();
    crc = crc32_step_byte(crc, bytes[0], CRC32C_POLY_REFLECTED);
    crc32_step_byte(crc, bytes[1], CRC32C_POLY_REFLECTED)
}

/// x86 SSE4.2 `CRC32 r32, r/m32` (Castagnoli, little-endian byte order).
pub const fn crc32_u32(mut crc: u32, v: u32) -> u32 {
    let bytes = v.to_le_bytes();
    let mut i = 0;
    while i < 4 {
        crc = crc32_step_byte(crc, bytes[i], CRC32C_POLY_REFLECTED);
        i += 1;
    }
    crc
}

/// x86 SSE4.2 `CRC32 r64, r/m64` (Castagnoli, little-endian byte order).
pub const fn crc32_u64(mut crc: u32, v: u64) -> u32 {
    let bytes = v.to_le_bytes();
    let mut i = 0;
    while i < 8 {
        crc = crc32_step_byte(crc, bytes[i], CRC32C_POLY_REFLECTED);
        i += 1;
    }
    crc
}

/// ARMv8 `CRC32B` (IEEE 802.3).
pub const fn arm_crc32b(crc: u32, v: u8) -> u32 {
    crc32_step_byte(crc, v, CRC32_IEEE_POLY_REFLECTED)
}

/// ARMv8 `CRC32H` (IEEE 802.3).
pub const fn arm_crc32h(mut crc: u32, v: u16) -> u32 {
    let bytes = v.to_le_bytes();
    crc = crc32_step_byte(crc, bytes[0], CRC32_IEEE_POLY_REFLECTED);
    crc32_step_byte(crc, bytes[1], CRC32_IEEE_POLY_REFLECTED)
}

/// ARMv8 `CRC32W` (IEEE 802.3).
pub const fn arm_crc32w(mut crc: u32, v: u32) -> u32 {
    let bytes = v.to_le_bytes();
    let mut i = 0;
    while i < 4 {
        crc = crc32_step_byte(crc, bytes[i], CRC32_IEEE_POLY_REFLECTED);
        i += 1;
    }
    crc
}

/// ARMv8 `CRC32X` (IEEE 802.3).
pub const fn arm_crc32x(mut crc: u32, v: u64) -> u32 {
    let bytes = v.to_le_bytes();
    let mut i = 0;
    while i < 8 {
        crc = crc32_step_byte(crc, bytes[i], CRC32_IEEE_POLY_REFLECTED);
        i += 1;
    }
    crc
}

/// ARMv8 `CRC32CB` (Castagnoli).
pub const fn arm_crc32cb(crc: u32, v: u8) -> u32 {
    crc32_u8(crc, v)
}

/// ARMv8 `CRC32CH` (Castagnoli).
pub const fn arm_crc32ch(crc: u32, v: u16) -> u32 {
    crc32_u16(crc, v)
}

/// ARMv8 `CRC32CW` (Castagnoli).
pub const fn arm_crc32cw(crc: u32, v: u32) -> u32 {
    crc32_u32(crc, v)
}

/// ARMv8 `CRC32CX` (Castagnoli).
pub const fn arm_crc32cx(crc: u32, v: u64) -> u32 {
    crc32_u64(crc, v)
}

// ---------------------------------------------------------------------------
// SHA-256 (x86 SHA-NI & ARMv8 Crypto)
// ---------------------------------------------------------------------------

#[inline]
const fn sha256_ch(e: u32, f: u32, g: u32) -> u32 {
    (e & f) ^ (!e & g)
}

#[inline]
const fn sha256_maj(a: u32, b: u32, c: u32) -> u32 {
    (a & b) ^ (a & c) ^ (b & c)
}

#[inline]
const fn sha256_big_sigma0(a: u32) -> u32 {
    a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)
}

#[inline]
const fn sha256_big_sigma1(e: u32) -> u32 {
    e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25)
}

#[inline]
const fn sha256_small_sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

#[inline]
const fn sha256_small_sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

/// x86 SHA-NI `SHA256RNDS2`: performs two SHA-256 rounds.
///
/// Lane ordering matches Intel SDM (`[dword0, dword1, dword2, dword3]`):
/// - `src1` = `[H0, G0, D0, C0]`
/// - `src2` = `[F0, E0, B0, A0]`
/// - `wk` = `[WK0, WK1, _, _]` (implicit `XMM0`)
/// - returns `[F2, E2, B2, A2]`
pub const fn sha256rnds2(src1: [u32; 4], src2: [u32; 4], wk: [u32; 4]) -> [u32; 4] {
    let a0 = src2[3];
    let b0 = src2[2];
    let c0 = src1[3];
    let d0 = src1[2];
    let e0 = src2[1];
    let f0 = src2[0];
    let g0 = src1[1];
    let h0 = src1[0];

    let t1_0 = sha256_ch(e0, f0, g0)
        .wrapping_add(sha256_big_sigma1(e0))
        .wrapping_add(wk[0])
        .wrapping_add(h0);
    let a1 = t1_0
        .wrapping_add(sha256_maj(a0, b0, c0))
        .wrapping_add(sha256_big_sigma0(a0));
    let b1 = a0;
    let c1 = b0;
    let d1 = c0;
    let e1 = t1_0.wrapping_add(d0);
    let f1 = e0;
    let g1 = f0;
    let h1 = g0;

    let t1_1 = sha256_ch(e1, f1, g1)
        .wrapping_add(sha256_big_sigma1(e1))
        .wrapping_add(wk[1])
        .wrapping_add(h1);
    let a2 = t1_1
        .wrapping_add(sha256_maj(a1, b1, c1))
        .wrapping_add(sha256_big_sigma0(a1));
    let b2 = a1;
    let e2 = t1_1.wrapping_add(d1);
    let f2 = e1;

    [f2, e2, b2, a2]
}

/// x86 SHA-NI `SHA256MSG1`: intermediate message schedule calculation over 4 words.
pub const fn sha256msg1(src1: [u32; 4], src2: [u32; 4]) -> [u32; 4] {
    [
        src1[0].wrapping_add(sha256_small_sigma0(src1[1])),
        src1[1].wrapping_add(sha256_small_sigma0(src1[2])),
        src1[2].wrapping_add(sha256_small_sigma0(src1[3])),
        src1[3].wrapping_add(sha256_small_sigma0(src2[0])),
    ]
}

/// x86 SHA-NI `SHA256MSG2`: final message schedule calculation over 4 words.
pub const fn sha256msg2(src1: [u32; 4], src2: [u32; 4]) -> [u32; 4] {
    let w16 = src1[0].wrapping_add(sha256_small_sigma1(src2[2]));
    let w17 = src1[1].wrapping_add(sha256_small_sigma1(src2[3]));
    let w18 = src1[2].wrapping_add(sha256_small_sigma1(w16));
    let w19 = src1[3].wrapping_add(sha256_small_sigma1(w17));
    [w16, w17, w18, w19]
}

#[inline]
const fn arm_sha256_4rounds(
    mut x: [u32; 4],
    mut y: [u32; 4],
    wk: [u32; 4],
) -> ([u32; 4], [u32; 4]) {
    let mut i = 0;
    while i < 4 {
        let t1 = y[3]
            .wrapping_add(sha256_big_sigma1(y[0]))
            .wrapping_add(sha256_ch(y[0], y[1], y[2]))
            .wrapping_add(wk[i]);
        let t2 = sha256_big_sigma0(x[0]).wrapping_add(sha256_maj(x[0], x[1], x[2]));
        let new_a = t1.wrapping_add(t2);
        let new_e = x[3].wrapping_add(t1);
        x = [new_a, x[0], x[1], x[2]];
        y = [new_e, y[0], y[1], y[2]];
        i += 1;
    }
    (x, y)
}

/// ARMv8 `SHA256H`: four SHA-256 rounds updating `hash_abcd = [a, b, c, d]`.
pub const fn arm_sha256h(hash_abcd: [u32; 4], hash_efgh: [u32; 4], wk: [u32; 4]) -> [u32; 4] {
    arm_sha256_4rounds(hash_abcd, hash_efgh, wk).0
}

/// ARMv8 `SHA256H2`: four SHA-256 rounds updating `hash_efgh = [e, f, g, h]`
/// (note operand order: `hash_efgh` first, `hash_abcd` second, matching `SHA256H2 Qd, Qn, Vm.4S`).
pub const fn arm_sha256h2(hash_efgh: [u32; 4], hash_abcd: [u32; 4], wk: [u32; 4]) -> [u32; 4] {
    arm_sha256_4rounds(hash_abcd, hash_efgh, wk).1
}

/// ARMv8 `SHA256SU0`: first half of SHA-256 message schedule update.
pub const fn arm_sha256su0(w0_3: [u32; 4], w4_7: [u32; 4]) -> [u32; 4] {
    sha256msg1(w0_3, w4_7)
}

/// ARMv8 `SHA256SU1`: second half of SHA-256 message schedule update.
pub const fn arm_sha256su1(tw0_3: [u32; 4], w8_11: [u32; 4], w12_15: [u32; 4]) -> [u32; 4] {
    let t0 = [w8_11[1], w8_11[2], w8_11[3], w12_15[0]];
    let t1 = [
        tw0_3[0].wrapping_add(t0[0]),
        tw0_3[1].wrapping_add(t0[1]),
        tw0_3[2].wrapping_add(t0[2]),
        tw0_3[3].wrapping_add(t0[3]),
    ];
    sha256msg2(t1, w12_15)
}

// ---------------------------------------------------------------------------
// x86 SSE2 / SSSE3 / SSE4.1 integer SIMD primitives
// ---------------------------------------------------------------------------

/// x86 MMX `PSLLW`: 4 packed 16-bit logical left shifts; count >= 16 yields 0.
pub const fn x86_psllw_64(src: u64, count: u64) -> u64 {
    if count >= 16 {
        return 0;
    }
    let sh = count as u32;
    let b = src.to_le_bytes();
    let mut out = [0u8; 8];
    let mut i = 0;
    while i < 4 {
        let w = u16::from_le_bytes([b[2 * i], b[2 * i + 1]]) << sh;
        let wb = w.to_le_bytes();
        out[2 * i] = wb[0];
        out[2 * i + 1] = wb[1];
        i += 1;
    }
    u64::from_le_bytes(out)
}

/// x86 SSE2 `PSLLW`: 8 packed 16-bit logical left shifts; count >= 16 yields 0.
pub const fn x86_psllw_128(src: u128, count: u64) -> u128 {
    if count >= 16 {
        return 0;
    }
    let sh = count as u32;
    let b = src.to_le_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        let w = u16::from_le_bytes([b[2 * i], b[2 * i + 1]]) << sh;
        let wb = w.to_le_bytes();
        out[2 * i] = wb[0];
        out[2 * i + 1] = wb[1];
        i += 1;
    }
    u128::from_le_bytes(out)
}

/// x86 MMX `PSRAW`: 4 packed 16-bit arithmetic right shifts; count >= 15 saturates to sign fill.
pub const fn x86_psraw_64(src: u64, count: u64) -> u64 {
    let sh = if count > 15 { 15 } else { count as u32 };
    let b = src.to_le_bytes();
    let mut out = [0u8; 8];
    let mut i = 0;
    while i < 4 {
        let w = ((u16::from_le_bytes([b[2 * i], b[2 * i + 1]]) as i16) >> sh) as u16;
        let wb = w.to_le_bytes();
        out[2 * i] = wb[0];
        out[2 * i + 1] = wb[1];
        i += 1;
    }
    u64::from_le_bytes(out)
}

/// x86 SSE2 `PSRAW`: 8 packed 16-bit arithmetic right shifts; count >= 15 saturates to sign fill.
pub const fn x86_psraw_128(src: u128, count: u64) -> u128 {
    let sh = if count > 15 { 15 } else { count as u32 };
    let b = src.to_le_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        let w = ((u16::from_le_bytes([b[2 * i], b[2 * i + 1]]) as i16) >> sh) as u16;
        let wb = w.to_le_bytes();
        out[2 * i] = wb[0];
        out[2 * i + 1] = wb[1];
        i += 1;
    }
    u128::from_le_bytes(out)
}

/// x86 SSSE3 MMX `PSHUFB`: 8-byte shuffle (`ctrl & 7`, bit 7 set -> 0).
pub const fn x86_pshufb_64(src: [u8; 8], ctrl: [u8; 8]) -> [u8; 8] {
    let mut out = [0u8; 8];
    let mut i = 0;
    while i < 8 {
        let c = ctrl[i];
        out[i] = if (c & 0x80) != 0 {
            0
        } else {
            src[(c & 0x07) as usize]
        };
        i += 1;
    }
    out
}

/// x86 SSSE3 XMM `PSHUFB`: 16-byte shuffle (`ctrl & 15`, bit 7 set -> 0).
pub const fn x86_pshufb_128(src: [u8; 16], ctrl: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        let c = ctrl[i];
        out[i] = if (c & 0x80) != 0 {
            0
        } else {
            src[(c & 0x0f) as usize]
        };
        i += 1;
    }
    out
}

/// x86 SSE4.1 `PMOVZXBW`: zero-extend 8 packed 8-bit lanes to 16-bit lanes.
pub const fn x86_pmovzxbw(src_lo64: u64) -> u128 {
    let b = src_lo64.to_le_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        out[2 * i] = b[i];
        out[2 * i + 1] = 0;
        i += 1;
    }
    u128::from_le_bytes(out)
}

/// x86 SSE4.1 `PMOVZXBD`: zero-extend 4 packed 8-bit lanes to 32-bit lanes.
pub const fn x86_pmovzxbd(src_lo32: u32) -> u128 {
    let b = src_lo32.to_le_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 4 {
        out[4 * i] = b[i];
        i += 1;
    }
    u128::from_le_bytes(out)
}

/// x86 SSE4.1 `PMOVZXBQ`: zero-extend 2 packed 8-bit lanes to 64-bit lanes.
pub const fn x86_pmovzxbq(src_lo16: u16) -> u128 {
    let b = src_lo16.to_le_bytes();
    let mut out = [0u8; 16];
    out[0] = b[0];
    out[8] = b[1];
    u128::from_le_bytes(out)
}

/// x86 SSE4.1 `PMOVZXWD`: zero-extend 4 packed 16-bit lanes to 32-bit lanes.
pub const fn x86_pmovzxwd(src_lo64: u64) -> u128 {
    let b = src_lo64.to_le_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 4 {
        out[4 * i] = b[2 * i];
        out[4 * i + 1] = b[2 * i + 1];
        i += 1;
    }
    u128::from_le_bytes(out)
}

/// x86 SSE4.1 `PMOVZXWQ`: zero-extend 2 packed 16-bit lanes to 64-bit lanes.
pub const fn x86_pmovzxwq(src_lo32: u32) -> u128 {
    let b = src_lo32.to_le_bytes();
    let mut out = [0u8; 16];
    out[0] = b[0];
    out[1] = b[1];
    out[8] = b[2];
    out[9] = b[3];
    u128::from_le_bytes(out)
}

/// x86 SSE4.1 `PMOVZXDQ`: zero-extend 2 packed 32-bit lanes to 64-bit lanes.
pub const fn x86_pmovzxdq(src_lo64: u64) -> u128 {
    let b = src_lo64.to_le_bytes();
    let mut out = [0u8; 16];
    out[0] = b[0];
    out[1] = b[1];
    out[2] = b[2];
    out[3] = b[3];
    out[8] = b[4];
    out[9] = b[5];
    out[10] = b[6];
    out[11] = b[7];
    u128::from_le_bytes(out)
}

/// x86 SSE4.1 `PMOVSXBW`: sign-extend 8 packed 8-bit lanes to 16-bit lanes.
pub const fn x86_pmovsxbw(src_lo64: u64) -> u128 {
    let b = src_lo64.to_le_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        let w = ((b[i] as i8) as i16).to_le_bytes();
        out[2 * i] = w[0];
        out[2 * i + 1] = w[1];
        i += 1;
    }
    u128::from_le_bytes(out)
}

/// x86 SSE4.1 `PMOVSXBD`: sign-extend 4 packed 8-bit lanes to 32-bit lanes.
pub const fn x86_pmovsxbd(src_lo32: u32) -> u128 {
    let b = src_lo32.to_le_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 4 {
        let d = ((b[i] as i8) as i32).to_le_bytes();
        out[4 * i] = d[0];
        out[4 * i + 1] = d[1];
        out[4 * i + 2] = d[2];
        out[4 * i + 3] = d[3];
        i += 1;
    }
    u128::from_le_bytes(out)
}

/// x86 SSE4.1 `PMOVSXBQ`: sign-extend 2 packed 8-bit lanes to 64-bit lanes.
pub const fn x86_pmovsxbq(src_lo16: u16) -> u128 {
    let b = src_lo16.to_le_bytes();
    let q0 = ((b[0] as i8) as i64).to_le_bytes();
    let q1 = ((b[1] as i8) as i64).to_le_bytes();
    u128::from_le_bytes([
        q0[0], q0[1], q0[2], q0[3], q0[4], q0[5], q0[6], q0[7], q1[0], q1[1], q1[2], q1[3], q1[4],
        q1[5], q1[6], q1[7],
    ])
}

/// x86 SSE4.1 `PMOVSXWD`: sign-extend 4 packed 16-bit lanes to 32-bit lanes.
pub const fn x86_pmovsxwd(src_lo64: u64) -> u128 {
    let b = src_lo64.to_le_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 4 {
        let w = i16::from_le_bytes([b[2 * i], b[2 * i + 1]]);
        let d = (w as i32).to_le_bytes();
        out[4 * i] = d[0];
        out[4 * i + 1] = d[1];
        out[4 * i + 2] = d[2];
        out[4 * i + 3] = d[3];
        i += 1;
    }
    u128::from_le_bytes(out)
}

/// x86 SSE4.1 `PMOVSXWQ`: sign-extend 2 packed 16-bit lanes to 64-bit lanes.
pub const fn x86_pmovsxwq(src_lo32: u32) -> u128 {
    let b = src_lo32.to_le_bytes();
    let q0 = (i16::from_le_bytes([b[0], b[1]]) as i64).to_le_bytes();
    let q1 = (i16::from_le_bytes([b[2], b[3]]) as i64).to_le_bytes();
    u128::from_le_bytes([
        q0[0], q0[1], q0[2], q0[3], q0[4], q0[5], q0[6], q0[7], q1[0], q1[1], q1[2], q1[3], q1[4],
        q1[5], q1[6], q1[7],
    ])
}

/// x86 SSE4.1 `PMOVSXDQ`: sign-extend 2 packed 32-bit lanes to 64-bit lanes.
pub const fn x86_pmovsxdq(src_lo64: u64) -> u128 {
    let b = src_lo64.to_le_bytes();
    let q0 = (i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64).to_le_bytes();
    let q1 = (i32::from_le_bytes([b[4], b[5], b[6], b[7]]) as i64).to_le_bytes();
    u128::from_le_bytes([
        q0[0], q0[1], q0[2], q0[3], q0[4], q0[5], q0[6], q0[7], q1[0], q1[1], q1[2], q1[3], q1[4],
        q1[5], q1[6], q1[7],
    ])
}

/// x86 SSE4.1 `PMULLD`: 4 packed 32-bit low multiplies.
pub const fn x86_pmulld(a: u128, b: u128) -> u128 {
    let ab = a.to_le_bytes();
    let bb = b.to_le_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 4 {
        let la = u32::from_le_bytes([ab[4 * i], ab[4 * i + 1], ab[4 * i + 2], ab[4 * i + 3]]);
        let lb = u32::from_le_bytes([bb[4 * i], bb[4 * i + 1], bb[4 * i + 2], bb[4 * i + 3]]);
        let p = la.wrapping_mul(lb).to_le_bytes();
        out[4 * i] = p[0];
        out[4 * i + 1] = p[1];
        out[4 * i + 2] = p[2];
        out[4 * i + 3] = p[3];
        i += 1;
    }
    u128::from_le_bytes(out)
}

/// x86 SSE4.1 `PMULDQ`: signed 32x32->64 multiply on even dwords (lanes 0 and 2).
pub const fn x86_pmuldq(a: u128, b: u128) -> u128 {
    let ab = a.to_le_bytes();
    let bb = b.to_le_bytes();
    let a0 = i32::from_le_bytes([ab[0], ab[1], ab[2], ab[3]]) as i64;
    let b0 = i32::from_le_bytes([bb[0], bb[1], bb[2], bb[3]]) as i64;
    let a2 = i32::from_le_bytes([ab[8], ab[9], ab[10], ab[11]]) as i64;
    let b2 = i32::from_le_bytes([bb[8], bb[9], bb[10], bb[11]]) as i64;
    let p0 = a0.wrapping_mul(b0).to_le_bytes();
    let p1 = a2.wrapping_mul(b2).to_le_bytes();
    u128::from_le_bytes([
        p0[0], p0[1], p0[2], p0[3], p0[4], p0[5], p0[6], p0[7], p1[0], p1[1], p1[2], p1[3], p1[4],
        p1[5], p1[6], p1[7],
    ])
}

/// x86 MMX `PMULHW`: 4 packed signed 16-bit high multiplies.
pub const fn x86_pmulhw_64(a: u64, b: u64) -> u64 {
    let ab = a.to_le_bytes();
    let bb = b.to_le_bytes();
    let mut out = [0u8; 8];
    let mut i = 0;
    while i < 4 {
        let la = i16::from_le_bytes([ab[2 * i], ab[2 * i + 1]]) as i32;
        let lb = i16::from_le_bytes([bb[2 * i], bb[2 * i + 1]]) as i32;
        let hi = ((la * lb) >> 16) as u16;
        let wb = hi.to_le_bytes();
        out[2 * i] = wb[0];
        out[2 * i + 1] = wb[1];
        i += 1;
    }
    u64::from_le_bytes(out)
}

/// x86 SSE2 `PMULHW`: 8 packed signed 16-bit high multiplies.
pub const fn x86_pmulhw_128(a: u128, b: u128) -> u128 {
    let ab = a.to_le_bytes();
    let bb = b.to_le_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        let la = i16::from_le_bytes([ab[2 * i], ab[2 * i + 1]]) as i32;
        let lb = i16::from_le_bytes([bb[2 * i], bb[2 * i + 1]]) as i32;
        let hi = ((la * lb) >> 16) as u16;
        let wb = hi.to_le_bytes();
        out[2 * i] = wb[0];
        out[2 * i + 1] = wb[1];
        i += 1;
    }
    u128::from_le_bytes(out)
}

/// x86 MMX `PMULHUW`: 4 packed unsigned 16-bit high multiplies.
pub const fn x86_pmulhuw_64(a: u64, b: u64) -> u64 {
    let ab = a.to_le_bytes();
    let bb = b.to_le_bytes();
    let mut out = [0u8; 8];
    let mut i = 0;
    while i < 4 {
        let la = u16::from_le_bytes([ab[2 * i], ab[2 * i + 1]]) as u32;
        let lb = u16::from_le_bytes([bb[2 * i], bb[2 * i + 1]]) as u32;
        let hi = ((la * lb) >> 16) as u16;
        let wb = hi.to_le_bytes();
        out[2 * i] = wb[0];
        out[2 * i + 1] = wb[1];
        i += 1;
    }
    u64::from_le_bytes(out)
}

/// x86 SSE2 `PMULHUW`: 8 packed unsigned 16-bit high multiplies.
pub const fn x86_pmulhuw_128(a: u128, b: u128) -> u128 {
    let ab = a.to_le_bytes();
    let bb = b.to_le_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        let la = u16::from_le_bytes([ab[2 * i], ab[2 * i + 1]]) as u32;
        let lb = u16::from_le_bytes([bb[2 * i], bb[2 * i + 1]]) as u32;
        let hi = ((la * lb) >> 16) as u16;
        let wb = hi.to_le_bytes();
        out[2 * i] = wb[0];
        out[2 * i + 1] = wb[1];
        i += 1;
    }
    u128::from_le_bytes(out)
}

#[inline]
const fn sat_i16_to_i8(v: i16) -> u8 {
    if v < -128 {
        (-128i8) as u8
    } else if v > 127 {
        127u8
    } else {
        (v as i8) as u8
    }
}

#[inline]
const fn sat_i32_to_i16(v: i32) -> u16 {
    if v < -32768 {
        (-32768i16) as u16
    } else if v > 32767 {
        32767u16
    } else {
        (v as i16) as u16
    }
}

#[inline]
const fn sat_i32_to_u16(v: i32) -> u16 {
    if v < 0 {
        0
    } else if v > 65535 {
        65535
    } else {
        v as u16
    }
}

/// x86 MMX `PACKSSWB`: pack 4+4 signed 16-bit lanes into 8 signed 8-bit lanes with saturation.
pub const fn x86_packsswb_64(a: u64, b: u64) -> u64 {
    let ab = a.to_le_bytes();
    let bb = b.to_le_bytes();
    let mut out = [0u8; 8];
    let mut i = 0;
    while i < 4 {
        out[i] = sat_i16_to_i8(i16::from_le_bytes([ab[2 * i], ab[2 * i + 1]]));
        out[4 + i] = sat_i16_to_i8(i16::from_le_bytes([bb[2 * i], bb[2 * i + 1]]));
        i += 1;
    }
    u64::from_le_bytes(out)
}

/// x86 SSE2 `PACKSSWB`: pack 8+8 signed 16-bit lanes into 16 signed 8-bit lanes with saturation.
pub const fn x86_packsswb_128(a: u128, b: u128) -> u128 {
    let ab = a.to_le_bytes();
    let bb = b.to_le_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        out[i] = sat_i16_to_i8(i16::from_le_bytes([ab[2 * i], ab[2 * i + 1]]));
        out[8 + i] = sat_i16_to_i8(i16::from_le_bytes([bb[2 * i], bb[2 * i + 1]]));
        i += 1;
    }
    u128::from_le_bytes(out)
}

/// x86 MMX `PACKSSDW`: pack 2+2 signed 32-bit lanes into 4 signed 16-bit lanes with saturation.
pub const fn x86_packssdw_64(a: u64, b: u64) -> u64 {
    let ab = a.to_le_bytes();
    let bb = b.to_le_bytes();
    let mut out = [0u8; 8];
    let mut i = 0;
    while i < 2 {
        let wa = sat_i32_to_i16(i32::from_le_bytes([
            ab[4 * i],
            ab[4 * i + 1],
            ab[4 * i + 2],
            ab[4 * i + 3],
        ]))
        .to_le_bytes();
        let wb = sat_i32_to_i16(i32::from_le_bytes([
            bb[4 * i],
            bb[4 * i + 1],
            bb[4 * i + 2],
            bb[4 * i + 3],
        ]))
        .to_le_bytes();
        out[2 * i] = wa[0];
        out[2 * i + 1] = wa[1];
        out[4 + 2 * i] = wb[0];
        out[4 + 2 * i + 1] = wb[1];
        i += 1;
    }
    u64::from_le_bytes(out)
}

/// x86 SSE2 `PACKSSDW`: pack 4+4 signed 32-bit lanes into 8 signed 16-bit lanes with saturation.
pub const fn x86_packssdw_128(a: u128, b: u128) -> u128 {
    let ab = a.to_le_bytes();
    let bb = b.to_le_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 4 {
        let wa = sat_i32_to_i16(i32::from_le_bytes([
            ab[4 * i],
            ab[4 * i + 1],
            ab[4 * i + 2],
            ab[4 * i + 3],
        ]))
        .to_le_bytes();
        let wb = sat_i32_to_i16(i32::from_le_bytes([
            bb[4 * i],
            bb[4 * i + 1],
            bb[4 * i + 2],
            bb[4 * i + 3],
        ]))
        .to_le_bytes();
        out[2 * i] = wa[0];
        out[2 * i + 1] = wa[1];
        out[8 + 2 * i] = wb[0];
        out[8 + 2 * i + 1] = wb[1];
        i += 1;
    }
    u128::from_le_bytes(out)
}

/// x86 SSE4.1 `PACKUSDW`: pack 4+4 signed 32-bit lanes into 8 unsigned 16-bit lanes with saturation.
pub const fn x86_packusdw(a: u128, b: u128) -> u128 {
    let ab = a.to_le_bytes();
    let bb = b.to_le_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 4 {
        let wa = sat_i32_to_u16(i32::from_le_bytes([
            ab[4 * i],
            ab[4 * i + 1],
            ab[4 * i + 2],
            ab[4 * i + 3],
        ]))
        .to_le_bytes();
        let wb = sat_i32_to_u16(i32::from_le_bytes([
            bb[4 * i],
            bb[4 * i + 1],
            bb[4 * i + 2],
            bb[4 * i + 3],
        ]))
        .to_le_bytes();
        out[2 * i] = wa[0];
        out[2 * i + 1] = wa[1];
        out[8 + 2 * i] = wb[0];
        out[8 + 2 * i + 1] = wb[1];
        i += 1;
    }
    u128::from_le_bytes(out)
}

/// x86 SSE4.1 `PBLENDW`: select 8 packed 16-bit words from `a` (bit=0) or `b` (bit=1) via `imm8`.
pub const fn x86_pblendw(a: u128, b: u128, imm8: u8) -> u128 {
    let ab = a.to_le_bytes();
    let bb = b.to_le_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        if ((imm8 >> i) & 1) != 0 {
            out[2 * i] = bb[2 * i];
            out[2 * i + 1] = bb[2 * i + 1];
        } else {
            out[2 * i] = ab[2 * i];
            out[2 * i + 1] = ab[2 * i + 1];
        }
        i += 1;
    }
    u128::from_le_bytes(out)
}

/// x86 SSE4.1 `PBLENDVB`: select 16 packed bytes from `a` (mask MSB=0) or `b` (mask MSB=1).
pub const fn x86_pblendvb(a: u128, b: u128, mask: u128) -> u128 {
    let ab = a.to_le_bytes();
    let bb = b.to_le_bytes();
    let mb = mask.to_le_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = if (mb[i] & 0x80) != 0 { bb[i] } else { ab[i] };
        i += 1;
    }
    u128::from_le_bytes(out)
}

// ---------------------------------------------------------------------------
// `icicle-vm` SLEIGH `CALLOTHER` (`PcodeOpHelper`) adapters
// ---------------------------------------------------------------------------

#[inline]
fn u128_to_u32x4(v: u128) -> [u32; 4] {
    let b = v.to_le_bytes();
    [
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
    ]
}

#[inline]
fn u32x4_to_u128(w: [u32; 4]) -> u128 {
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&w[0].to_le_bytes());
    b[4..8].copy_from_slice(&w[1].to_le_bytes());
    b[8..12].copy_from_slice(&w[2].to_le_bytes());
    b[12..16].copy_from_slice(&w[3].to_le_bytes());
    u128::from_le_bytes(b)
}

#[inline]
fn invalid_op_size(cpu: &mut Cpu, size: u8) {
    cpu.exception.code = ExceptionCode::InvalidOpSize as u32;
    cpu.exception.value = u64::from(size);
}

#[inline]
fn read_bytes16(cpu: &Cpu, val: Value) -> [u8; 16] {
    cpu.read::<u128>(val).to_le_bytes()
}

#[inline]
fn write_bytes16(cpu: &mut Cpu, dst: VarNode, bytes: [u8; 16]) {
    cpu.write_var(dst, u128::from_le_bytes(bytes));
}

fn run_binary_aes128_lanes(
    cpu: &mut Cpu,
    dst: VarNode,
    args: [Value; 2],
    op: fn([u8; 16], [u8; 16]) -> [u8; 16],
) {
    let size = dst.size;
    if size == 0 || !size.is_multiple_of(16) || args[0].size() != size || args[1].size() != size {
        invalid_op_size(cpu, size);
        return;
    }
    let mut off = 0u8;
    while off < size {
        let a = read_bytes16(cpu, args[0].slice(off, 16));
        let b = read_bytes16(cpu, args[1].slice(off, 16));
        write_bytes16(cpu, dst.slice(off, 16), op(a, b));
        off += 16;
    }
}

fn op_x86_aesenc(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    run_binary_aes128_lanes(cpu, dst, args, aesenc);
}

fn op_x86_aesenclast(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    run_binary_aes128_lanes(cpu, dst, args, aesenclast);
}

fn op_x86_aesdec(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    run_binary_aes128_lanes(cpu, dst, args, aesdec);
}

fn op_x86_aesdeclast(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    run_binary_aes128_lanes(cpu, dst, args, aesdeclast);
}

fn op_x86_aesimc(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[0].size() != 16 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let src = read_bytes16(cpu, args[0]);
    write_bytes16(cpu, dst, aesimc(src));
}

fn op_x86_aeskeygenassist(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[0].size() != 16 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let src = read_bytes16(cpu, args[0]);
    let rcon: u8 = cpu.read_dynamic(args[1]).zxt();
    write_bytes16(cpu, dst, aeskeygenassist(src, rcon));
}

fn op_x86_vpclmulqdq(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    let size = dst.size;
    if size == 0 || !size.is_multiple_of(16) || args[0].size() != size || args[1].size() != size {
        invalid_op_size(cpu, size);
        return;
    }
    let imm8 = cpu.args[0] as u8;
    let mut off = 0u8;
    while off < size {
        let a = cpu.read::<u128>(args[0].slice(off, 16));
        let b = cpu.read::<u128>(args[1].slice(off, 16));
        cpu.write_var(dst.slice(off, 16), pclmulqdq(a, b, imm8));
        off += 16;
    }
}

fn op_x86_crc32(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    let acc: u32 = match args[0].size() {
        4 => cpu.read::<u32>(args[0]),
        8 => cpu.read::<u64>(args[0]) as u32,
        sz => {
            invalid_op_size(cpu, sz);
            return;
        }
    };
    let result = match args[1].size() {
        1 => crc32_u8(acc, cpu.read::<u8>(args[1])),
        2 => crc32_u16(acc, cpu.read::<u16>(args[1])),
        4 => crc32_u32(acc, cpu.read::<u32>(args[1])),
        8 => crc32_u64(acc, cpu.read::<u64>(args[1])),
        sz => {
            invalid_op_size(cpu, sz);
            return;
        }
    };
    // SSE4.2 zero-extends the 32-bit CRC into the 64-bit destination register when `dst.size == 8`.
    cpu.write_trunc(dst, u64::from(result));
}

fn op_x86_sha256rnds2(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[0].size() != 16 || args[1].size() != 16 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let src1 = u128_to_u32x4(cpu.read::<u128>(args[0]));
    let src2 = u128_to_u32x4(cpu.read::<u128>(args[1]));
    let wk = u128_to_u32x4(cpu.args[0]);
    cpu.write_var(dst, u32x4_to_u128(sha256rnds2(src1, src2, wk)));
}

fn op_x86_sha256msg1(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[0].size() != 16 || args[1].size() != 16 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let src1 = u128_to_u32x4(cpu.read::<u128>(args[0]));
    let src2 = u128_to_u32x4(cpu.read::<u128>(args[1]));
    cpu.write_var(dst, u32x4_to_u128(sha256msg1(src1, src2)));
}

fn op_x86_sha256msg2(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[0].size() != 16 || args[1].size() != 16 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let src1 = u128_to_u32x4(cpu.read::<u128>(args[0]));
    let src2 = u128_to_u32x4(cpu.read::<u128>(args[1]));
    cpu.write_var(dst, u32x4_to_u128(sha256msg2(src1, src2)));
}

// --- x86 SSE2 / SSSE3 / SSE4.1 integer SIMD SLEIGH userop handlers ---

#[inline]
fn read_low_u64(cpu: &Cpu, val: Value) -> u64 {
    match val.size() {
        8 => cpu.read::<u64>(val),
        sz if sz > 8 => cpu.read::<u64>(val.slice(0, 8)),
        _ => cpu.read_dynamic(val).zxt(),
    }
}

fn op_x86_psllw(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if args[0].size() != dst.size {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let count = read_low_u64(cpu, args[1]);
    match dst.size {
        8 => cpu.write_var(dst, x86_psllw_64(cpu.read::<u64>(args[0]), count)),
        16 => cpu.write_var(dst, x86_psllw_128(cpu.read::<u128>(args[0]), count)),
        sz => invalid_op_size(cpu, sz),
    }
}

fn op_x86_psraw(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if args[0].size() != dst.size {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let count = read_low_u64(cpu, args[1]);
    match dst.size {
        8 => cpu.write_var(dst, x86_psraw_64(cpu.read::<u64>(args[0]), count)),
        16 => cpu.write_var(dst, x86_psraw_128(cpu.read::<u128>(args[0]), count)),
        sz => invalid_op_size(cpu, sz),
    }
}

fn op_x86_pshufb(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if args[0].size() != dst.size || args[1].size() != dst.size {
        invalid_op_size(cpu, dst.size);
        return;
    }
    match dst.size {
        8 => {
            let a = cpu.read::<u64>(args[0]).to_le_bytes();
            let b = cpu.read::<u64>(args[1]).to_le_bytes();
            cpu.write_var(dst, u64::from_le_bytes(x86_pshufb_64(a, b)));
        }
        16 => {
            let a = read_bytes16(cpu, args[0]);
            let b = read_bytes16(cpu, args[1]);
            write_bytes16(cpu, dst, x86_pshufb_128(a, b));
        }
        sz => invalid_op_size(cpu, sz),
    }
}

/// Ghidra `ia.sinc` lifts all `PMOVZX*`/`PMOVSX*` as `XmmReg = op(XmmReg, src)` where `args[1]`
/// is the memory (`m16`/`m32`/`m64`) or register (`XmmReg2`, 16 bytes) source operand.
fn read_pmov_src_u16(cpu: &mut Cpu, dst: VarNode, src: Value) -> Option<u16> {
    if dst.size != 16 || (src.size() != 2 && src.size() != 16) {
        invalid_op_size(cpu, dst.size);
        return None;
    }
    Some(if src.size() == 2 {
        cpu.read::<u16>(src)
    } else {
        cpu.read::<u16>(src.slice(0, 2))
    })
}

fn read_pmov_src_u32(cpu: &mut Cpu, dst: VarNode, src: Value) -> Option<u32> {
    if dst.size != 16 || (src.size() != 4 && src.size() != 16) {
        invalid_op_size(cpu, dst.size);
        return None;
    }
    Some(if src.size() == 4 {
        cpu.read::<u32>(src)
    } else {
        cpu.read::<u32>(src.slice(0, 4))
    })
}

fn read_pmov_src_u64(cpu: &mut Cpu, dst: VarNode, src: Value) -> Option<u64> {
    if dst.size != 16 || (src.size() != 8 && src.size() != 16) {
        invalid_op_size(cpu, dst.size);
        return None;
    }
    Some(if src.size() == 8 {
        cpu.read::<u64>(src)
    } else {
        cpu.read::<u64>(src.slice(0, 8))
    })
}

fn op_x86_pmovzxbw(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if let Some(src) = read_pmov_src_u64(cpu, dst, args[1]) {
        cpu.write_var(dst, x86_pmovzxbw(src));
    }
}

fn op_x86_pmovzxbd(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if let Some(src) = read_pmov_src_u32(cpu, dst, args[1]) {
        cpu.write_var(dst, x86_pmovzxbd(src));
    }
}

fn op_x86_pmovzxbq(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if let Some(src) = read_pmov_src_u16(cpu, dst, args[1]) {
        cpu.write_var(dst, x86_pmovzxbq(src));
    }
}

fn op_x86_pmovzxwd(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if let Some(src) = read_pmov_src_u64(cpu, dst, args[1]) {
        cpu.write_var(dst, x86_pmovzxwd(src));
    }
}

fn op_x86_pmovzxwq(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if let Some(src) = read_pmov_src_u32(cpu, dst, args[1]) {
        cpu.write_var(dst, x86_pmovzxwq(src));
    }
}

fn op_x86_pmovzxdq(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if let Some(src) = read_pmov_src_u64(cpu, dst, args[1]) {
        cpu.write_var(dst, x86_pmovzxdq(src));
    }
}

fn op_x86_pmovsxbw(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if let Some(src) = read_pmov_src_u64(cpu, dst, args[1]) {
        cpu.write_var(dst, x86_pmovsxbw(src));
    }
}

fn op_x86_pmovsxbd(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if let Some(src) = read_pmov_src_u32(cpu, dst, args[1]) {
        cpu.write_var(dst, x86_pmovsxbd(src));
    }
}

fn op_x86_pmovsxbq(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if let Some(src) = read_pmov_src_u16(cpu, dst, args[1]) {
        cpu.write_var(dst, x86_pmovsxbq(src));
    }
}

fn op_x86_pmovsxwd(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if let Some(src) = read_pmov_src_u64(cpu, dst, args[1]) {
        cpu.write_var(dst, x86_pmovsxwd(src));
    }
}

fn op_x86_pmovsxwq(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if let Some(src) = read_pmov_src_u32(cpu, dst, args[1]) {
        cpu.write_var(dst, x86_pmovsxwq(src));
    }
}

fn op_x86_pmovsxdq(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if let Some(src) = read_pmov_src_u64(cpu, dst, args[1]) {
        cpu.write_var(dst, x86_pmovsxdq(src));
    }
}

fn op_x86_pmulld(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[0].size() != 16 || args[1].size() != 16 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let a = cpu.read::<u128>(args[0]);
    let b = cpu.read::<u128>(args[1]);
    cpu.write_var(dst, x86_pmulld(a, b));
}

fn op_x86_pmuldq(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[0].size() != 16 || args[1].size() != 16 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let a = cpu.read::<u128>(args[0]);
    let b = cpu.read::<u128>(args[1]);
    cpu.write_var(dst, x86_pmuldq(a, b));
}

fn op_x86_pmulhw(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if args[0].size() != dst.size || args[1].size() != dst.size {
        invalid_op_size(cpu, dst.size);
        return;
    }
    match dst.size {
        8 => cpu.write_var(
            dst,
            x86_pmulhw_64(cpu.read::<u64>(args[0]), cpu.read::<u64>(args[1])),
        ),
        16 => cpu.write_var(
            dst,
            x86_pmulhw_128(cpu.read::<u128>(args[0]), cpu.read::<u128>(args[1])),
        ),
        sz => invalid_op_size(cpu, sz),
    }
}

fn op_x86_pmulhuw(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if args[0].size() != dst.size || args[1].size() != dst.size {
        invalid_op_size(cpu, dst.size);
        return;
    }
    match dst.size {
        8 => cpu.write_var(
            dst,
            x86_pmulhuw_64(cpu.read::<u64>(args[0]), cpu.read::<u64>(args[1])),
        ),
        16 => cpu.write_var(
            dst,
            x86_pmulhuw_128(cpu.read::<u128>(args[0]), cpu.read::<u128>(args[1])),
        ),
        sz => invalid_op_size(cpu, sz),
    }
}

fn op_x86_packsswb(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if args[0].size() != dst.size || args[1].size() != dst.size {
        invalid_op_size(cpu, dst.size);
        return;
    }
    match dst.size {
        8 => cpu.write_var(
            dst,
            x86_packsswb_64(cpu.read::<u64>(args[0]), cpu.read::<u64>(args[1])),
        ),
        16 => cpu.write_var(
            dst,
            x86_packsswb_128(cpu.read::<u128>(args[0]), cpu.read::<u128>(args[1])),
        ),
        sz => invalid_op_size(cpu, sz),
    }
}

fn op_x86_packssdw(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if args[0].size() != dst.size || args[1].size() != dst.size {
        invalid_op_size(cpu, dst.size);
        return;
    }
    match dst.size {
        8 => cpu.write_var(
            dst,
            x86_packssdw_64(cpu.read::<u64>(args[0]), cpu.read::<u64>(args[1])),
        ),
        16 => cpu.write_var(
            dst,
            x86_packssdw_128(cpu.read::<u128>(args[0]), cpu.read::<u128>(args[1])),
        ),
        sz => invalid_op_size(cpu, sz),
    }
}

fn op_x86_packusdw(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[0].size() != 16 || args[1].size() != 16 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let a = cpu.read::<u128>(args[0]);
    let b = cpu.read::<u128>(args[1]);
    cpu.write_var(dst, x86_packusdw(a, b));
}

fn op_x86_pblendw(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[0].size() != 16 || args[1].size() != 16 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let a = cpu.read::<u128>(args[0]);
    let b = cpu.read::<u128>(args[1]);
    let imm8 = cpu.args[0] as u8;
    cpu.write_var(dst, x86_pblendw(a, b, imm8));
}

fn op_x86_pblendvb(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[0].size() != 16 || args[1].size() != 16 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let a = cpu.read::<u128>(args[0]);
    let b = cpu.read::<u128>(args[1]);
    let mask = cpu.args[0];
    cpu.write_var(dst, x86_pblendvb(a, b, mask));
}

// --- AArch64 SLEIGH userop handlers ---

fn op_arm_aese(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    run_binary_aes128_lanes(cpu, dst, args, arm_aese);
}

fn op_arm_aesd(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    run_binary_aes128_lanes(cpu, dst, args, arm_aesd);
}

/// Ghidra `AARCH64neon.sinc` lifts `:aesmc Rd, Rn` as `Rd = NEON_aesmc(Rd, Rn)`,
/// so the source register `Rn` is `args[1]` (not `args[0]`).
fn op_arm_aesmc(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[1].size() != 16 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let src = read_bytes16(cpu, args[1]);
    write_bytes16(cpu, dst, arm_aesmc(src));
}

/// Ghidra `AARCH64neon.sinc` lifts `:aesimc Rd, Rn` as `Rd = NEON_aesimc(Rd, Rn)`,
/// so the source register `Rn` is `args[1]` (not `args[0]`).
fn op_arm_aesimc(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[1].size() != 16 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let src = read_bytes16(cpu, args[1]);
    write_bytes16(cpu, dst, arm_aesimc(src));
}

fn op_arm_pmull(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[0].size() != 8 || args[1].size() != 8 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let a = cpu.read::<u64>(args[0]);
    let b = cpu.read::<u64>(args[1]);
    let esize = cpu.args[0] as u8;
    let out = match esize {
        8 => arm_pmull(a, b),
        1 => arm_pmull_8b(a, b),
        other => {
            invalid_op_size(cpu, other);
            return;
        }
    };
    cpu.write_var(dst, out);
}

fn op_arm_pmull2(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[0].size() != 16 || args[1].size() != 16 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let a = cpu.read::<u128>(args[0]);
    let b = cpu.read::<u128>(args[1]);
    let esize = cpu.args[0] as u8;
    let out = match esize {
        8 => arm_pmull2(a, b),
        1 => arm_pmull2_16b(a, b),
        other => {
            invalid_op_size(cpu, other);
            return;
        }
    };
    cpu.write_var(dst, out);
}

#[inline]
fn arm_crc32_poly_reflected(cpu: &Cpu) -> u32 {
    // Ghidra `AARCH64base.sinc` passes normal-form polynomial in `cpu.args[0]`:
    // `0x04C1_1DB7` (IEEE -> reflected `0xEDB8_8320`) or `0x1EDC_6F41` (Castagnoli -> `0x82F6_3B78`).
    (cpu.args[0] as u32).reverse_bits()
}

fn op_arm_crc32b(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    let acc: u32 = cpu.read_dynamic(args[0]).zxt();
    let val: u32 = cpu.read_dynamic(args[1]).zxt();
    let poly = arm_crc32_poly_reflected(cpu);
    let out = crc32_step_byte(acc, val as u8, poly);
    cpu.write_trunc(dst, u64::from(out));
}

fn op_arm_crc32h(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    let acc: u32 = cpu.read_dynamic(args[0]).zxt();
    let val: u32 = cpu.read_dynamic(args[1]).zxt();
    let poly = arm_crc32_poly_reflected(cpu);
    let out = crc32_with_poly_bytes(acc, &(val as u16).to_le_bytes(), poly);
    cpu.write_trunc(dst, u64::from(out));
}

fn op_arm_crc32w(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    let acc: u32 = cpu.read_dynamic(args[0]).zxt();
    let val: u32 = cpu.read_dynamic(args[1]).zxt();
    let poly = arm_crc32_poly_reflected(cpu);
    let out = crc32_with_poly_bytes(acc, &val.to_le_bytes(), poly);
    cpu.write_trunc(dst, u64::from(out));
}

fn op_arm_crc32x(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    let acc: u32 = cpu.read_dynamic(args[0]).zxt();
    let val: u64 = cpu.read_dynamic(args[1]).zxt();
    let poly = arm_crc32_poly_reflected(cpu);
    let out = crc32_with_poly_bytes(acc, &val.to_le_bytes(), poly);
    cpu.write_trunc(dst, u64::from(out));
}

fn op_arm_sha256h(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[0].size() != 16 || args[1].size() != 16 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let abcd = u128_to_u32x4(cpu.read::<u128>(args[0]));
    let efgh = u128_to_u32x4(cpu.read::<u128>(args[1]));
    let wk = u128_to_u32x4(cpu.args[0]);
    cpu.write_var(dst, u32x4_to_u128(arm_sha256h(abcd, efgh, wk)));
}

fn op_arm_sha256h2(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[0].size() != 16 || args[1].size() != 16 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let efgh = u128_to_u32x4(cpu.read::<u128>(args[0]));
    let abcd = u128_to_u32x4(cpu.read::<u128>(args[1]));
    let wk = u128_to_u32x4(cpu.args[0]);
    cpu.write_var(dst, u32x4_to_u128(arm_sha256h2(efgh, abcd, wk)));
}

fn op_arm_sha256su0(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[0].size() != 16 || args[1].size() != 16 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let w0_3 = u128_to_u32x4(cpu.read::<u128>(args[0]));
    let w4_7 = u128_to_u32x4(cpu.read::<u128>(args[1]));
    cpu.write_var(dst, u32x4_to_u128(arm_sha256su0(w0_3, w4_7)));
}

fn op_arm_sha256su1(cpu: &mut Cpu, dst: VarNode, args: [Value; 2]) {
    if dst.size != 16 || args[0].size() != 16 || args[1].size() != 16 {
        invalid_op_size(cpu, dst.size);
        return;
    }
    let tw0_3 = u128_to_u32x4(cpu.read::<u128>(args[0]));
    let w8_11 = u128_to_u32x4(cpu.read::<u128>(args[1]));
    let w12_15 = u128_to_u32x4(cpu.args[0]);
    cpu.write_var(dst, u32x4_to_u128(arm_sha256su1(tw0_3, w8_11, w12_15)));
}

const CRYPTO_HELPERS: &[(&str, PcodeOpHelper)] = &[
    // x86 / x86-64 AES-NI & VAES
    ("aesenc", op_x86_aesenc),
    ("aesenclast", op_x86_aesenclast),
    ("aesdec", op_x86_aesdec),
    ("aesdeclast", op_x86_aesdeclast),
    ("aesimc", op_x86_aesimc),
    ("aeskeygenassist", op_x86_aeskeygenassist),
    ("vaesenc_vaes", op_x86_aesenc),
    ("vaesenclast_vaes", op_x86_aesenclast),
    ("vaesdec_vaes", op_x86_aesdec),
    ("vaesdeclast_vaes", op_x86_aesdeclast),
    // x86 / x86-64 EVEX VPCLMULQDQ (SSE/VEX PCLMULQDQ uses SLEIGH macro p-code directly)
    ("vpclmulqdq_vpclmulqdq", op_x86_vpclmulqdq),
    // x86 / x86-64 SSE4.2 CRC32C
    ("crc32", op_x86_crc32),
    // x86 / x86-64 SHA-NI
    ("sha256rnds2_sha", op_x86_sha256rnds2),
    ("sha256msg1_sha", op_x86_sha256msg1),
    ("sha256msg2_sha", op_x86_sha256msg2),
    // x86 / x86-64 SSE2 / SSSE3 / SSE4.1 integer SIMD
    ("psllw", op_x86_psllw),
    ("psraw", op_x86_psraw),
    ("pshufb", op_x86_pshufb),
    ("pmovzxbw", op_x86_pmovzxbw),
    ("pmovzxbd", op_x86_pmovzxbd),
    ("pmovzxbq", op_x86_pmovzxbq),
    ("pmovzxwd", op_x86_pmovzxwd),
    ("pmovzxwq", op_x86_pmovzxwq),
    ("pmovzxdq", op_x86_pmovzxdq),
    ("pmovsxbw", op_x86_pmovsxbw),
    ("pmovsxbd", op_x86_pmovsxbd),
    ("pmovsxbq", op_x86_pmovsxbq),
    ("pmovsxwd", op_x86_pmovsxwd),
    ("pmovsxwq", op_x86_pmovsxwq),
    ("pmovsxdq", op_x86_pmovsxdq),
    ("pmulld", op_x86_pmulld),
    ("pmuldq", op_x86_pmuldq),
    ("pmulhw", op_x86_pmulhw),
    ("pmulhuw", op_x86_pmulhuw),
    ("packsswb", op_x86_packsswb),
    ("packssdw", op_x86_packssdw),
    ("packusdw", op_x86_packusdw),
    ("pblendw", op_x86_pblendw),
    ("pblendvb", op_x86_pblendvb),
    // AArch64-only Crypto AES
    ("NEON_aese", op_arm_aese),
    ("NEON_aesd", op_arm_aesd),
    ("NEON_aesmc", op_arm_aesmc),
    ("NEON_aesimc", op_arm_aesimc),
    // AArch64-only Polynomial Multiply
    ("NEON_pmull", op_arm_pmull),
    ("NEON_pmull2", op_arm_pmull2),
    // AArch64-only CRC32 / CRC32C
    ("crc32b", op_arm_crc32b),
    ("crc32h", op_arm_crc32h),
    ("crc32w", op_arm_crc32w),
    ("crc32x", op_arm_crc32x),
    // AArch64-only SHA-256
    ("NEON_sha256h", op_arm_sha256h),
    ("NEON_sha256h2", op_arm_sha256h2),
    ("NEON_sha256su0", op_arm_sha256su0),
    ("NEON_sha256su1", op_arm_sha256su1),
];

/// Install all pure-Rust Crypto-ISA SLEIGH `CALLOTHER` handlers on `vm` for any
/// crypto userops present in the loaded SLEIGH architecture specification.
///
/// The ARM crypto userop handlers (`NEON_*`, `crc32{b,h,w,x}`) are AArch64-only;
/// AArch32 uses different SLEIGH userop names and cleanly reports unsupported.
pub fn install_crypto_userops(vm: &mut Vm) {
    for &(name, helper) in CRYPTO_HELPERS {
        if let Some(id) = vm.cpu.arch.sleigh.get_userop(name) {
            vm.cpu.set_helper(id, helper);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use icicle_vm::VmExit;
    use icicle_vm::cpu::Config;
    use icicle_vm::cpu::mem::{Mapping, perm};

    use crate::coordinator::default_sleigh_processors_dir;

    const SHA256_K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    /// Verify every entry of `SBOX` and `INV_SBOX` directly from the algebraic GF(2^8) definition.
    #[test]
    fn sbox_tables_match_gf256_definition() {
        fn gf_inv(a: u8) -> u8 {
            if a == 0 {
                return 0;
            }
            // Fermat's little theorem in GF(2^8): a^254 = a^-1.
            let mut acc = 1u8;
            let mut base = a;
            let mut exp = 254u8;
            while exp > 0 {
                if (exp & 1) != 0 {
                    acc = gf_mul(acc, base);
                }
                base = gf_mul(base, base);
                exp >>= 1;
            }
            acc
        }

        for x in 0u8..=255 {
            let inv = gf_inv(x);
            let s = inv
                ^ inv.rotate_left(1)
                ^ inv.rotate_left(2)
                ^ inv.rotate_left(3)
                ^ inv.rotate_left(4)
                ^ 0x63;
            assert_eq!(SBOX[x as usize], s, "SBOX mismatch at {x:#04x}");
            assert_eq!(INV_SBOX[s as usize], x, "INV_SBOX mismatch at {s:#04x}");
        }
    }

    /// Expand an AES-128 key into 11 round keys using `aeskeygenassist`.
    fn aes128_expand_key(key: [u8; 16]) -> [[u8; 16]; 11] {
        const RCONS: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
        let mut rk = [[0u8; 16]; 11];
        rk[0] = key;
        for r in 0..10 {
            let prev = rk[r];
            let kga = aeskeygenassist(prev, RCONS[r]);
            let mut next = [0u8; 16];
            // word 0 = prev[0..4] ^ kga[12..16] (RotWord(SubWord(prev[12..16])) ^ Rcon)
            for i in 0..4 {
                next[i] = prev[i] ^ kga[12 + i];
            }
            for w in 1..4 {
                for i in 0..4 {
                    next[w * 4 + i] = prev[w * 4 + i] ^ next[(w - 1) * 4 + i];
                }
            }
            rk[r + 1] = next;
        }
        rk
    }

    #[test]
    fn fips197_aes128_x86_and_arm_vectors() {
        // FIPS-197 Appendix B test vector.
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let pt: [u8; 16] = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let expected_ct: [u8; 16] = [
            0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a,
            0x0b, 0x32,
        ];

        let rk = aes128_expand_key(key);

        // x86 AES-NI encrypt
        let mut s = xor16(pt, rk[0]);
        for key_r in &rk[1..10] {
            s = aesenc(s, *key_r);
        }
        let ct_x86 = aesenclast(s, rk[10]);
        assert_eq!(ct_x86, expected_ct);

        // x86 AES-NI decrypt (equivalent inverse cipher using `aesimc`)
        let mut d = xor16(ct_x86, rk[10]);
        for r in (1..10).rev() {
            d = aesdec(d, aesimc(rk[r]));
        }
        let pt_x86 = aesdeclast(d, rk[0]);
        assert_eq!(pt_x86, pt);

        // ARMv8 Crypto encrypt (`aese` + `aesmc`, final `aese` + `eor`)
        let mut s_arm = pt;
        for key_r in &rk[0..9] {
            s_arm = arm_aesmc(arm_aese(s_arm, *key_r));
        }
        let ct_arm = xor16(arm_aese(s_arm, rk[9]), rk[10]);
        assert_eq!(ct_arm, expected_ct);

        // ARMv8 Crypto decrypt (`aesd` + `aesimc`, final `aesd` + `eor`)
        let mut d_arm = ct_arm;
        d_arm = arm_aesimc(arm_aesd(d_arm, rk[10]));
        for r in (2..10).rev() {
            d_arm = arm_aesimc(arm_aesd(d_arm, arm_aesimc(rk[r])));
        }
        let pt_arm = xor16(arm_aesd(d_arm, arm_aesimc(rk[1])), rk[0]);
        assert_eq!(pt_arm, pt);

        // FIPS-197 Appendix C.1 vector as well.
        let key_c1: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt_c1: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected_c1: [u8; 16] = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        let rk_c1 = aes128_expand_key(key_c1);
        let mut s_c1 = xor16(pt_c1, rk_c1[0]);
        for key_r in &rk_c1[1..10] {
            s_c1 = aesenc(s_c1, *key_r);
        }
        assert_eq!(aesenclast(s_c1, rk_c1[10]), expected_c1);
    }

    /// Multiply two 128-bit GHASH elements in NIST SP 800-38D GF(2^128) using `pclmulqdq`
    /// (and check `arm_pmull` / `arm_pmull2` produce the identical product).
    fn ghash_mul_pclmul(x_be: [u8; 16], y_be: [u8; 16]) -> [u8; 16] {
        // Reflect bit order so polynomial x^0 is bit 0 (matches Intel GCM CLMUL paper).
        let x = u128::from_be_bytes(x_be).reverse_bits();
        let y = u128::from_be_bytes(y_be).reverse_bits();

        let lo = pclmulqdq(x, y, 0x00);
        let hi = pclmulqdq(x, y, 0x11);
        let mid = pclmulqdq(x, y, 0x01) ^ pclmulqdq(x, y, 0x10);

        // Verify `arm_pmull` / `arm_pmull2` match `pclmulqdq` lanes identically.
        assert_eq!(lo, arm_pmull(x as u64, y as u64));
        assert_eq!(hi, arm_pmull2(x, y));

        let full_lo = lo ^ (mid << 64);
        let full_hi = hi ^ (mid >> 64);

        // Reduce 256-bit polynomial modulo P(t) = t^128 + t^7 + t^2 + t + 1 (0x87).
        let mut hi_part = full_hi;
        let mut lo_part = full_lo;
        for _ in 0..2 {
            // Each step folds high bits through t^128 = t^7 + t^2 + t + 1.
            let fold_lo = hi_part ^ (hi_part << 1) ^ (hi_part << 2) ^ (hi_part << 7);
            let fold_hi = (hi_part >> 127) ^ (hi_part >> 126) ^ (hi_part >> 121);
            lo_part ^= fold_lo;
            hi_part = fold_hi;
        }
        lo_part.reverse_bits().to_be_bytes()
    }

    #[test]
    fn nist_sp800_38d_ghash_via_pclmulqdq_and_pmull() {
        // NIST SP 800-38D Test Case 2:
        // K = 0^128 -> H = AES_K(0^128) = 66e94bd4ef8a2c3b884cfa59ca342b2e
        // C = 0388dace60b6a392f328c2b971b2fe78
        // len(A)=0, len(C)=128 -> L = 00000000000000000000000000000080
        // GHASH(H, {}, C) = (C * H ^ L) * H = f38cbb1ad69223dcc3457ae5b6b0f885
        let rk = aes128_expand_key([0u8; 16]);
        let mut h = xor16([0u8; 16], rk[0]);
        for r in &rk[1..10] {
            h = aesenc(h, *r);
        }
        h = aesenclast(h, rk[10]);
        assert_eq!(
            h,
            [
                0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34,
                0x2b, 0x2e
            ]
        );

        let c: [u8; 16] = [
            0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2,
            0xfe, 0x78,
        ];
        let l: [u8; 16] = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x80,
        ];
        let y1 = ghash_mul_pclmul(c, h);
        let y2 = ghash_mul_pclmul(xor16(y1, l), h);
        assert_eq!(
            y2,
            [
                0xf3, 0x8c, 0xbb, 0x1a, 0xd6, 0x92, 0x23, 0xdc, 0xc3, 0x45, 0x7a, 0xe5, 0xb6, 0xb0,
                0xf8, 0x85
            ]
        );

        // Sanity-check 8-bit lane `arm_pmull_8b` / `arm_pmull2_16b`.
        let p8 = arm_pmull_8b(0x0302_0100_0000_0005, 0x0706_0504_0000_0003);
        // Lane 0: 0x05 * 0x03 over GF(2)[x] = (x^2+1)(x+1) = x^3+x^2+x+1 = 0x0f.
        assert_eq!((p8 & 0xffff) as u16, 0x000f);
        assert_eq!(
            arm_pmull2_16b((0x05u128) << 64, (0x03u128) << 64) & 0xffff,
            0x000f
        );
    }

    #[test]
    fn crc32c_rfc3720_and_crc32_ieee_vectors() {
        let msg = b"123456789";

        // RFC 3720 CRC32C("123456789") == 0xe3069283.
        let mut c_u8 = 0xffff_ffffu32;
        for &b in msg {
            c_u8 = crc32_u8(c_u8, b);
        }
        assert_eq!(!c_u8, 0xe306_9283);

        // Mixed 64-bit + 8-bit x86 CRC32C.
        let c_mix = crc32_u8(
            crc32_u64(
                0xffff_ffff,
                u64::from_le_bytes(msg[0..8].try_into().unwrap()),
            ),
            msg[8],
        );
        assert_eq!(!c_mix, 0xe306_9283);

        // Mixed 32-bit + 16-bit + 16-bit + 8-bit ARMv8 CRC32C.
        let mut c_arm = 0xffff_ffffu32;
        c_arm = arm_crc32cw(c_arm, u32::from_le_bytes(msg[0..4].try_into().unwrap()));
        c_arm = arm_crc32ch(c_arm, u16::from_le_bytes(msg[4..6].try_into().unwrap()));
        c_arm = arm_crc32ch(c_arm, u16::from_le_bytes(msg[6..8].try_into().unwrap()));
        c_arm = arm_crc32cb(c_arm, msg[8]);
        assert_eq!(!c_arm, 0xe306_9283);

        // Standard IEEE 802.3 CRC32("123456789") == 0xcbf43926.
        let mut ieee_b = 0xffff_ffffu32;
        for &b in msg {
            ieee_b = arm_crc32b(ieee_b, b);
        }
        assert_eq!(!ieee_b, 0xcbf4_3926);

        let ieee_x = arm_crc32b(
            arm_crc32x(
                0xffff_ffff,
                u64::from_le_bytes(msg[0..8].try_into().unwrap()),
            ),
            msg[8],
        );
        assert_eq!(!ieee_x, 0xcbf4_3926);
    }

    #[test]
    fn fips180_4_sha256_abc_via_x86_shani_and_arm_sha256() {
        // FIPS 180-4 SHA-256("abc") =
        // ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad
        let expected: [u32; 8] = [
            0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223, 0xb00361a3, 0x96177a9c, 0xb410ff61,
            0xf20015ad,
        ];
        let iv: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        // Padded 512-bit block for "abc" (16 big-endian u32 words).
        let mut block = [0u32; 16];
        block[0] = 0x6162_6380;
        block[15] = 24; // bit length = 3 * 8

        // --- Path 1: x86 SHA-NI (`sha256msg1`, `sha256msg2`, `sha256rnds2`) ---
        let mut w_x86 = [[0u32; 4]; 16];
        for i in 0..4 {
            w_x86[i] = [
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ];
        }
        for i in 4..16 {
            let m1 = sha256msg1(w_x86[i - 4], w_x86[i - 3]);
            // palignr(w[i-1], w[i-2], 4): [w_{t-7}, w_{t-6}, w_{t-5}, w_{t-4}]
            let w_m7 = [
                w_x86[i - 2][1],
                w_x86[i - 2][2],
                w_x86[i - 2][3],
                w_x86[i - 1][0],
            ];
            let sum = [
                m1[0].wrapping_add(w_m7[0]),
                m1[1].wrapping_add(w_m7[1]),
                m1[2].wrapping_add(w_m7[2]),
                m1[3].wrapping_add(w_m7[3]),
            ];
            w_x86[i] = sha256msg2(sum, w_x86[i - 1]);
        }

        // state0 = [F, E, B, A], state1 = [H, G, D, C]
        let mut state0 = [iv[5], iv[4], iv[1], iv[0]];
        let mut state1 = [iv[7], iv[6], iv[3], iv[2]];
        for grp in 0..16 {
            let wk0 = w_x86[grp][0].wrapping_add(SHA256_K[grp * 4]);
            let wk1 = w_x86[grp][1].wrapping_add(SHA256_K[grp * 4 + 1]);
            let wk2 = w_x86[grp][2].wrapping_add(SHA256_K[grp * 4 + 2]);
            let wk3 = w_x86[grp][3].wrapping_add(SHA256_K[grp * 4 + 3]);
            state1 = sha256rnds2(state1, state0, [wk0, wk1, wk2, wk3]);
            state0 = sha256rnds2(state0, state1, [wk2, wk3, 0, 0]);
        }
        let digest_x86 = [
            state0[3].wrapping_add(iv[0]),
            state0[2].wrapping_add(iv[1]),
            state1[3].wrapping_add(iv[2]),
            state1[2].wrapping_add(iv[3]),
            state0[1].wrapping_add(iv[4]),
            state0[0].wrapping_add(iv[5]),
            state1[1].wrapping_add(iv[6]),
            state1[0].wrapping_add(iv[7]),
        ];
        assert_eq!(digest_x86, expected);

        // --- Path 2: ARMv8 Crypto (`arm_sha256su0`, `arm_sha256su1`, `arm_sha256h`, `arm_sha256h2`) ---
        let mut w_arm = [[0u32; 4]; 16];
        for i in 0..4 {
            w_arm[i] = [
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ];
        }
        for i in 4..16 {
            let t = arm_sha256su0(w_arm[i - 4], w_arm[i - 3]);
            w_arm[i] = arm_sha256su1(t, w_arm[i - 2], w_arm[i - 1]);
        }
        assert_eq!(w_arm, w_x86);

        let mut abcd = [iv[0], iv[1], iv[2], iv[3]];
        let mut efgh = [iv[4], iv[5], iv[6], iv[7]];
        for grp in 0..16 {
            let wk = [
                w_arm[grp][0].wrapping_add(SHA256_K[grp * 4]),
                w_arm[grp][1].wrapping_add(SHA256_K[grp * 4 + 1]),
                w_arm[grp][2].wrapping_add(SHA256_K[grp * 4 + 2]),
                w_arm[grp][3].wrapping_add(SHA256_K[grp * 4 + 3]),
            ];
            let prev_abcd = abcd;
            abcd = arm_sha256h(abcd, efgh, wk);
            efgh = arm_sha256h2(efgh, prev_abcd, wk);
        }
        let digest_arm = [
            abcd[0].wrapping_add(iv[0]),
            abcd[1].wrapping_add(iv[1]),
            abcd[2].wrapping_add(iv[2]),
            abcd[3].wrapping_add(iv[3]),
            efgh[0].wrapping_add(iv[4]),
            efgh[1].wrapping_add(iv[5]),
            efgh[2].wrapping_add(iv[6]),
            efgh[3].wrapping_add(iv[7]),
        ];
        assert_eq!(digest_arm, expected);
    }

    #[test]
    fn icicle_vm_executes_x86_64_aesenc_and_crc32_machine_code() {
        let sleigh_dir = default_sleigh_processors_dir();
        let mut config = Config::from_target_triple("x86_64-none");
        config.enable_jit = false;
        let mut vm = icicle_vm::build_with_path(&config, &sleigh_dir).expect("build x86_64 vm");
        vm.enable_jit = false;
        install_crypto_userops(&mut vm);

        let code_va = 0x10_0000u64;
        // x86-64 machine bytes:
        //   66 0f 38 dc c1     aesenc xmm0, xmm1
        //   f2 0f 38 f1 c7     crc32 eax, edi
        //   f4                 hlt
        let code: &[u8] = &[
            0x66, 0x0f, 0x38, 0xdc, 0xc1, // aesenc xmm0, xmm1
            0xf2, 0x0f, 0x38, 0xf1, 0xc7, // crc32 eax, edi
            0xf4, // hlt
        ];
        assert!(vm.cpu.mem.map_memory_len(
            code_va,
            0x1000,
            Mapping {
                perm: perm::READ | perm::EXEC | perm::INIT,
                value: 0,
            },
        ));
        vm.cpu.mem.write_bytes(code_va, code, perm::NONE).unwrap();
        vm.add_breakpoint(code_va + 10);

        let state: [u8; 16] = [
            0x19, 0x3d, 0xe3, 0xbe, 0xa0, 0xf4, 0xe2, 0x2b, 0x9a, 0xc6, 0x8d, 0x2a, 0xe9, 0xf8,
            0x48, 0x08,
        ];
        let rkey: [u8; 16] = [
            0xa0, 0xfa, 0xfe, 0x17, 0x88, 0x54, 0x2c, 0xb1, 0x23, 0xa3, 0x39, 0x39, 0x2a, 0x6c,
            0x76, 0x05,
        ];

        let xmm0 = vm.cpu.arch.sleigh.get_varnode("XMM0").unwrap();
        let xmm1 = vm.cpu.arch.sleigh.get_varnode("XMM1").unwrap();
        let rax = vm.cpu.arch.sleigh.get_varnode("RAX").unwrap();
        let rdi = vm.cpu.arch.sleigh.get_varnode("RDI").unwrap();

        vm.cpu.write_var(xmm0, u128::from_le_bytes(state));
        vm.cpu.write_var(xmm1, u128::from_le_bytes(rkey));
        vm.cpu.write_reg(rax, 0xffff_ffffu64);
        vm.cpu
            .write_reg(rdi, u64::from(u32::from_le_bytes(*b"1234")));
        vm.cpu.write_pc(code_va);

        let exit = vm.step(100);
        assert_eq!(exit, VmExit::Breakpoint);
        assert_eq!(vm.cpu.read_pc(), code_va + 10);

        let got_aes = vm.cpu.read_var::<u128>(xmm0).to_le_bytes();
        assert_eq!(got_aes, aesenc(state, rkey));

        let got_crc = vm.cpu.read_reg(rax) as u32;
        assert_eq!(
            got_crc,
            crc32_u32(0xffff_ffff, u32::from_le_bytes(*b"1234"))
        );
    }

    #[test]
    fn icicle_vm_executes_aarch64_aese_aesmc_crc32_machine_code() {
        let sleigh_dir = default_sleigh_processors_dir();
        let mut config = Config::from_target_triple("aarch64-none");
        config.enable_jit = false;
        let mut vm = icicle_vm::build_with_path(&config, &sleigh_dir).expect("build aarch64 vm");
        vm.enable_jit = false;
        install_crypto_userops(&mut vm);

        let code_va = 0x10_0000u64;
        // AArch64 machine bytes (little-endian):
        //   4e284820  aese  v0.16b, v1.16b   (Rd=0, Rn=1)
        //   4e286802  aesmc v2.16b, v0.16b   (Rd=2, Rn=0 — tests Rd != Rn!)
        //   1ac15800  crc32cw w0, w0, w1     (Rd=0, Rn=0, Rm=1, Castagnoli)
        //   1ac14842  crc32w  w2, w2, w1     (Rd=2, Rn=2, Rm=1, IEEE)
        //   d4200000  brk #0
        let insns: [u32; 5] = [
            0x4e28_4820,
            0x4e28_6802,
            0x1ac1_5800,
            0x1ac1_4842,
            0xd420_0000,
        ];
        let mut code = Vec::with_capacity(insns.len() * 4);
        for w in insns {
            code.extend_from_slice(&w.to_le_bytes());
        }
        assert!(vm.cpu.mem.map_memory_len(
            code_va,
            0x1000,
            Mapping {
                perm: perm::READ | perm::EXEC | perm::INIT,
                value: 0,
            },
        ));
        vm.cpu.mem.write_bytes(code_va, &code, perm::NONE).unwrap();
        vm.add_breakpoint(code_va + 16);

        let state: [u8; 16] = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let rkey: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];

        let q0 = vm.cpu.arch.sleigh.get_varnode("q0").unwrap();
        let q1 = vm.cpu.arch.sleigh.get_varnode("q1").unwrap();
        let q2 = vm.cpu.arch.sleigh.get_varnode("q2").unwrap();
        let x0 = vm.cpu.arch.sleigh.get_varnode("x0").unwrap();
        let x1 = vm.cpu.arch.sleigh.get_varnode("x1").unwrap();
        let x2 = vm.cpu.arch.sleigh.get_varnode("x2").unwrap();

        vm.cpu.write_var(q0, u128::from_le_bytes(state));
        vm.cpu.write_var(q1, u128::from_le_bytes(rkey));
        // Poison q2 so `aesmc v2.16b, v0.16b` proves it reads v0 (Rn), not v2 (Rd).
        vm.cpu.write_var(q2, u128::from_le_bytes([0xaa; 16]));
        vm.cpu.write_reg(x0, 0xffff_ffffu64);
        vm.cpu
            .write_reg(x1, u64::from(u32::from_le_bytes(*b"1234")));
        vm.cpu.write_reg(x2, 0xffff_ffffu64);
        vm.cpu.write_pc(code_va);

        let exit = vm.step(100);
        assert_eq!(exit, VmExit::Breakpoint);
        assert_eq!(vm.cpu.read_pc(), code_va + 16);

        let expected_aese = arm_aese(state, rkey);
        let expected_aesmc = arm_aesmc(expected_aese);
        assert_eq!(vm.cpu.read_var::<u128>(q0).to_le_bytes(), expected_aese);
        assert_eq!(vm.cpu.read_var::<u128>(q2).to_le_bytes(), expected_aesmc);
        assert_eq!(
            vm.cpu.read_reg(x0) as u32,
            arm_crc32cw(0xffff_ffff, u32::from_le_bytes(*b"1234"))
        );
        assert_eq!(
            vm.cpu.read_reg(x2) as u32,
            arm_crc32w(0xffff_ffff, u32::from_le_bytes(*b"1234"))
        );
    }

    #[test]
    fn icicle_vm_executes_x86_64_pclmulqdq_shani_and_aeskeygenassist() {
        let sleigh_dir = default_sleigh_processors_dir();
        let mut config = Config::from_target_triple("x86_64-none");
        config.enable_jit = false;
        let mut vm = icicle_vm::build_with_path(&config, &sleigh_dir).expect("build x86_64 vm");
        vm.enable_jit = false;
        install_crypto_userops(&mut vm);

        let code_va = 0x10_0000u64;
        //   66 0f 3a 44 c1 00   pclmulqdq xmm0, xmm1, 0x00
        //   66 0f 3a df d9 01   aeskeygenassist xmm3, xmm1, 0x01
        //   0f 38 cc d4         sha256msg1 xmm2, xmm4
        //   0f 38 cb ec         sha256rnds2 xmm5, xmm4, xmm0
        //   f4                  hlt
        let code: &[u8] = &[
            0x66, 0x0f, 0x3a, 0x44, 0xc1, 0x00, // pclmulqdq xmm0, xmm1, 0x00
            0x66, 0x0f, 0x3a, 0xdf, 0xd9, 0x01, // aeskeygenassist xmm3, xmm1, 0x01
            0x0f, 0x38, 0xcc, 0xd4, // sha256msg1 xmm2, xmm4
            0x0f, 0x38, 0xcb, 0xec, // sha256rnds2 xmm5, xmm4, xmm0
            0xf4, // hlt
        ];
        assert!(vm.cpu.mem.map_memory_len(
            code_va,
            0x1000,
            Mapping {
                perm: perm::READ | perm::EXEC | perm::INIT,
                value: 0,
            },
        ));
        vm.cpu.mem.write_bytes(code_va, code, perm::NONE).unwrap();
        vm.add_breakpoint(code_va + (code.len() as u64) - 1);

        let xmm0 = vm.cpu.arch.sleigh.get_varnode("XMM0").unwrap();
        let xmm1 = vm.cpu.arch.sleigh.get_varnode("XMM1").unwrap();
        let xmm2 = vm.cpu.arch.sleigh.get_varnode("XMM2").unwrap();
        let xmm3 = vm.cpu.arch.sleigh.get_varnode("XMM3").unwrap();
        let xmm4 = vm.cpu.arch.sleigh.get_varnode("XMM4").unwrap();
        let xmm5 = vm.cpu.arch.sleigh.get_varnode("XMM5").unwrap();

        let a: u128 = 0x1122_3344_5566_7788_0123_4567_89ab_cdef;
        let b: u128 = 0x2b7e_1516_28ae_d2a6_abf7_1588_09cf_4f3c;
        let w0_3 = [0x6162_6380u32, 0, 0, 0];
        let w4_7 = [0x1111_2222u32, 0x3333_4444, 0x5555_6666, 0x7777_8888];
        let st1 = [0x5be0_cd19u32, 0x1f83_d9ab, 0xa54f_f53a, 0x3c6e_f372];

        vm.cpu.write_var(xmm0, a);
        vm.cpu.write_var(xmm1, b);
        vm.cpu.write_var(xmm2, u32x4_to_u128(w0_3));
        vm.cpu.write_var(xmm4, u32x4_to_u128(w4_7));
        vm.cpu.write_var(xmm5, u32x4_to_u128(st1));
        vm.cpu.write_pc(code_va);

        let exit = vm.step(200);
        assert_eq!(exit, VmExit::Breakpoint);

        let expected_clmul = pclmulqdq(a, b, 0x00);
        assert_eq!(vm.cpu.read_var::<u128>(xmm0), expected_clmul);
        assert_eq!(
            vm.cpu.read_var::<u128>(xmm3).to_le_bytes(),
            aeskeygenassist(b.to_le_bytes(), 0x01)
        );
        assert_eq!(
            u128_to_u32x4(vm.cpu.read_var::<u128>(xmm2)),
            sha256msg1(w0_3, w4_7)
        );
        assert_eq!(
            u128_to_u32x4(vm.cpu.read_var::<u128>(xmm5)),
            sha256rnds2(st1, w4_7, u128_to_u32x4(expected_clmul))
        );
    }

    #[test]
    fn icicle_vm_executes_aarch64_pmull_and_sha256_machine_code() {
        let sleigh_dir = default_sleigh_processors_dir();
        let mut config = Config::from_target_triple("aarch64-none");
        config.enable_jit = false;
        let mut vm = icicle_vm::build_with_path(&config, &sleigh_dir).expect("build aarch64 vm");
        vm.enable_jit = false;
        install_crypto_userops(&mut vm);

        let code_va = 0x10_0000u64;
        //   0ee2e020  pmull     v0.1q, v1.1d, v2.1d
        //   4ee2e023  pmull2    v3.1q, v1.2d, v2.2d
        //   5e0640a4  sha256h   q4, q5, v6.4s        (Rd=4, Rn=5, Rm=6)
        //   5e0650e5  sha256h2  q5, q7, v6.4s        (Rd=5, Rn=7, Rm=6)
        //   5e282908  sha256su0 v8.4s, v8.4s         (Rd=8, Rn=8)
        //   5e0a6128  sha256su1 v8.4s, v9.4s, v10.4s (Rd=8, Rn=9, Rm=10)
        //   d4200000  brk #0
        let insns: [u32; 7] = [
            0x0ee2_e020,
            0x4ee2_e023,
            0x5e06_40a4,
            0x5e06_50e5,
            0x5e28_2908,
            0x5e0a_6128,
            0xd420_0000,
        ];
        let mut code = Vec::with_capacity(insns.len() * 4);
        for w in insns {
            code.extend_from_slice(&w.to_le_bytes());
        }
        assert!(vm.cpu.mem.map_memory_len(
            code_va,
            0x1000,
            Mapping {
                perm: perm::READ | perm::EXEC | perm::INIT,
                value: 0,
            },
        ));
        vm.cpu.mem.write_bytes(code_va, &code, perm::NONE).unwrap();
        vm.add_breakpoint(code_va + 24);

        let q = |vm: &Vm, name: &str| vm.cpu.arch.sleigh.get_varnode(name).unwrap();
        let v1_val: u128 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;
        let v2_val: u128 = 0x1357_9bdf_2468_ace0_0eca_8642_fdb9_7531;
        let abcd = [0x6a09e667u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a];
        let efgh = [0x510e527fu32, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
        let wk = [0xa3ec_9318u32, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5];
        let w0_3 = [0x6162_6380u32, 0, 0, 0];
        let w8_11 = [1, 2, 3, 4];
        let w12_15 = [5, 6, 7, 24];

        vm.cpu.write_var(q(&vm, "q1"), v1_val);
        vm.cpu.write_var(q(&vm, "q2"), v2_val);
        vm.cpu.write_var(q(&vm, "q4"), u32x4_to_u128(abcd));
        vm.cpu.write_var(q(&vm, "q5"), u32x4_to_u128(efgh));
        vm.cpu.write_var(q(&vm, "q6"), u32x4_to_u128(wk));
        vm.cpu.write_var(q(&vm, "q7"), u32x4_to_u128(abcd));
        vm.cpu.write_var(q(&vm, "q8"), u32x4_to_u128(w0_3));
        vm.cpu.write_var(q(&vm, "q9"), u32x4_to_u128(w8_11));
        vm.cpu.write_var(q(&vm, "q10"), u32x4_to_u128(w12_15));
        vm.cpu.write_pc(code_va);

        let exit = vm.step(100);
        assert_eq!(exit, VmExit::Breakpoint);

        assert_eq!(
            vm.cpu.read_var::<u128>(q(&vm, "q0")),
            arm_pmull(v1_val as u64, v2_val as u64)
        );
        assert_eq!(
            vm.cpu.read_var::<u128>(q(&vm, "q3")),
            arm_pmull2(v1_val, v2_val)
        );
        assert_eq!(
            u128_to_u32x4(vm.cpu.read_var::<u128>(q(&vm, "q4"))),
            arm_sha256h(abcd, efgh, wk)
        );
        assert_eq!(
            u128_to_u32x4(vm.cpu.read_var::<u128>(q(&vm, "q5"))),
            arm_sha256h2(efgh, abcd, wk)
        );
        let expected_su = arm_sha256su1(arm_sha256su0(w0_3, w0_3), w8_11, w12_15);
        assert_eq!(
            u128_to_u32x4(vm.cpu.read_var::<u128>(q(&vm, "q8"))),
            expected_su
        );
    }

    #[test]
    fn x86_sse_integer_simd_reference_vectors() {
        // psllw: normal shifts and count >= 16 -> 0
        let v_w: u128 = 0x8001_ffff_0123_4567_89ab_cdef_00ff_1234;
        assert_eq!(
            x86_psllw_128(v_w, 3),
            0x0008_fff8_0918_2b38_4d58_6f78_07f8_91a0
        );
        assert_eq!(x86_psllw_128(v_w, 16), 0);
        assert_eq!(x86_psllw_128(v_w, 64), 0);
        assert_eq!(
            x86_psllw_64(0x8001_00ff_1234_ffff, 4),
            0x0010_0ff0_2340_fff0
        );
        assert_eq!(x86_psllw_64(0x8001_00ff_1234_ffff, 16), 0);

        // psraw: sign-extending right shift and saturation at count >= 15
        assert_eq!(
            x86_psraw_128(0x8000_7fff_fffe_0004_c000_4000_ffff_0001, 2),
            0xe000_1fff_ffff_0001_f000_1000_ffff_0000
        );
        assert_eq!(
            x86_psraw_128(0x8000_7fff_fffe_0004_c000_4000_ffff_0001, 15),
            0xffff_0000_ffff_0000_ffff_0000_ffff_0000
        );
        assert_eq!(
            x86_psraw_128(0x8000_7fff_fffe_0004_c000_4000_ffff_0001, 99),
            0xffff_0000_ffff_0000_ffff_0000_ffff_0000
        );
        assert_eq!(
            x86_psraw_64(0x8000_7fff_fffe_0004, 16),
            0xffff_0000_ffff_0000
        );

        // pshufb: permutation, modulo masking, and bit-7 zeroing (128-bit & 64-bit)
        let src16: [u8; 16] = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ];
        let ctrl16: [u8; 16] = [
            0x0f, 0x80, 0x13, 0x00, 0xff, 0x07, 0x08, 0x7f, 0x01, 0x02, 0x81, 0x0e, 0x05, 0x04,
            0x0c, 0x0d,
        ];
        assert_eq!(
            x86_pshufb_128(src16, ctrl16),
            [
                0x1f, 0x00, 0x13, 0x10, 0x00, 0x17, 0x18, 0x1f, 0x11, 0x12, 0x00, 0x1e, 0x15, 0x14,
                0x1c, 0x1d,
            ]
        );
        assert_eq!(
            x86_pshufb_64(
                [0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7],
                [0x07, 0x80, 0x0f, 0x00, 0xfe, 0x03, 0x09, 0x05]
            ),
            [0xa7, 0x00, 0xa7, 0xa0, 0x00, 0xa3, 0xa1, 0xa5]
        );

        // pmovzxbw / pmovsxbw and siblings
        assert_eq!(
            x86_pmovzxbw(0x807f_ff01_fe02_8100),
            0x0080_007f_00ff_0001_00fe_0002_0081_0000
        );
        assert_eq!(
            x86_pmovsxbw(0x807f_ff01_fe02_8100),
            0xff80_007f_ffff_0001_fffe_0002_ff81_0000
        );
        assert_eq!(
            x86_pmovzxbd(0x807f_ff01),
            0x0000_0080_0000_007f_0000_00ff_0000_0001
        );
        assert_eq!(
            x86_pmovsxbd(0x807f_ff01),
            0xffff_ff80_0000_007f_ffff_ffff_0000_0001
        );
        assert_eq!(
            x86_pmovzxbq(0x807f),
            0x0000_0000_0000_0080_0000_0000_0000_007f
        );
        assert_eq!(
            x86_pmovsxbq(0x807f),
            0xffff_ffff_ffff_ff80_0000_0000_0000_007f
        );
        assert_eq!(
            x86_pmovzxwd(0x8000_7fff_ffff_0001),
            0x0000_8000_0000_7fff_0000_ffff_0000_0001
        );
        assert_eq!(
            x86_pmovsxwd(0x8000_7fff_ffff_0001),
            0xffff_8000_0000_7fff_ffff_ffff_0000_0001
        );
        assert_eq!(
            x86_pmovzxwq(0x8000_7fff),
            0x0000_0000_0000_8000_0000_0000_0000_7fff
        );
        assert_eq!(
            x86_pmovsxwq(0x8000_7fff),
            0xffff_ffff_ffff_8000_0000_0000_0000_7fff
        );
        assert_eq!(
            x86_pmovzxdq(0x8000_0000_7fff_ffff),
            0x0000_0000_8000_0000_0000_0000_7fff_ffff
        );
        assert_eq!(
            x86_pmovsxdq(0x8000_0000_7fff_ffff),
            0xffff_ffff_8000_0000_0000_0000_7fff_ffff
        );

        // pmulld / pmuldq / pmulhw / pmulhuw
        let ma = u32x4_to_u128([3, 0xffff_fffe, 0x1_0001, 0x8000_0000]);
        let mb = u32x4_to_u128([7, 5, 0x1_0001, 3]);
        assert_eq!(
            u128_to_u32x4(x86_pmulld(ma, mb)),
            [21, (-10i32) as u32, 0x0002_0001, 0x8000_0000]
        );
        // pmuldq uses EVEN dwords 0 and 2 (signed): 3*7=21, (-2)*(-5)=10
        let dq_a = u32x4_to_u128([3, 0xdead_beef, (-2i32) as u32, 0xcafe_babe]);
        let dq_b = u32x4_to_u128([7, 0x1111_2222, (-5i32) as u32, 0x3333_4444]);
        let dq_out = x86_pmuldq(dq_a, dq_b);
        assert_eq!(dq_out as u64, 21);
        assert_eq!((dq_out >> 64) as u64, 10);

        // pmulhuw / pmulhw
        let hw_a: u128 = 0x8000_ffff_4000_0002_0000_0000_0000_0000;
        let hw_b: u128 = 0x8000_ffff_4000_0003_0000_0000_0000_0000;
        // lane 7: unsigned 0x8000*0x8000 = 0x4000_0000 -> 0x4000; signed (-32768)*(-32768) = +0x4000_0000 -> 0x4000
        // lane 6: unsigned 0xffff*0xffff = 0xfffe_0001 -> 0xfffe; signed (-1)*(-1) = 1 -> 0x0000
        // lane 5: 0x4000*0x4000 = 0x1000_0000 -> 0x1000
        // lane 4: 2*3 = 6 -> 0x0000
        assert_eq!(
            x86_pmulhuw_128(hw_a, hw_b),
            0x4000_fffe_1000_0000_0000_0000_0000_0000
        );
        assert_eq!(
            x86_pmulhw_128(hw_a, hw_b),
            0x4000_0000_1000_0000_0000_0000_0000_0000
        );

        // packsswb / packssdw / packusdw
        let p_a = u32x4_to_u128([(-10i32) as u32, 0, 70_000, 1234]);
        let p_b = u32x4_to_u128([65_535, (-100_000i32) as u32, 32_768, 42]);
        assert_eq!(
            x86_packusdw(p_a, p_b),
            u128::from_le_bytes([
                0x00, 0x00, // -10 -> 0
                0x00, 0x00, // 0 -> 0
                0xff, 0xff, // 70000 -> 0xffff
                0xd2, 0x04, // 1234 -> 0x04d2
                0xff, 0xff, // 65535 -> 0xffff
                0x00, 0x00, // -100000 -> 0
                0x00, 0x80, // 32768 -> 0x8000
                0x2a, 0x00, // 42 -> 0x002a
            ])
        );
        assert_eq!(
            x86_packssdw_128(p_a, p_b),
            u128::from_le_bytes([
                0xf6, 0xff, // -10
                0x00, 0x00, // 0
                0xff, 0x7f, // 70000 -> 32767
                0xd2, 0x04, // 1234
                0xff, 0x7f, // 65535 -> 32767
                0x00, 0x80, // -100000 -> -32768
                0xff, 0x7f, // 32768 -> 32767
                0x2a, 0x00, // 42
            ])
        );
        assert_eq!(
            x86_packsswb_64(0x0080_ff7f_007f_ff80, 0x0000_0001_ffff_7fff),
            u64::from_le_bytes([
                0x80, // -128 -> -128
                0x7f, // +127 -> +127
                0x80, // -129 -> -128
                0x7f, // +128 -> +127
                0x7f, // +32767 -> +127
                0xff, // -1 -> -1
                0x01, // +1 -> +1
                0x00, // 0 -> 0
            ])
        );

        // pblendw / pblendvb
        let ba: u128 = 0xaaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa;
        let bb: u128 = 0x1111_2222_3333_4444_5555_6666_7777_8888;
        assert_eq!(
            x86_pblendw(ba, bb, 0b1010_0101),
            0x1111_aaaa_3333_aaaa_aaaa_6666_aaaa_8888
        );
        let bmask = u128::from_le_bytes([
            0x80, 0x00, 0xff, 0x7f, 0x00, 0x80, 0x00, 0x00, 0x81, 0x01, 0x80, 0x7e, 0x00, 0x00,
            0xff, 0x80,
        ]);
        assert_eq!(
            x86_pblendvb(ba, bb, bmask),
            u128::from_le_bytes([
                0x88, 0xaa, 0x77, 0xaa, 0xaa, 0x66, 0xaa, 0xaa, 0x44, 0xaa, 0x33, 0xaa, 0xaa, 0xaa,
                0x11, 0x11,
            ])
        );
    }

    #[test]
    fn icicle_vm_executes_x86_64_sse_integer_simd_machine_code() {
        let sleigh_dir = default_sleigh_processors_dir();
        let mut config = Config::from_target_triple("x86_64-none");
        config.enable_jit = false;
        let mut vm = icicle_vm::build_with_path(&config, &sleigh_dir).expect("build x86_64 vm");
        vm.enable_jit = false;
        install_crypto_userops(&mut vm);

        let code_va = 0x10_0000u64;
        // Machine bytes for x86-64 SSE2/SSSE3/SSE4.1:
        //   66 0f 71 f1 03       psllw    xmm1, 3
        //   66 0f 71 f2 10       psllw    xmm2, 16        (count >= 16 -> 0)
        //   66 0f 71 e3 02       psraw    xmm3, 2
        //   66 0f 38 00 e5       pshufb   xmm4, xmm5
        //   66 0f 38 30 f7       pmovzxbw xmm6, xmm7      (xmm6 poisoned before!)
        //   66 0f 38 20 ff       pmovsxbw xmm7, xmm7      (in-place dst == src!)
        //   66 45 0f 38 40 c1    pmulld   xmm8, xmm9
        //   66 45 0f e4 d3       pmulhuw  xmm10, xmm11
        //   66 45 0f 38 2b e5    packusdw xmm12, xmm13
        //   66 45 0f 3a 0e f7 a5 pblendw  xmm14, xmm15, 0xa5
        //   66 45 0f 38 10 fd    pblendvb xmm15, xmm13    (implicit XMM0 mask)
        //   f4                   hlt
        let code: &[u8] = &[
            0x66, 0x0f, 0x71, 0xf1, 0x03, // psllw xmm1, 3
            0x66, 0x0f, 0x71, 0xf2, 0x10, // psllw xmm2, 16
            0x66, 0x0f, 0x71, 0xe3, 0x02, // psraw xmm3, 2
            0x66, 0x0f, 0x38, 0x00, 0xe5, // pshufb xmm4, xmm5
            0x66, 0x0f, 0x38, 0x30, 0xf7, // pmovzxbw xmm6, xmm7
            0x66, 0x0f, 0x38, 0x20, 0xff, // pmovsxbw xmm7, xmm7
            0x66, 0x45, 0x0f, 0x38, 0x40, 0xc1, // pmulld xmm8, xmm9
            0x66, 0x45, 0x0f, 0xe4, 0xd3, // pmulhuw xmm10, xmm11
            0x66, 0x45, 0x0f, 0x38, 0x2b, 0xe5, // packusdw xmm12, xmm13
            0x66, 0x45, 0x0f, 0x3a, 0x0e, 0xf7, 0xa5, // pblendw xmm14, xmm15, 0xa5
            0x66, 0x45, 0x0f, 0x38, 0x10, 0xfd, // pblendvb xmm15, xmm13 (<xmm0>)
            0xf4, // hlt
        ];
        assert!(vm.cpu.mem.map_memory_len(
            code_va,
            0x1000,
            Mapping {
                perm: perm::READ | perm::EXEC | perm::INIT,
                value: 0,
            },
        ));
        vm.cpu.mem.write_bytes(code_va, code, perm::NONE).unwrap();
        vm.add_breakpoint(code_va + (code.len() as u64) - 1);

        let xmm = |vm: &Vm, name: &str| vm.cpu.arch.sleigh.get_varnode(name).unwrap();

        let v0_mask = u128::from_le_bytes([
            0x80, 0x00, 0xff, 0x7f, 0x00, 0x80, 0x00, 0x00, 0x81, 0x01, 0x80, 0x7e, 0x00, 0x00,
            0xff, 0x80,
        ]);
        let v1: u128 = 0x8001_ffff_0123_4567_89ab_cdef_00ff_1234;
        let v2: u128 = 0xdead_beef_cafe_babe_0123_4567_89ab_cdef;
        let v3: u128 = 0x8000_7fff_fffe_0004_c000_4000_ffff_0001;
        let v4: [u8; 16] = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ];
        let v5: [u8; 16] = [
            0x0f, 0x80, 0x13, 0x00, 0xff, 0x07, 0x08, 0x7f, 0x01, 0x02, 0x81, 0x0e, 0x05, 0x04,
            0x0c, 0x0d,
        ];
        let v6_poison: u128 = 0xaaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa;
        let v7: u128 = 0x1122_3344_5566_7788_807f_ff01_fe02_8100;
        let v8 = u32x4_to_u128([3, 0xffff_fffe, 0x1_0001, 0x8000_0000]);
        let v9 = u32x4_to_u128([7, 5, 0x1_0001, 3]);
        let v10: u128 = 0x8000_ffff_4000_0002_0000_0000_0000_0000;
        let v11: u128 = 0x8000_ffff_4000_0003_0000_0000_0000_0000;
        let v12 = u32x4_to_u128([(-10i32) as u32, 0, 70_000, 1234]);
        let v13 = u32x4_to_u128([65_535, (-100_000i32) as u32, 32_768, 42]);
        let v14: u128 = 0xaaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa;
        let v15: u128 = 0x1111_2222_3333_4444_5555_6666_7777_8888;

        vm.cpu.write_var(xmm(&vm, "XMM0"), v0_mask);
        vm.cpu.write_var(xmm(&vm, "XMM1"), v1);
        vm.cpu.write_var(xmm(&vm, "XMM2"), v2);
        vm.cpu.write_var(xmm(&vm, "XMM3"), v3);
        vm.cpu.write_var(xmm(&vm, "XMM4"), u128::from_le_bytes(v4));
        vm.cpu.write_var(xmm(&vm, "XMM5"), u128::from_le_bytes(v5));
        vm.cpu.write_var(xmm(&vm, "XMM6"), v6_poison);
        vm.cpu.write_var(xmm(&vm, "XMM7"), v7);
        vm.cpu.write_var(xmm(&vm, "XMM8"), v8);
        vm.cpu.write_var(xmm(&vm, "XMM9"), v9);
        vm.cpu.write_var(xmm(&vm, "XMM10"), v10);
        vm.cpu.write_var(xmm(&vm, "XMM11"), v11);
        vm.cpu.write_var(xmm(&vm, "XMM12"), v12);
        vm.cpu.write_var(xmm(&vm, "XMM13"), v13);
        vm.cpu.write_var(xmm(&vm, "XMM14"), v14);
        vm.cpu.write_var(xmm(&vm, "XMM15"), v15);
        vm.cpu.write_pc(code_va);

        let exit = vm.step(200);
        assert_eq!(exit, VmExit::Breakpoint);

        assert_eq!(
            vm.cpu.read_var::<u128>(xmm(&vm, "XMM1")),
            x86_psllw_128(v1, 3)
        );
        assert_eq!(vm.cpu.read_var::<u128>(xmm(&vm, "XMM2")), 0);
        assert_eq!(
            vm.cpu.read_var::<u128>(xmm(&vm, "XMM3")),
            x86_psraw_128(v3, 2)
        );
        assert_eq!(
            vm.cpu.read_var::<u128>(xmm(&vm, "XMM4")).to_le_bytes(),
            x86_pshufb_128(v4, v5)
        );
        assert_eq!(
            vm.cpu.read_var::<u128>(xmm(&vm, "XMM6")),
            x86_pmovzxbw(v7 as u64)
        );
        assert_eq!(
            vm.cpu.read_var::<u128>(xmm(&vm, "XMM7")),
            x86_pmovsxbw(v7 as u64)
        );
        assert_eq!(
            vm.cpu.read_var::<u128>(xmm(&vm, "XMM8")),
            x86_pmulld(v8, v9)
        );
        assert_eq!(
            vm.cpu.read_var::<u128>(xmm(&vm, "XMM10")),
            x86_pmulhuw_128(v10, v11)
        );
        assert_eq!(
            vm.cpu.read_var::<u128>(xmm(&vm, "XMM12")),
            x86_packusdw(v12, v13)
        );
        assert_eq!(
            vm.cpu.read_var::<u128>(xmm(&vm, "XMM14")),
            x86_pblendw(v14, v15, 0xa5)
        );
        assert_eq!(
            vm.cpu.read_var::<u128>(xmm(&vm, "XMM15")),
            x86_pblendvb(v15, v13, v0_mask)
        );
    }
}
