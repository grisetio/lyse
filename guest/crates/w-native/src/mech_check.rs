#![forbid(unsafe_code)]

//! Write-time mechanical checks in Zone 2A (`docs/ARCHITECTURE.md` §4.4).
//!
//! - `sig`: ABI arity check via live-in register analysis (SysV AMD64, AAPCS64, Win64, AAPCS32
//!   core registers) or stack argument slot analysis (i386 cdecl).
//! - `type`: C struct/union/enum field offset check against observed non-stack memory displacements
//!   (LP64, LLP64, and the ILP32 models of i386 SysV, i386 MSVC, and AAPCS32).
//! - `const`: direct virtual-address byte comparison via the T0 segment mapping (including `.bss`).
//!
//! All results are strictly typed [`MechCheckResult`] records with numeric reason codes;
//! zero raw target prose is ever returned (`INV-RED-5`).

use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{
    Decoder as IcedDecoder, DecoderOptions, InstructionInfoFactory, Mnemonic as IcedMnemonic,
    OpAccess, OpKind, Register as IcedReg,
};
use lyse_disasm::{Analysis, CallKind as DisasmCallKind, Function, Isa};
use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::claim::{ClaimKind, ClaimValue, ConstClaimValue};
use lyse_proto::wire::MechCheckResult;
use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv7::{InstDecoder as A32Decoder, Opcode as A32Opcode, Operand as A32Operand};
use yaxpeax_arm::armv8::a64::{
    InstDecoder as ArmDecoder, Opcode as ArmOpcode, Operand as ArmOperand, SIMDSizeCode,
};

use crate::t0::{T0Output, read_virtual_bytes};

/// Typed reason codes for [`MechCheckResult::reason_code`].
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MechReason {
    Ok = 0,
    UnsupportedClaimKind = 1,
    FunctionNotFound = 2,
    InvalidSyntax = 3,
    SigArityTooLow = 10,
    SigArityTooHigh = 11,
    TypeNoMemAccessObserved = 20,
    TypeOffsetMismatch = 21,
    ConstOutOfBounds = 30,
    ConstBytesMismatch = 31,
}

impl MechReason {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Abi {
    SysvAmd64,
    Win64,
    Aapcs64,
    /// i386 System V `cdecl`: every argument on the stack, 8-byte scalars 4-byte aligned.
    Cdecl32Sysv,
    /// i386 Microsoft `cdecl`: every argument on the stack, 8-byte scalars 8-byte aligned.
    Cdecl32Msvc,
    /// AAPCS32: the first four argument words in `r0`..`r3`. With `hard_float` (VFP calling
    /// convention, `EF_ARM_ABI_FLOAT_HARD`) floating-point arguments travel in VFP registers and
    /// are not checked; otherwise (base standard / softfp) they take core registers too.
    Aapcs32 {
        hard_float: bool,
    },
}

/// C data model: type sizes and alignments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataModel {
    /// `long` and pointers are 8 bytes (SysV AMD64, AAPCS64).
    Lp64,
    /// `long` is 4 bytes, pointers 8 (Win64).
    Llp64,
    /// `int`, `long`, and pointers are 4 bytes; `long long` and `double` are aligned to
    /// `i64_align`; `long double` is `long_double` bytes with that size's alignment capped at
    /// `i64_align`.
    Ilp32 { i64_align: u64, long_double: u64 },
}

impl DataModel {
    const fn ptr_size(self) -> u64 {
        match self {
            Self::Lp64 | Self::Llp64 => 8,
            Self::Ilp32 { .. } => 4,
        }
    }

    const fn long_size(self) -> u64 {
        match self {
            Self::Lp64 => 8,
            Self::Llp64 | Self::Ilp32 { .. } => 4,
        }
    }

    const fn i64_align(self) -> u64 {
        match self {
            Self::Lp64 | Self::Llp64 => 8,
            Self::Ilp32 { i64_align, .. } => i64_align,
        }
    }

    /// `(size, align)` of `long double`.
    const fn long_double(self) -> (u64, u64) {
        match self {
            Self::Lp64 | Self::Llp64 => (16, 16),
            Self::Ilp32 {
                i64_align,
                long_double,
            } => (long_double, i64_align),
        }
    }
}

/// `e_flags` bit of an ELF32 ARM image built for the VFP calling convention.
const EF_ARM_ABI_FLOAT_HARD: u32 = 0x400;

impl Abi {
    fn for_format(format: TargetFormatIsa, slice_bytes: &[u8]) -> Option<Self> {
        match format {
            TargetFormatIsa::ElfX86_64 | TargetFormatIsa::MachoX86_64 => Some(Self::SysvAmd64),
            TargetFormatIsa::PeX86_64 => Some(Self::Win64),
            TargetFormatIsa::ElfAarch64
            | TargetFormatIsa::MachoArm64
            | TargetFormatIsa::MachoArm64e => Some(Self::Aapcs64),
            TargetFormatIsa::ElfX86 => Some(Self::Cdecl32Sysv),
            TargetFormatIsa::PeX86 => Some(Self::Cdecl32Msvc),
            TargetFormatIsa::ElfArm32 => {
                // ELF32 header: `e_flags` at offset 36 (little-endian; `ElfArm32` is LE only).
                let e_flags = slice_bytes
                    .get(36..40)
                    .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
                Some(Self::Aapcs32 {
                    hard_float: e_flags & EF_ARM_ABI_FLOAT_HARD != 0,
                })
            }
            // No native disassembler: `sig` and `type` cannot be checked.
            TargetFormatIsa::ElfRiscv64
            | TargetFormatIsa::ElfRiscv32
            | TargetFormatIsa::ElfMips => None,
            TargetFormatIsa::Other | TargetFormatIsa::AndroidApk | TargetFormatIsa::IosIpa => None,
        }
    }

    const fn data_model(self) -> DataModel {
        match self {
            Self::SysvAmd64 | Self::Aapcs64 => DataModel::Lp64,
            Self::Win64 => DataModel::Llp64,
            Self::Cdecl32Sysv => DataModel::Ilp32 {
                i64_align: 4,
                long_double: 12,
            },
            Self::Cdecl32Msvc | Self::Aapcs32 { .. } => DataModel::Ilp32 {
                i64_align: 8,
                long_double: 8,
            },
        }
    }

    const fn max_int_regs(self) -> usize {
        match self {
            Self::SysvAmd64 => 6,
            Self::Win64 | Self::Aapcs32 { .. } => 4,
            Self::Aapcs64 => 8,
            Self::Cdecl32Sysv | Self::Cdecl32Msvc => 0,
        }
    }

    const fn max_fp_regs(self) -> usize {
        match self {
            Self::SysvAmd64 => 8,
            Self::Win64 => 4,
            Self::Aapcs64 => 8,
            Self::Cdecl32Sysv | Self::Cdecl32Msvc | Self::Aapcs32 { .. } => 0,
        }
    }
}

/// Dispatch a Zone 2A mechanical check against T0+T1 analysis state.
///
/// `analysis` is `None` for a slice without a native disassembler; `sig` and `type` then report
/// [`MechReason::UnsupportedClaimKind`] and `const` still runs.
pub fn run_mech_check(
    t0: &T0Output,
    analysis: Option<&Analysis>,
    slice_bytes: &[u8],
    entry_va: u64,
    claim_kind: ClaimKind,
    value: &ClaimValue,
) -> MechCheckResult {
    if value.kind() != claim_kind {
        return MechCheckResult {
            passed: false,
            reason_code: MechReason::InvalidSyntax.as_u16(),
            checked_items: 0,
        };
    }

    match value {
        ClaimValue::Sig(sig_str) => check_sig(t0.format, slice_bytes, analysis, entry_va, sig_str),
        ClaimValue::Type(type_str) => {
            check_type(t0.format, slice_bytes, analysis, entry_va, type_str)
        }
        ClaimValue::Const(c) => check_const(t0, slice_bytes, c),
        ClaimValue::Name(_) | ClaimValue::Impl(_) | ClaimValue::Note(_) => MechCheckResult {
            passed: false,
            reason_code: MechReason::UnsupportedClaimKind.as_u16(),
            checked_items: 0,
        },
    }
}

// ===========================================================================
// 1. `const` byte constant check
// ===========================================================================

fn check_const(t0: &T0Output, slice_bytes: &[u8], claim: &ConstClaimValue) -> MechCheckResult {
    if claim.validate().is_err() {
        return MechCheckResult {
            passed: false,
            reason_code: MechReason::InvalidSyntax.as_u16(),
            checked_items: 0,
        };
    }
    let Some(actual) = read_virtual_bytes(&t0.segs, slice_bytes, claim.va, claim.len as usize)
    else {
        return MechCheckResult {
            passed: false,
            reason_code: MechReason::ConstOutOfBounds.as_u16(),
            checked_items: 0,
        };
    };
    if actual == claim.bytes {
        MechCheckResult {
            passed: true,
            reason_code: MechReason::Ok.as_u16(),
            checked_items: claim.len,
        }
    } else {
        MechCheckResult {
            passed: false,
            reason_code: MechReason::ConstBytesMismatch.as_u16(),
            checked_items: claim.len,
        }
    }
}

// ===========================================================================
// Minimal C subset parser shared by `sig` and `type` checks
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok<'a> {
    Ident(&'a str),
    Int(&'a str),
    Star,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Colon,
    Eq,
    Minus,
    Ellipsis,
}

fn lex_c(input: &str) -> Option<Vec<Tok<'_>>> {
    let b = input.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b' ' | b'\t' | b'\n' | b'\r' => i += 1,
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                i += 1;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                out.push(Tok::Ident(&input[start..i]));
            }
            c if c.is_ascii_digit() => {
                let start = i;
                if c == b'0' && i + 1 < b.len() && (b[i + 1] == b'x' || b[i + 1] == b'X') {
                    i += 2;
                    while i < b.len() && b[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                } else {
                    while i < b.len() && b[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                out.push(Tok::Int(&input[start..i]));
            }
            b'*' => {
                out.push(Tok::Star);
                i += 1;
            }
            b'(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            b'{' => {
                out.push(Tok::LBrace);
                i += 1;
            }
            b'}' => {
                out.push(Tok::RBrace);
                i += 1;
            }
            b'[' => {
                out.push(Tok::LBracket);
                i += 1;
            }
            b']' => {
                out.push(Tok::RBracket);
                i += 1;
            }
            b',' => {
                out.push(Tok::Comma);
                i += 1;
            }
            b';' => {
                out.push(Tok::Semi);
                i += 1;
            }
            b':' => {
                out.push(Tok::Colon);
                i += 1;
            }
            b'=' => {
                out.push(Tok::Eq);
                i += 1;
            }
            b'-' => {
                out.push(Tok::Minus);
                i += 1;
            }
            b'.' if i + 2 < b.len() && b[i + 1] == b'.' && b[i + 2] == b'.' => {
                out.push(Tok::Ellipsis);
                i += 3;
            }
            _ => return None,
        }
    }
    Some(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TypeInfo {
    size: u64,
    align: u64,
    is_float: bool,
    is_void: bool,
    is_ptr: bool,
}

fn is_qualifier(s: &str) -> bool {
    matches!(s, "const" | "volatile" | "restrict")
}

fn is_reserved_non_name(s: &str) -> bool {
    matches!(
        s,
        "const"
            | "volatile"
            | "restrict"
            | "struct"
            | "union"
            | "enum"
            | "void"
            | "signed"
            | "unsigned"
            | "char"
            | "short"
            | "int"
            | "long"
            | "float"
            | "double"
            | "bool"
            | "_Bool"
            | "return"
            | "if"
            | "else"
            | "while"
            | "for"
            | "sizeof"
    )
}

fn parse_type_info(tokens: &[Tok<'_>], pos: &mut usize, dm: DataModel) -> Option<TypeInfo> {
    while matches!(tokens.get(*pos), Some(Tok::Ident(q)) if is_qualifier(q)) {
        *pos += 1;
    }

    let mut info = match tokens.get(*pos)? {
        Tok::Ident("struct" | "union") => {
            *pos += 1;
            if matches!(tokens.get(*pos), Some(Tok::Ident(_))) {
                *pos += 1;
            } else {
                return None;
            }
            TypeInfo {
                size: dm.ptr_size(),
                align: dm.ptr_size(),
                is_float: false,
                is_void: false,
                is_ptr: false,
            }
        }
        Tok::Ident("enum") => {
            *pos += 1;
            if matches!(tokens.get(*pos), Some(Tok::Ident(_))) {
                *pos += 1;
            } else {
                return None;
            }
            TypeInfo {
                size: 4,
                align: 4,
                is_float: false,
                is_void: false,
                is_ptr: false,
            }
        }
        Tok::Ident("signed" | "unsigned") => {
            *pos += 1;
            match tokens.get(*pos) {
                Some(Tok::Ident("char")) => {
                    *pos += 1;
                    TypeInfo {
                        size: 1,
                        align: 1,
                        is_float: false,
                        is_void: false,
                        is_ptr: false,
                    }
                }
                Some(Tok::Ident("short")) => {
                    *pos += 1;
                    if matches!(tokens.get(*pos), Some(Tok::Ident("int"))) {
                        *pos += 1;
                    }
                    TypeInfo {
                        size: 2,
                        align: 2,
                        is_float: false,
                        is_void: false,
                        is_ptr: false,
                    }
                }
                Some(Tok::Ident("int")) => {
                    *pos += 1;
                    TypeInfo {
                        size: 4,
                        align: 4,
                        is_float: false,
                        is_void: false,
                        is_ptr: false,
                    }
                }
                Some(Tok::Ident("long")) => {
                    *pos += 1;
                    let mut long_long = false;
                    if matches!(tokens.get(*pos), Some(Tok::Ident("long"))) {
                        *pos += 1;
                        long_long = true;
                    }
                    if matches!(tokens.get(*pos), Some(Tok::Ident("int"))) {
                        *pos += 1;
                    }
                    let sz = if long_long { 8 } else { dm.long_size() };
                    TypeInfo {
                        size: sz,
                        align: if sz == 8 { dm.i64_align() } else { sz },
                        is_float: false,
                        is_void: false,
                        is_ptr: false,
                    }
                }
                _ => TypeInfo {
                    size: 4,
                    align: 4,
                    is_float: false,
                    is_void: false,
                    is_ptr: false,
                },
            }
        }
        Tok::Ident("short") => {
            *pos += 1;
            if matches!(tokens.get(*pos), Some(Tok::Ident("int"))) {
                *pos += 1;
            }
            TypeInfo {
                size: 2,
                align: 2,
                is_float: false,
                is_void: false,
                is_ptr: false,
            }
        }
        Tok::Ident("long") => {
            *pos += 1;
            let mut long_long = false;
            let mut is_double = false;
            if matches!(tokens.get(*pos), Some(Tok::Ident("long"))) {
                *pos += 1;
                long_long = true;
            }
            if matches!(tokens.get(*pos), Some(Tok::Ident("int"))) {
                *pos += 1;
            } else if matches!(tokens.get(*pos), Some(Tok::Ident("double"))) {
                *pos += 1;
                is_double = true;
            }
            if is_double {
                let (size, align) = dm.long_double();
                TypeInfo {
                    size,
                    align,
                    is_float: true,
                    is_void: false,
                    is_ptr: false,
                }
            } else {
                let sz = if long_long { 8 } else { dm.long_size() };
                TypeInfo {
                    size: sz,
                    align: if sz == 8 { dm.i64_align() } else { sz },
                    is_float: false,
                    is_void: false,
                    is_ptr: false,
                }
            }
        }
        Tok::Ident(base) => {
            *pos += 1;
            match *base {
                "void" => TypeInfo {
                    size: 0,
                    align: 1,
                    is_float: false,
                    is_void: true,
                    is_ptr: false,
                },
                "bool" | "_Bool" | "char" | "int8_t" | "uint8_t" => TypeInfo {
                    size: 1,
                    align: 1,
                    is_float: false,
                    is_void: false,
                    is_ptr: false,
                },
                "int16_t" | "uint16_t" => TypeInfo {
                    size: 2,
                    align: 2,
                    is_float: false,
                    is_void: false,
                    is_ptr: false,
                },
                "int" | "int32_t" | "uint32_t" => TypeInfo {
                    size: 4,
                    align: 4,
                    is_float: false,
                    is_void: false,
                    is_ptr: false,
                },
                "float" => TypeInfo {
                    size: 4,
                    align: 4,
                    is_float: true,
                    is_void: false,
                    is_ptr: false,
                },
                "double" => TypeInfo {
                    size: 8,
                    align: dm.i64_align(),
                    is_float: true,
                    is_void: false,
                    is_ptr: false,
                },
                "int64_t" | "uint64_t" => TypeInfo {
                    size: 8,
                    align: dm.i64_align(),
                    is_float: false,
                    is_void: false,
                    is_ptr: false,
                },
                "size_t" | "ssize_t" | "intptr_t" | "uintptr_t" | "ptrdiff_t" => TypeInfo {
                    size: dm.ptr_size(),
                    align: dm.ptr_size(),
                    is_float: false,
                    is_void: false,
                    is_ptr: false,
                },
                // Unknown typedef names: assume a pointer-sized scalar.
                _ => TypeInfo {
                    size: dm.ptr_size(),
                    align: dm.ptr_size(),
                    is_float: false,
                    is_void: false,
                    is_ptr: false,
                },
            }
        }
        _ => return None,
    };

    while matches!(tokens.get(*pos), Some(Tok::Ident(q)) if is_qualifier(q)) {
        *pos += 1;
    }

    while matches!(tokens.get(*pos), Some(Tok::Star)) {
        *pos += 1;
        info = TypeInfo {
            size: dm.ptr_size(),
            align: dm.ptr_size(),
            is_float: false,
            is_void: false,
            is_ptr: true,
        };
        while matches!(tokens.get(*pos), Some(Tok::Ident(q)) if is_qualifier(q)) {
            *pos += 1;
        }
    }

    Some(info)
}

fn parse_int_literal(s: &str) -> Option<i64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<i64>().ok()
    }
}

fn parse_array_multiplier(tokens: &[Tok<'_>], pos: &mut usize) -> Option<(u64, bool)> {
    let mut mult = 1u64;
    let mut is_array = false;
    while matches!(tokens.get(*pos), Some(Tok::LBracket)) {
        is_array = true;
        *pos += 1;
        match tokens.get(*pos) {
            Some(Tok::Int(lit)) => {
                let n = parse_int_literal(lit)?;
                if n < 0 {
                    return None;
                }
                mult = mult.checked_mul(n as u64)?;
                *pos += 1;
            }
            Some(Tok::RBracket) => {
                // Unsized array parameter decays to pointer.
                mult = 0;
            }
            _ => return None,
        }
        if !matches!(tokens.get(*pos), Some(Tok::RBracket)) {
            return None;
        }
        *pos += 1;
    }
    Some((mult, is_array))
}

// ===========================================================================
// 2. `sig` ABI arity check
// ===========================================================================

#[derive(Debug, Clone)]
struct ParsedSig {
    returns_void: bool,
    returns_float: bool,
    /// Parameter classes in declaration order (`true` = float/double, `false` = integer/pointer).
    param_is_float: Vec<bool>,
    /// Parameter sizes in bytes after array decay (for stack slot and core register counting).
    param_sizes: Vec<u64>,
    variadic: bool,
}

fn parse_sig_claim(sig: &str, dm: DataModel) -> Option<ParsedSig> {
    let tokens = lex_c(sig)?;
    let mut pos = 0usize;
    let ret = parse_type_info(&tokens, &mut pos, dm)?;
    // Function name
    match tokens.get(pos) {
        Some(Tok::Ident(_)) => pos += 1,
        _ => return None,
    }
    if !matches!(tokens.get(pos), Some(Tok::LParen)) {
        return None;
    }
    pos += 1;

    let mut param_is_float = Vec::new();
    let mut param_sizes = Vec::new();
    let mut variadic = false;

    if matches!(tokens.get(pos), Some(Tok::RParen)) {
        pos += 1;
    } else if matches!(
        (tokens.get(pos), tokens.get(pos + 1)),
        (Some(Tok::Ident("void")), Some(Tok::RParen))
    ) {
        pos += 2;
    } else {
        loop {
            if matches!(tokens.get(pos), Some(Tok::Ellipsis)) {
                variadic = true;
                pos += 1;
                if !matches!(tokens.get(pos), Some(Tok::RParen)) {
                    return None;
                }
                pos += 1;
                break;
            }
            let ptype = parse_type_info(&tokens, &mut pos, dm)?;
            if let Some(Tok::Ident(name)) = tokens.get(pos)
                && !is_reserved_non_name(name)
            {
                pos += 1;
            }
            let (_, is_arr) = parse_array_multiplier(&tokens, &mut pos)?;
            // Array parameters decay to pointers (integer register class).
            param_is_float.push(!is_arr && ptype.is_float);
            param_sizes.push(if is_arr {
                dm.ptr_size()
            } else {
                ptype.size.max(1)
            });

            match tokens.get(pos) {
                Some(Tok::Comma) => pos += 1,
                Some(Tok::RParen) => {
                    pos += 1;
                    break;
                }
                _ => return None,
            }
        }
    }

    if pos != tokens.len() {
        return None;
    }

    Some(ParsedSig {
        returns_void: ret.is_void && !ret.is_ptr,
        returns_float: ret.is_float && !ret.is_ptr,
        param_is_float,
        param_sizes,
        variadic,
    })
}

#[derive(Debug, Default, Clone, Copy)]
struct LiveInArgs {
    /// Bit `k` set if integer argument register `k` is read before being written.
    int_mask: u16,
    /// Bit `k` set if FP argument register `k` is read before being written.
    fp_mask: u16,
    /// True if the function executes a tail call (arguments may pass through untouched).
    has_tail_call: bool,
}

fn x86_int_arg_index(reg: IcedReg, abi: Abi) -> Option<u8> {
    let full = reg.full_register();
    match abi {
        Abi::SysvAmd64 => match full {
            IcedReg::RDI => Some(0),
            IcedReg::RSI => Some(1),
            IcedReg::RDX => Some(2),
            IcedReg::RCX => Some(3),
            IcedReg::R8 => Some(4),
            IcedReg::R9 => Some(5),
            _ => None,
        },
        Abi::Win64 => match full {
            IcedReg::RCX => Some(0),
            IcedReg::RDX => Some(1),
            IcedReg::R8 => Some(2),
            IcedReg::R9 => Some(3),
            _ => None,
        },
        Abi::Aapcs64 | Abi::Cdecl32Sysv | Abi::Cdecl32Msvc | Abi::Aapcs32 { .. } => None,
    }
}

fn x86_fp_arg_index(reg: IcedReg, abi: Abi) -> Option<u8> {
    let full = reg.full_register();
    let idx = match full {
        IcedReg::XMM0 | IcedReg::YMM0 | IcedReg::ZMM0 => 0,
        IcedReg::XMM1 | IcedReg::YMM1 | IcedReg::ZMM1 => 1,
        IcedReg::XMM2 | IcedReg::YMM2 | IcedReg::ZMM2 => 2,
        IcedReg::XMM3 | IcedReg::YMM3 | IcedReg::ZMM3 => 3,
        IcedReg::XMM4 | IcedReg::YMM4 | IcedReg::ZMM4 => 4,
        IcedReg::XMM5 | IcedReg::YMM5 | IcedReg::ZMM5 => 5,
        IcedReg::XMM6 | IcedReg::YMM6 | IcedReg::ZMM6 => 6,
        IcedReg::XMM7 | IcedReg::YMM7 | IcedReg::ZMM7 => 7,
        _ => return None,
    };
    if (idx as usize) < abi.max_fp_regs() {
        Some(idx)
    } else {
        None
    }
}

fn is_x86_self_zero(ins: &iced_x86::Instruction) -> bool {
    matches!(
        ins.mnemonic(),
        IcedMnemonic::Xor
            | IcedMnemonic::Sub
            | IcedMnemonic::Pxor
            | IcedMnemonic::Xorps
            | IcedMnemonic::Xorpd
            | IcedMnemonic::Vpxor
            | IcedMnemonic::Vxorps
            | IcedMnemonic::Vxorpd
    ) && ins.op_count() >= 2
        && ins.op_kind(0) == OpKind::Register
        && ins.op_kind(1) == OpKind::Register
        && ins.op_register(0) == ins.op_register(1)
        && (ins.op_count() == 2
            || (ins.op_kind(2) == OpKind::Register && ins.op_register(1) == ins.op_register(2)))
}

fn analyze_live_in_x86(func: &Function, abi: Abi) -> LiveInArgs {
    let mut res = LiveInArgs {
        has_tail_call: func.calls.iter().any(|c| {
            matches!(
                c.kind,
                DisasmCallKind::TailCall
                    | DisasmCallKind::IndirectTailCall
                    | DisasmCallKind::FallthroughTail
            )
        }),
        ..LiveInArgs::default()
    };

    let n = func.blocks.len();
    if n == 0 {
        return res;
    }

    let block_idx_by_va: BTreeMap<u64, usize> = func
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start_va, i))
        .collect();
    let entry_idx = block_idx_by_va.get(&func.entry_va).copied().unwrap_or(0);

    let all_int_mask: u16 = (1u16 << abi.max_int_regs()) - 1;
    let all_fp_mask: u16 = (1u16 << abi.max_fp_regs()) - 1;

    // Precompute per-block (gen_int, gen_fp) and (kill_int, kill_fp) for live-in detection.
    let mut info_factory = InstructionInfoFactory::new();
    let mut blk_gen_int = vec![0u16; n];
    let mut blk_gen_fp = vec![0u16; n];
    let mut blk_kill_int = vec![0u16; n];
    let mut blk_kill_fp = vec![0u16; n];

    for (bi, blk) in func.blocks.iter().enumerate() {
        let mut written_int = 0u16;
        let mut written_fp = 0u16;
        let mut used_int = 0u16;
        let mut used_fp = 0u16;

        for insn in &blk.insns {
            let mut decoder = IcedDecoder::with_ip(64, insn.raw(), insn.va, DecoderOptions::NONE);
            let ins = decoder.decode();
            if ins.is_invalid() {
                continue;
            }

            if is_x86_self_zero(&ins) {
                let r = ins.op_register(0);
                if let Some(idx) = x86_int_arg_index(r, abi) {
                    written_int |= 1 << idx;
                }
                if let Some(idx) = x86_fp_arg_index(r, abi) {
                    written_fp |= 1 << idx;
                }
                continue;
            }

            let info = info_factory.info(&ins);
            let mut ins_read_int = 0u16;
            let mut ins_read_fp = 0u16;
            let mut ins_write_int = 0u16;
            let mut ins_write_fp = 0u16;

            for ur in info.used_registers() {
                let acc = ur.access();
                let is_read = matches!(
                    acc,
                    OpAccess::Read
                        | OpAccess::CondRead
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                );
                let is_write = matches!(
                    acc,
                    OpAccess::Write
                        | OpAccess::ReadWrite
                        | OpAccess::CondWrite
                        | OpAccess::ReadCondWrite
                );
                if let Some(idx) = x86_int_arg_index(ur.register(), abi) {
                    if is_read {
                        ins_read_int |= 1 << idx;
                    }
                    if is_write {
                        ins_write_int |= 1 << idx;
                    }
                }
                if let Some(idx) = x86_fp_arg_index(ur.register(), abi) {
                    if is_read {
                        ins_read_fp |= 1 << idx;
                    }
                    if is_write {
                        ins_write_fp |= 1 << idx;
                    }
                }
            }

            used_int |= ins_read_int & !written_int;
            used_fp |= ins_read_fp & !written_fp;
            written_int |= ins_write_int;
            written_fp |= ins_write_fp;

            if matches!(
                insn.flow,
                lyse_disasm::FlowKind::Call(_) | lyse_disasm::FlowKind::IndirectCall
            ) {
                // Non-tail calls clobber caller-saved argument registers on return.
                written_int |= all_int_mask;
                written_fp |= all_fp_mask;
            }
        }

        blk_gen_int[bi] = used_int;
        blk_gen_fp[bi] = used_fp;
        blk_kill_int[bi] = written_int;
        blk_kill_fp[bi] = written_fp;
    }

    // Standard backward liveness fixpoint: live_in[b] = gen[b] | (live_out[b] & !kill[b]).
    let mut live_in_int = blk_gen_int.clone();
    let mut live_in_fp = blk_gen_fp.clone();
    for _ in 0..64 {
        let mut changed = false;
        for bi in (0..n).rev() {
            let mut out_int = 0u16;
            let mut out_fp = 0u16;
            for &succ_va in &func.blocks[bi].succs {
                if let Some(&si) = block_idx_by_va.get(&succ_va) {
                    out_int |= live_in_int[si];
                    out_fp |= live_in_fp[si];
                }
            }
            let new_int = blk_gen_int[bi] | (out_int & !blk_kill_int[bi]);
            let new_fp = blk_gen_fp[bi] | (out_fp & !blk_kill_fp[bi]);
            if new_int != live_in_int[bi] || new_fp != live_in_fp[bi] {
                live_in_int[bi] = new_int;
                live_in_fp[bi] = new_fp;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    res.int_mask = live_in_int[entry_idx];
    res.fp_mask = live_in_fp[entry_idx];
    res
}

fn arm64_op_reads_writes(decoded: &yaxpeax_arm::armv8::a64::Instruction) -> (u16, u16, u16, u16) {
    let mut read_int = 0u16;
    let mut read_fp = 0u16;
    let mut write_int = 0u16;
    let mut write_fp = 0u16;

    let add_op_read = |op: ArmOperand, ri: &mut u16, rf: &mut u16| match op {
        ArmOperand::Register(_, n) | ArmOperand::RegisterOrSP(_, n) => {
            if n < 8 {
                *ri |= 1 << n;
            }
        }
        ArmOperand::RegisterPair(_, n) => {
            if n < 8 {
                *ri |= 1 << n;
            }
            if n + 1 < 8 {
                *ri |= 1 << (n + 1);
            }
        }
        ArmOperand::RegShift(_, _, _, n) => {
            if n < 8 {
                *ri |= 1 << n;
            }
        }
        ArmOperand::RegPreIndex(base, _, _) | ArmOperand::RegPostIndex(base, _) => {
            if base < 8 {
                *ri |= 1 << base;
            }
        }
        ArmOperand::RegRegOffset(base, idx, _, _, _) | ArmOperand::RegPostIndexReg(base, idx) => {
            if base < 8 {
                *ri |= 1 << base;
            }
            if idx < 8 {
                *ri |= 1 << idx;
            }
        }
        ArmOperand::SIMDRegister(_, n)
        | ArmOperand::SIMDRegisterElements(_, n, _)
        | ArmOperand::SIMDRegisterElementsLane(_, n, _, _)
        | ArmOperand::SIMDRegisterElementsMultipleLane(_, n, _, _, _)
        | ArmOperand::SIMDRegisterGroup(_, n, _, _)
        | ArmOperand::SIMDRegisterGroupLane(n, _, _, _)
            if n < 8 =>
        {
            *rf |= 1 << n;
        }
        _ => {}
    };

    let add_op_write = |op: ArmOperand, wi: &mut u16, wf: &mut u16| match op {
        ArmOperand::Register(_, n) | ArmOperand::RegisterOrSP(_, n) => {
            if n < 8 {
                *wi |= 1 << n;
            }
        }
        ArmOperand::RegisterPair(_, n) => {
            if n < 8 {
                *wi |= 1 << n;
            }
            if n + 1 < 8 {
                *wi |= 1 << (n + 1);
            }
        }
        ArmOperand::SIMDRegister(_, n)
        | ArmOperand::SIMDRegisterElements(_, n, _)
        | ArmOperand::SIMDRegisterElementsLane(_, n, _, _)
        | ArmOperand::SIMDRegisterElementsMultipleLane(_, n, _, _, _)
        | ArmOperand::SIMDRegisterGroup(_, n, _, _)
        | ArmOperand::SIMDRegisterGroupLane(n, _, _, _)
            if n < 8 =>
        {
            *wf |= 1 << n;
        }
        _ => {}
    };

    // Self-zeroing `eor rd, rn, rn` or `sub rd, rn, rn`
    if matches!(
        decoded.opcode,
        ArmOpcode::EOR | ArmOpcode::SUB | ArmOpcode::SUBS
    ) && decoded.operands[1] == decoded.operands[2]
        && matches!(decoded.operands[1], ArmOperand::Register(_, _))
    {
        add_op_write(decoded.operands[0], &mut write_int, &mut write_fp);
        return (0, 0, write_int, write_fp);
    }

    let is_store = matches!(
        decoded.opcode,
        ArmOpcode::STR
            | ArmOpcode::STRB
            | ArmOpcode::STRH
            | ArmOpcode::STUR
            | ArmOpcode::STURB
            | ArmOpcode::STURH
            | ArmOpcode::STP
            | ArmOpcode::STNP
            | ArmOpcode::STLR
            | ArmOpcode::STLRB
            | ArmOpcode::STLRH
    );

    let is_read_all = matches!(
        decoded.opcode,
        ArmOpcode::CCMP
            | ArmOpcode::CCMN
            | ArmOpcode::FCMP
            | ArmOpcode::FCMPE
            | ArmOpcode::CBZ
            | ArmOpcode::CBNZ
            | ArmOpcode::TBZ
            | ArmOpcode::TBNZ
            | ArmOpcode::BR
            | ArmOpcode::BLR
    );

    let is_pair_load = matches!(
        decoded.opcode,
        ArmOpcode::LDP | ArmOpcode::LDNP | ArmOpcode::LDPSW
    );

    if is_store || is_read_all {
        for op in decoded.operands {
            if matches!(op, ArmOperand::Nothing) {
                break;
            }
            add_op_read(op, &mut read_int, &mut read_fp);
        }
    } else if is_pair_load {
        add_op_write(decoded.operands[0], &mut write_int, &mut write_fp);
        add_op_write(decoded.operands[1], &mut write_int, &mut write_fp);
        for op in &decoded.operands[2..] {
            if matches!(op, ArmOperand::Nothing) {
                break;
            }
            add_op_read(*op, &mut read_int, &mut read_fp);
        }
    } else if matches!(
        decoded.opcode,
        ArmOpcode::RET | ArmOpcode::B | ArmOpcode::BL | ArmOpcode::HINT
    ) {
        // Handled separately by control-flow / return rules.
    } else {
        // Standard ARM64 instruction: operand 0 is destination (note CMP/CMN/TST are
        // aliases of SUBS/ADDS/ANDS with destination xzr/wzr = reg 31, which has `n >= 8`
        // so `add_op_write` naturally ignores xzr/wzr and reads operands 1..4!).
        add_op_write(decoded.operands[0], &mut write_int, &mut write_fp);
        for op in &decoded.operands[1..] {
            if matches!(op, ArmOperand::Nothing) {
                break;
            }
            add_op_read(*op, &mut read_int, &mut read_fp);
        }
    }

    (read_int, read_fp, write_int, write_fp)
}

fn analyze_live_in_arm64(func: &Function, sig: &ParsedSig) -> LiveInArgs {
    let mut res = LiveInArgs {
        has_tail_call: func.calls.iter().any(|c| {
            matches!(
                c.kind,
                DisasmCallKind::TailCall
                    | DisasmCallKind::IndirectTailCall
                    | DisasmCallKind::FallthroughTail
            )
        }),
        ..LiveInArgs::default()
    };

    let n = func.blocks.len();
    if n == 0 {
        return res;
    }

    let block_idx_by_va: BTreeMap<u64, usize> = func
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start_va, i))
        .collect();
    let entry_idx = block_idx_by_va.get(&func.entry_va).copied().unwrap_or(0);

    let all_mask: u16 = 0x00ff; // x0..x7 / v0..v7
    let mut blk_gen_int = vec![0u16; n];
    let mut blk_gen_fp = vec![0u16; n];
    let mut blk_kill_int = vec![0u16; n];
    let mut blk_kill_fp = vec![0u16; n];

    for (bi, blk) in func.blocks.iter().enumerate() {
        let mut written_int = 0u16;
        let mut written_fp = 0u16;
        let mut used_int = 0u16;
        let mut used_fp = 0u16;

        for insn in &blk.insns {
            if insn.raw().len() < 4 {
                continue;
            }
            let mut reader = U8Reader::new(insn.raw());
            if let Ok(decoded) = ArmDecoder::default().decode(&mut reader) {
                let (ri, rf, wi, wf) = arm64_op_reads_writes(&decoded);
                used_int |= ri & !written_int;
                used_fp |= rf & !written_fp;
                written_int |= wi;
                written_fp |= wf;
            }

            if insn.flow == lyse_disasm::FlowKind::Return && !sig.returns_void {
                // On ARM64, an identity function `int id(int x) { return x; }` compiles
                // to a single `ret` instruction where `x0` (or `d0`) flows straight through.
                if sig.returns_float {
                    if (written_fp & 1) == 0 {
                        used_fp |= 1;
                    }
                } else if (written_int & 1) == 0 {
                    used_int |= 1;
                }
            }

            if matches!(
                insn.flow,
                lyse_disasm::FlowKind::Call(_) | lyse_disasm::FlowKind::IndirectCall
            ) {
                written_int |= all_mask;
                written_fp |= all_mask;
            }
        }

        blk_gen_int[bi] = used_int;
        blk_gen_fp[bi] = used_fp;
        blk_kill_int[bi] = written_int;
        blk_kill_fp[bi] = written_fp;
    }

    let mut live_in_int = blk_gen_int.clone();
    let mut live_in_fp = blk_gen_fp.clone();
    for _ in 0..64 {
        let mut changed = false;
        for bi in (0..n).rev() {
            let mut out_int = 0u16;
            let mut out_fp = 0u16;
            for &succ_va in &func.blocks[bi].succs {
                if let Some(&si) = block_idx_by_va.get(&succ_va) {
                    out_int |= live_in_int[si];
                    out_fp |= live_in_fp[si];
                }
            }
            let new_int = blk_gen_int[bi] | (out_int & !blk_kill_int[bi]);
            let new_fp = blk_gen_fp[bi] | (out_fp & !blk_kill_fp[bi]);
            if new_int != live_in_int[bi] || new_fp != live_in_fp[bi] {
                live_in_int[bi] = new_int;
                live_in_fp[bi] = new_fp;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    res.int_mask = live_in_int[entry_idx];
    res.fp_mask = live_in_fp[entry_idx];
    res
}

/// `SigArityTooLow` when fewer argument slots are claimed than the code reads (unless variadic),
/// `SigArityTooHigh` when more are claimed than it reads (unless it tail-calls, which can pass
/// arguments through untouched), `Ok` otherwise.
fn arity_result(
    variadic: bool,
    has_tail_call: bool,
    claimed: usize,
    observed: usize,
    checked_items: u32,
) -> MechCheckResult {
    let reason = if !variadic && claimed < observed {
        MechReason::SigArityTooLow
    } else if !has_tail_call && claimed > observed {
        MechReason::SigArityTooHigh
    } else {
        MechReason::Ok
    };
    MechCheckResult {
        passed: reason == MechReason::Ok,
        reason_code: reason.as_u16(),
        checked_items,
    }
}

/// Core registers (`r0`..`r3`) that the AAPCS32 assigns to the claimed parameters: one per word,
/// 8-byte scalars start at an even register, and assignment stops at `r4` (the rest go on the
/// stack). Under the VFP variant floating-point parameters use VFP registers instead.
fn aapcs32_core_regs(sig: &ParsedSig, hard_float: bool) -> usize {
    let mut ncrn = 0usize;
    for (&size, &is_float) in sig.param_sizes.iter().zip(&sig.param_is_float) {
        if hard_float && is_float {
            continue;
        }
        let words = size.div_ceil(4) as usize;
        if size == 8 {
            ncrn = ncrn.next_multiple_of(2);
        }
        if ncrn >= 4 {
            break;
        }
        ncrn = (ncrn + words).min(4);
    }
    ncrn
}

/// Stack argument slots read by an i386 `cdecl` function.
#[derive(Debug, Default, Clone, Copy)]
struct StackArgs {
    /// One past the highest 4-byte argument slot read (`[esp+4]` at entry is slot 0).
    slots: usize,
    has_tail_call: bool,
}

/// Forward walk of an i386 function tracking `esp` and `ebp` relative to the entry `esp`, so a
/// read of `[esp+d]` or `[ebp+d]` resolves to an entry-relative offset; offsets `>= 4` (above the
/// return address) are argument slots. `push`/`pop`, `sub`/`add`/`lea` of `esp`, `mov ebp, esp`,
/// `mov esp, ebp`, and `leave` are tracked; any other write loses the register. Calls keep `esp`
/// (`cdecl` callers pop their own arguments) except, under MSVC, indirect calls, which commonly
/// reach `stdcall` imports that pop theirs.
fn analyze_stack_args_x86_32(func: &Function, msvc: bool) -> StackArgs {
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Frame {
        esp: Option<i64>,
        ebp: Option<i64>,
    }

    let mut res = StackArgs {
        has_tail_call: func.calls.iter().any(|c| {
            matches!(
                c.kind,
                DisasmCallKind::TailCall
                    | DisasmCallKind::IndirectTailCall
                    | DisasmCallKind::FallthroughTail
            )
        }),
        ..StackArgs::default()
    };
    let index: BTreeMap<u64, usize> = func
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start_va, i))
        .collect();
    let Some(&entry) = index.get(&func.entry_va) else {
        return res;
    };
    let mut seen = vec![false; func.blocks.len()];
    let mut work = vec![(
        entry,
        Frame {
            esp: Some(0),
            ebp: None,
        },
    )];
    let mut info_factory = InstructionInfoFactory::new();
    let mut max_slot: Option<u64> = None;

    while let Some((bi, mut frame)) = work.pop() {
        if std::mem::replace(&mut seen[bi], true) {
            continue;
        }
        let blk = &func.blocks[bi];
        for insn in &blk.insns {
            let mut decoder = IcedDecoder::with_ip(32, insn.raw(), insn.va, DecoderOptions::NONE);
            let ins = decoder.decode();
            if ins.is_invalid() {
                continue;
            }
            let info = info_factory.info(&ins);
            for mem in info.used_memory() {
                let reads = matches!(
                    mem.access(),
                    OpAccess::Read
                        | OpAccess::CondRead
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                );
                if !reads || mem.index() != IcedReg::None {
                    continue;
                }
                let base = match mem.base() {
                    IcedReg::ESP => frame.esp,
                    IcedReg::EBP => frame.ebp,
                    _ => None,
                };
                // `push [esp+d]` reads before decrementing `esp`; iced reports the operand
                // displacement as encoded, relative to the pre-instruction `esp`.
                if let Some(b) = base {
                    let off = b + i64::from(mem.displacement() as u32 as i32);
                    if off >= 4 {
                        let slot = ((off - 4) / 4) as u64;
                        max_slot = Some(max_slot.map_or(slot, |m| m.max(slot)));
                    }
                }
            }

            // Track `esp` / `ebp`.
            let op0_reg = (ins.op_count() > 0 && ins.op_kind(0) == OpKind::Register)
                .then(|| ins.op0_register());
            let imm = |i: u32| -> Option<i64> {
                match ins.op_kind(i) {
                    OpKind::Immediate8to32 => Some(i64::from(ins.immediate8to32())),
                    OpKind::Immediate32 => Some(i64::from(ins.immediate32() as i32)),
                    OpKind::Immediate8 => Some(i64::from(ins.immediate8())),
                    _ => None,
                }
            };
            match ins.mnemonic() {
                IcedMnemonic::Push => {
                    let size = if ins.op_count() > 0
                        && ins.op_kind(0) == OpKind::Register
                        && ins.op0_register().size() == 2
                    {
                        2
                    } else {
                        4
                    };
                    frame.esp = frame.esp.map(|e| e - size);
                }
                IcedMnemonic::Pop => {
                    frame.esp = frame.esp.map(|e| e + 4);
                    if op0_reg == Some(IcedReg::EBP) {
                        frame.ebp = None;
                    }
                }
                IcedMnemonic::Sub if op0_reg == Some(IcedReg::ESP) => {
                    frame.esp = frame.esp.zip(imm(1)).map(|(e, v)| e - v);
                }
                IcedMnemonic::Add if op0_reg == Some(IcedReg::ESP) => {
                    frame.esp = frame.esp.zip(imm(1)).map(|(e, v)| e + v);
                }
                IcedMnemonic::Lea if op0_reg == Some(IcedReg::ESP) => {
                    let base = match ins.memory_base() {
                        IcedReg::ESP => frame.esp,
                        IcedReg::EBP => frame.ebp,
                        _ => None,
                    };
                    frame.esp = if ins.memory_index() == IcedReg::None {
                        base.map(|b| b + i64::from(ins.memory_displacement32() as i32))
                    } else {
                        None
                    };
                }
                IcedMnemonic::Mov
                    if op0_reg == Some(IcedReg::EBP)
                        && ins.op_kind(1) == OpKind::Register
                        && ins.op1_register() == IcedReg::ESP =>
                {
                    frame.ebp = frame.esp;
                }
                IcedMnemonic::Mov
                    if op0_reg == Some(IcedReg::ESP)
                        && ins.op_kind(1) == OpKind::Register
                        && ins.op1_register() == IcedReg::EBP =>
                {
                    frame.esp = frame.ebp;
                }
                IcedMnemonic::Leave => {
                    frame.esp = frame.ebp.map(|b| b + 4);
                    frame.ebp = None;
                }
                IcedMnemonic::Call => {
                    if msvc && insn.flow == lyse_disasm::FlowKind::IndirectCall {
                        frame.esp = None;
                    }
                }
                _ => {
                    for ur in info.used_registers() {
                        let writes = matches!(
                            ur.access(),
                            OpAccess::Write
                                | OpAccess::CondWrite
                                | OpAccess::ReadWrite
                                | OpAccess::ReadCondWrite
                        );
                        if !writes {
                            continue;
                        }
                        match ur.register() {
                            IcedReg::ESP => frame.esp = None,
                            IcedReg::EBP => frame.ebp = None,
                            _ => {}
                        }
                    }
                }
            }
        }
        for succ in &blk.succs {
            if let Some(&si) = index.get(succ)
                && !seen[si]
            {
                work.push((si, frame));
            }
        }
    }

    res.slots = max_slot.map_or(0, |m| m as usize + 1);
    res
}

/// AArch32 core registers read and written by one instruction, as `r0..=r15` bit sets.
///
/// Writes come from `lyse-disasm` (`gpr_writes`; none when the instruction is conditional, since
/// it may not execute). A register operand is a read unless it is a destination: the first
/// operand of a writing instruction that is not a store or compare, or the second operand of a
/// dual-destination load or long multiply.
fn arm32_reads_writes(decoded: &yaxpeax_arm::armv7::Instruction, insn_writes: u32) -> (u32, u32) {
    use A32Opcode as O;
    let is_store = matches!(
        decoded.opcode,
        O::STR
            | O::STRB
            | O::STRH
            | O::STRD
            | O::STRT
            | O::STRBT
            | O::STRHT
            | O::STM(..)
            | O::PUSH
            | O::STL
            | O::STLB
            | O::STLH
    );
    let is_compare = matches!(decoded.opcode, O::CMP | O::CMN | O::TST | O::TEQ);
    let dual_dest = matches!(
        decoded.opcode,
        O::LDRD | O::LDREXD | O::LDAEXD | O::UMULL | O::SMULL
    );
    let accumulates = matches!(decoded.opcode, O::UMLAL | O::SMLAL | O::UMAAL);
    let mut reads = 0u32;
    let bit = |r: yaxpeax_arm::armv7::Reg| 1u32 << (r.number() & 0xF);
    for (i, op) in decoded.operands.iter().enumerate() {
        match *op {
            A32Operand::Reg(r) | A32Operand::RegWBack(r, _) => {
                let is_dest = !is_store
                    && !is_compare
                    && !accumulates
                    && insn_writes & bit(r) != 0
                    && (i == 0 || (i == 1 && dual_dest));
                if !is_dest {
                    reads |= bit(r);
                }
            }
            A32Operand::RegList(mask) => {
                if is_store {
                    reads |= u32::from(mask);
                }
            }
            A32Operand::RegDeref(r)
            | A32Operand::RegDerefPreindexOffset(r, ..)
            | A32Operand::RegDerefPostindexOffset(r, ..) => reads |= bit(r),
            A32Operand::RegDerefPreindexReg(r, m, ..)
            | A32Operand::RegDerefPostindexReg(r, m, ..) => {
                reads |= bit(r) | bit(m);
            }
            A32Operand::RegShift(rs)
            | A32Operand::RegDerefPreindexRegShift(_, rs, ..)
            | A32Operand::RegDerefPostindexRegShift(_, rs, ..) => {
                use yaxpeax_arm::armv7::RegShiftStyle;
                match rs.into_shift() {
                    RegShiftStyle::RegImm(s) => reads |= bit(s.shiftee()),
                    RegShiftStyle::RegReg(s) => reads |= bit(s.shiftee()) | bit(s.shifter()),
                }
                if let A32Operand::RegDerefPreindexRegShift(r, ..)
                | A32Operand::RegDerefPostindexRegShift(r, ..) = *op
                {
                    reads |= bit(r);
                }
            }
            _ => {}
        }
    }
    (reads, insn_writes)
}

/// AAPCS32 live-in argument registers (`r0`..`r3` in `int_mask` bits 0..=3) by backward liveness,
/// with calls clobbering `r0`..`r3`.
fn analyze_live_in_arm32(func: &Function) -> LiveInArgs {
    const ARGS: u32 = 0xF;
    let mut res = LiveInArgs {
        has_tail_call: func.calls.iter().any(|c| {
            matches!(
                c.kind,
                DisasmCallKind::TailCall
                    | DisasmCallKind::IndirectTailCall
                    | DisasmCallKind::FallthroughTail
            )
        }),
        ..LiveInArgs::default()
    };
    let n = func.blocks.len();
    if n == 0 {
        return res;
    }
    let index: BTreeMap<u64, usize> = func
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start_va, i))
        .collect();
    let entry = index.get(&func.entry_va).copied().unwrap_or(0);
    let decoder = if func.isa == Isa::Thumb {
        A32Decoder::default_thumb()
    } else {
        A32Decoder::default()
    };

    let mut gen_ = vec![0u32; n];
    let mut kill = vec![0u32; n];
    for (bi, blk) in func.blocks.iter().enumerate() {
        let mut written = 0u32;
        let mut used = 0u32;
        for insn in &blk.insns {
            let writes = if insn.conditional { 0 } else { insn.gpr_writes };
            let mut reader = U8Reader::new(insn.raw());
            let (reads, writes) = match decoder.decode(&mut reader) {
                Ok(decoded) => arm32_reads_writes(&decoded, writes),
                // VFP / Advanced SIMD and other encodings yaxpeax-arm 0.5 cannot decode read
                // no core argument register we can see.
                Err(_) => (0, writes),
            };
            used |= reads & ARGS & !written;
            written |= writes & ARGS;
            if matches!(
                insn.flow,
                lyse_disasm::FlowKind::Call(_) | lyse_disasm::FlowKind::IndirectCall
            ) {
                written |= ARGS;
            }
        }
        gen_[bi] = used;
        kill[bi] = written;
    }

    let mut live_in = gen_.clone();
    for _ in 0..64 {
        let mut changed = false;
        for bi in (0..n).rev() {
            let mut out = 0u32;
            for succ in &func.blocks[bi].succs {
                if let Some(&si) = index.get(succ) {
                    out |= live_in[si];
                }
            }
            let new = gen_[bi] | (out & !kill[bi]);
            if new != live_in[bi] {
                live_in[bi] = new;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    res.int_mask = (live_in[entry] & ARGS) as u16;
    res
}

/// Byte width of an AArch32 load or store.
fn arm32_access_size(op: A32Opcode) -> Option<u8> {
    use A32Opcode as O;
    match op {
        O::LDRB | O::STRB | O::LDRSB | O::LDRBT | O::STRBT | O::LDRSBT => Some(1),
        O::LDRH | O::STRH | O::LDRSH | O::LDRHT | O::STRHT | O::LDRSHT => Some(2),
        O::LDR | O::STR | O::LDRT | O::STRT | O::LDREX | O::STREX => Some(4),
        O::LDRD | O::STRD => Some(8),
        _ => None,
    }
}

/// Non-stack immediate-offset memory accesses per base register, and immediates, of an AArch32
/// function. `sp`, `fp` (r11, also r7 as the Thumb frame pointer), and `pc` bases are skipped.
fn collect_mem_accesses_arm32(
    func: &Function,
) -> (BTreeMap<u16, Vec<ObservedMemAccess>>, BTreeSet<i64>) {
    let mut by_base: BTreeMap<u16, Vec<ObservedMemAccess>> = BTreeMap::new();
    let mut imms: BTreeSet<i64> = BTreeSet::new();
    let decoder = if func.isa == Isa::Thumb {
        A32Decoder::default_thumb()
    } else {
        A32Decoder::default()
    };
    let frame_regs: &[u8] = if func.isa == Isa::Thumb {
        &[7, 11, 13, 15]
    } else {
        &[11, 13, 15]
    };
    for insn in func.insns() {
        let mut reader = U8Reader::new(insn.raw());
        let Ok(decoded) = decoder.decode(&mut reader) else {
            continue;
        };
        let size = arm32_access_size(decoded.opcode);
        for op in decoded.operands {
            match op {
                A32Operand::RegDeref(r) if size.is_some() => {
                    if !frame_regs.contains(&r.number()) {
                        by_base
                            .entry(u16::from(r.number()))
                            .or_default()
                            .push(ObservedMemAccess { offset: 0, size });
                    }
                }
                A32Operand::RegDerefPreindexOffset(r, imm, true, _) if size.is_some() => {
                    if !frame_regs.contains(&r.number()) {
                        by_base
                            .entry(u16::from(r.number()))
                            .or_default()
                            .push(ObservedMemAccess {
                                offset: u64::from(imm),
                                size,
                            });
                        if size == Some(8) {
                            // `ldrd`/`strd` touch two consecutive words.
                            by_base.entry(u16::from(r.number())).or_default().push(
                                ObservedMemAccess {
                                    offset: u64::from(imm) + 4,
                                    size: Some(4),
                                },
                            );
                        }
                    }
                }
                A32Operand::Imm12(v) => {
                    imms.insert(i64::from(v));
                }
                A32Operand::Imm32(v) => {
                    imms.insert(i64::from(v));
                    imms.insert(i64::from(v as i32));
                }
                _ => {}
            }
        }
    }
    (by_base, imms)
}

fn highest_bit_count(mask: u16) -> usize {
    if mask == 0 {
        0
    } else {
        (16 - mask.leading_zeros()) as usize
    }
}

fn check_sig(
    format: TargetFormatIsa,
    slice_bytes: &[u8],
    analysis: Option<&Analysis>,
    entry_va: u64,
    sig_str: &str,
) -> MechCheckResult {
    let Some(abi) = Abi::for_format(format, slice_bytes) else {
        return MechCheckResult {
            passed: false,
            reason_code: MechReason::UnsupportedClaimKind.as_u16(),
            checked_items: 0,
        };
    };
    let Some(parsed) = parse_sig_claim(sig_str, abi.data_model()) else {
        return MechCheckResult {
            passed: false,
            reason_code: MechReason::InvalidSyntax.as_u16(),
            checked_items: 0,
        };
    };
    let Some(func) = analysis.and_then(|a| a.function(entry_va)) else {
        return MechCheckResult {
            passed: false,
            reason_code: MechReason::FunctionNotFound.as_u16(),
            checked_items: 0,
        };
    };

    let checked_items = parsed.param_is_float.len().max(1) as u32;
    match (abi, func.isa) {
        (Abi::Cdecl32Sysv | Abi::Cdecl32Msvc, Isa::X86) => {
            let stack = analyze_stack_args_x86_32(func, abi == Abi::Cdecl32Msvc);
            let claimed: usize = parsed
                .param_sizes
                .iter()
                .map(|&size| size.div_ceil(4) as usize)
                .sum();
            return arity_result(
                parsed.variadic,
                stack.has_tail_call,
                claimed,
                stack.slots,
                checked_items,
            );
        }
        (Abi::Aapcs32 { hard_float }, Isa::Arm32 | Isa::Thumb) => {
            let live = analyze_live_in_arm32(func);
            let claimed = aapcs32_core_regs(&parsed, hard_float);
            return arity_result(
                parsed.variadic,
                live.has_tail_call,
                claimed,
                highest_bit_count(live.int_mask),
                checked_items,
            );
        }
        (Abi::SysvAmd64 | Abi::Win64, Isa::X86_64) | (Abi::Aapcs64, Isa::Aarch64) => {}
        _ => {
            return MechCheckResult {
                passed: false,
                reason_code: MechReason::UnsupportedClaimKind.as_u16(),
                checked_items: 0,
            };
        }
    }

    let live = match func.isa {
        Isa::Aarch64 => analyze_live_in_arm64(func, &parsed),
        _ => analyze_live_in_x86(func, abi),
    };

    match abi {
        Abi::Win64 => {
            // Win64 uses positional slots 0..4 (either GPR or XMM per slot).
            let observed_slots = highest_bit_count(live.int_mask | live.fp_mask);
            let claimed_slots = parsed.param_is_float.len().min(4);
            if !parsed.variadic && claimed_slots < observed_slots {
                return MechCheckResult {
                    passed: false,
                    reason_code: MechReason::SigArityTooLow.as_u16(),
                    checked_items,
                };
            }
            if !live.has_tail_call && claimed_slots > observed_slots {
                return MechCheckResult {
                    passed: false,
                    reason_code: MechReason::SigArityTooHigh.as_u16(),
                    checked_items,
                };
            }
        }
        Abi::SysvAmd64
        | Abi::Aapcs64
        | Abi::Cdecl32Sysv
        | Abi::Cdecl32Msvc
        | Abi::Aapcs32 { .. } => {
            let claimed_int = parsed
                .param_is_float
                .iter()
                .filter(|&&is_fp| !is_fp)
                .count()
                .min(abi.max_int_regs());
            let claimed_fp = parsed
                .param_is_float
                .iter()
                .filter(|&&is_fp| is_fp)
                .count()
                .min(abi.max_fp_regs());
            let min_int = highest_bit_count(live.int_mask);
            let min_fp = highest_bit_count(live.fp_mask);

            if !parsed.variadic && (claimed_int < min_int || claimed_fp < min_fp) {
                return MechCheckResult {
                    passed: false,
                    reason_code: MechReason::SigArityTooLow.as_u16(),
                    checked_items,
                };
            }
            if !live.has_tail_call && (claimed_int > min_int || claimed_fp > min_fp) {
                return MechCheckResult {
                    passed: false,
                    reason_code: MechReason::SigArityTooHigh.as_u16(),
                    checked_items,
                };
            }
        }
    }

    MechCheckResult {
        passed: true,
        reason_code: MechReason::Ok.as_u16(),
        checked_items,
    }
}

// ===========================================================================
// 3. `type` field offset check
// ===========================================================================

#[derive(Debug, Clone)]
struct FieldLayout {
    offset: u64,
    elem_size: u64,
    total_size: u64,
    is_array: bool,
}

#[derive(Debug, Clone)]
enum ParsedTypeClaim {
    Composite { fields: Vec<FieldLayout> },
    Enum { values: BTreeSet<i64> },
}

fn align_up(offset: u64, align: u64) -> Option<u64> {
    let a = align.max(1);
    let rem = offset % a;
    if rem == 0 {
        Some(offset)
    } else {
        offset.checked_add(a - rem)
    }
}

fn parse_type_claim(type_str: &str, dm: DataModel) -> Option<ParsedTypeClaim> {
    let tokens = lex_c(type_str)?;
    let mut pos = 0usize;

    match tokens.get(pos)? {
        Tok::Ident(kind @ ("struct" | "union")) => {
            let is_union = *kind == "union";
            pos += 1;
            // Name
            if !matches!(tokens.get(pos), Some(Tok::Ident(_))) {
                return None;
            }
            pos += 1;
            if !matches!(tokens.get(pos), Some(Tok::LBrace)) {
                return None;
            }
            pos += 1;

            let mut fields = Vec::new();
            let mut cur_offset = 0u64;

            while !matches!(tokens.get(pos), Some(Tok::RBrace)) {
                let info = parse_type_info(&tokens, &mut pos, dm)?;
                if !matches!(tokens.get(pos), Some(Tok::Ident(_))) {
                    return None;
                }
                pos += 1;
                let (mult, is_array) = parse_array_multiplier(&tokens, &mut pos)?;
                // Optional bitfield width `: <int>`
                if matches!(tokens.get(pos), Some(Tok::Colon)) {
                    pos += 1;
                    if !matches!(tokens.get(pos), Some(Tok::Int(_))) {
                        return None;
                    }
                    pos += 1;
                }
                if !matches!(tokens.get(pos), Some(Tok::Semi)) {
                    return None;
                }
                pos += 1;

                let field_offset = if is_union {
                    0
                } else {
                    align_up(cur_offset, info.align)?
                };
                let elem_size = info.size.max(1);
                let total_size = if is_array {
                    elem_size.checked_mul(mult.max(1))?
                } else {
                    elem_size
                };

                fields.push(FieldLayout {
                    offset: field_offset,
                    elem_size,
                    total_size,
                    is_array,
                });

                if !is_union {
                    cur_offset = field_offset.checked_add(total_size)?;
                }
            }
            pos += 1; // '}'
            if matches!(tokens.get(pos), Some(Tok::Semi)) {
                pos += 1;
            }
            if pos != tokens.len() || fields.is_empty() {
                return None;
            }
            Some(ParsedTypeClaim::Composite { fields })
        }
        Tok::Ident("enum") => {
            pos += 1;
            if !matches!(tokens.get(pos), Some(Tok::Ident(_))) {
                return None;
            }
            pos += 1;
            if !matches!(tokens.get(pos), Some(Tok::LBrace)) {
                return None;
            }
            pos += 1;

            let mut values = BTreeSet::new();
            let mut next_val = 0i64;
            loop {
                if matches!(tokens.get(pos), Some(Tok::RBrace)) {
                    pos += 1;
                    break;
                }
                if !matches!(tokens.get(pos), Some(Tok::Ident(_))) {
                    return None;
                }
                pos += 1;
                if matches!(tokens.get(pos), Some(Tok::Eq)) {
                    pos += 1;
                    let neg = if matches!(tokens.get(pos), Some(Tok::Minus)) {
                        pos += 1;
                        true
                    } else {
                        false
                    };
                    let Tok::Int(lit) = tokens.get(pos)? else {
                        return None;
                    };
                    pos += 1;
                    let v = parse_int_literal(lit)?;
                    next_val = if neg { v.checked_neg()? } else { v };
                }
                values.insert(next_val);
                next_val = next_val.saturating_add(1);
                match tokens.get(pos) {
                    Some(Tok::Comma) => pos += 1,
                    Some(Tok::RBrace) => {
                        pos += 1;
                        break;
                    }
                    _ => return None,
                }
            }
            if matches!(tokens.get(pos), Some(Tok::Semi)) {
                pos += 1;
            }
            if pos != tokens.len() || values.is_empty() {
                return None;
            }
            Some(ParsedTypeClaim::Enum { values })
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ObservedMemAccess {
    offset: u64,
    size: Option<u8>,
}

fn collect_mem_accesses_x86(
    func: &Function,
    bitness: u32,
) -> (BTreeMap<u16, Vec<ObservedMemAccess>>, BTreeSet<i64>) {
    let mut by_base: BTreeMap<u16, Vec<ObservedMemAccess>> = BTreeMap::new();
    let mut imms: BTreeSet<i64> = BTreeSet::new();

    for insn in func.insns() {
        let mut decoder = IcedDecoder::with_ip(bitness, insn.raw(), insn.va, DecoderOptions::NONE);
        let ins = decoder.decode();
        if ins.is_invalid() {
            continue;
        }
        for i in 0..ins.op_count() {
            match ins.op_kind(i) {
                OpKind::Memory => {
                    if ins.is_ip_rel_memory_operand() {
                        continue;
                    }
                    let base = ins.memory_base().full_register();
                    if matches!(
                        base,
                        IcedReg::None | IcedReg::RSP | IcedReg::RBP | IcedReg::RIP
                    ) {
                        continue;
                    }
                    // i386 displacements are 32-bit: sign-extend them like x86-64's.
                    let disp = if bitness == 32 {
                        i64::from(ins.memory_displacement32() as i32)
                    } else {
                        ins.memory_displacement64() as i64
                    };
                    if !(0..=0x10_0000).contains(&disp) {
                        continue;
                    }
                    let mem_size = ins.memory_size().size();
                    let size = if mem_size > 0 && mem_size <= 16 {
                        Some(mem_size as u8)
                    } else {
                        None
                    };
                    by_base
                        .entry(base as u16)
                        .or_default()
                        .push(ObservedMemAccess {
                            offset: disp as u64,
                            size,
                        });
                }
                OpKind::Immediate8 => {
                    imms.insert(i64::from(ins.immediate8()));
                }
                OpKind::Immediate8to32 => {
                    imms.insert(i64::from(ins.immediate8to32()));
                }
                OpKind::Immediate8to64 => {
                    imms.insert(ins.immediate8to64());
                }
                OpKind::Immediate16 => {
                    imms.insert(i64::from(ins.immediate16()));
                }
                OpKind::Immediate32 => {
                    imms.insert(i64::from(ins.immediate32()));
                }
                OpKind::Immediate32to64 => {
                    imms.insert(ins.immediate32to64());
                }
                _ => {}
            }
        }
    }

    (by_base, imms)
}

fn arm64_access_size(op: ArmOpcode, dest: ArmOperand) -> Option<u8> {
    match op {
        ArmOpcode::LDRB
        | ArmOpcode::STRB
        | ArmOpcode::LDRSB
        | ArmOpcode::LDURB
        | ArmOpcode::STURB => Some(1),
        ArmOpcode::LDRH
        | ArmOpcode::STRH
        | ArmOpcode::LDRSH
        | ArmOpcode::LDURH
        | ArmOpcode::STURH => Some(2),
        ArmOpcode::LDRSW => Some(4),
        ArmOpcode::LDR | ArmOpcode::STR | ArmOpcode::LDUR | ArmOpcode::STUR => match dest {
            ArmOperand::Register(yaxpeax_arm::armv8::a64::SizeCode::W, _) => Some(4),
            ArmOperand::Register(yaxpeax_arm::armv8::a64::SizeCode::X, _) => Some(8),
            ArmOperand::SIMDRegister(SIMDSizeCode::B, _) => Some(1),
            ArmOperand::SIMDRegister(SIMDSizeCode::H, _) => Some(2),
            ArmOperand::SIMDRegister(SIMDSizeCode::S, _) => Some(4),
            ArmOperand::SIMDRegister(SIMDSizeCode::D, _) => Some(8),
            ArmOperand::SIMDRegister(SIMDSizeCode::Q, _) => Some(16),
            _ => None,
        },
        _ => None,
    }
}

fn collect_mem_accesses_arm64(
    func: &Function,
) -> (BTreeMap<u16, Vec<ObservedMemAccess>>, BTreeSet<i64>) {
    let mut by_base: BTreeMap<u16, Vec<ObservedMemAccess>> = BTreeMap::new();
    let mut imms: BTreeSet<i64> = BTreeSet::new();

    for insn in func.insns() {
        if insn.raw().len() < 4 {
            continue;
        }
        // Skip paired ADRP+LDR global loads (those are global symbols, not struct fields).
        if insn
            .mem_refs
            .iter()
            .any(|m| m.kind == lyse_disasm::MemRefKind::PagePair)
        {
            continue;
        }
        let mut reader = U8Reader::new(insn.raw());
        let Ok(decoded) = ArmDecoder::default().decode(&mut reader) else {
            continue;
        };

        let acc_size = arm64_access_size(decoded.opcode, decoded.operands[0]);

        for op in decoded.operands {
            match op {
                ArmOperand::RegPreIndex(base, offset, _) => {
                    // Exclude stack pointer (31) and frame pointer (29).
                    if base == 31 || base == 29 || !(0..=0x10_0000).contains(&offset) {
                        continue;
                    }
                    by_base.entry(base).or_default().push(ObservedMemAccess {
                        offset: offset as u64,
                        size: acc_size,
                    });
                    // For LDP/STP, also record the second element's offset.
                    if matches!(decoded.opcode, ArmOpcode::LDP | ArmOpcode::STP) {
                        let elem_sz = match decoded.operands[0] {
                            ArmOperand::Register(yaxpeax_arm::armv8::a64::SizeCode::W, _) => 4u64,
                            _ => 8u64,
                        };
                        by_base.entry(base).or_default().push(ObservedMemAccess {
                            offset: (offset as u64).saturating_add(elem_sz),
                            size: Some(elem_sz as u8),
                        });
                    }
                }
                ArmOperand::Immediate(v) => {
                    imms.insert(i64::from(v));
                }
                ArmOperand::Imm16(v) => {
                    imms.insert(i64::from(v));
                }
                ArmOperand::Imm64(v) => {
                    imms.insert(v as i64);
                }
                _ => {}
            }
        }
    }

    (by_base, imms)
}

fn access_matches_fields(acc: ObservedMemAccess, fields: &[FieldLayout]) -> bool {
    for f in fields {
        if f.is_array {
            let end = f.offset.saturating_add(f.total_size);
            if acc.offset >= f.offset
                && acc.offset < end
                && (acc.offset - f.offset).is_multiple_of(f.elem_size)
            {
                if let Some(sz) = acc.size {
                    if u64::from(sz) <= f.elem_size || u64::from(sz) <= end - acc.offset {
                        return true;
                    }
                } else {
                    return true;
                }
            }
        } else if acc.offset == f.offset {
            if let Some(sz) = acc.size {
                if u64::from(sz) <= f.total_size {
                    return true;
                }
            } else {
                return true;
            }
        }
    }
    false
}

fn check_type(
    format: TargetFormatIsa,
    slice_bytes: &[u8],
    analysis: Option<&Analysis>,
    entry_va: u64,
    type_str: &str,
) -> MechCheckResult {
    let Some(abi) = Abi::for_format(format, slice_bytes) else {
        return MechCheckResult {
            passed: false,
            reason_code: MechReason::UnsupportedClaimKind.as_u16(),
            checked_items: 0,
        };
    };
    let Some(parsed) = parse_type_claim(type_str, abi.data_model()) else {
        return MechCheckResult {
            passed: false,
            reason_code: MechReason::InvalidSyntax.as_u16(),
            checked_items: 0,
        };
    };
    let Some(func) = analysis.and_then(|a| a.function(entry_va)) else {
        return MechCheckResult {
            passed: false,
            reason_code: MechReason::FunctionNotFound.as_u16(),
            checked_items: 0,
        };
    };

    let (by_base, imms) = match func.isa {
        Isa::X86_64 => collect_mem_accesses_x86(func, 64),
        Isa::X86 => collect_mem_accesses_x86(func, 32),
        Isa::Aarch64 => collect_mem_accesses_arm64(func),
        Isa::Arm32 | Isa::Thumb => collect_mem_accesses_arm32(func),
    };

    match parsed {
        ParsedTypeClaim::Composite { fields } => {
            if by_base.is_empty() {
                return MechCheckResult {
                    passed: false,
                    reason_code: MechReason::TypeNoMemAccessObserved.as_u16(),
                    checked_items: 0,
                };
            }

            // Deduplicate accesses per base register and check whether any base register's
            // observed field offsets match the claimed layout.
            let mut best_match_count = 0usize;
            let mut matched = false;
            let mut total_checked = 0u32;

            for accesses in by_base.values() {
                let unique: BTreeSet<ObservedMemAccess> = accesses.iter().copied().collect();
                total_checked = total_checked.saturating_add(unique.len() as u32);
                if !unique.is_empty()
                    && unique.iter().all(|&a| access_matches_fields(a, &fields))
                    && unique.len() > best_match_count
                {
                    best_match_count = unique.len();
                    matched = true;
                }
            }

            if matched {
                MechCheckResult {
                    passed: true,
                    reason_code: MechReason::Ok.as_u16(),
                    checked_items: best_match_count as u32,
                }
            } else {
                MechCheckResult {
                    passed: false,
                    reason_code: MechReason::TypeOffsetMismatch.as_u16(),
                    checked_items: total_checked,
                }
            }
        }
        ParsedTypeClaim::Enum { values } => {
            let hits = values.iter().filter(|v| imms.contains(v)).count();
            if hits > 0 {
                MechCheckResult {
                    passed: true,
                    reason_code: MechReason::Ok.as_u16(),
                    checked_items: hits as u32,
                }
            } else {
                MechCheckResult {
                    passed: false,
                    reason_code: MechReason::TypeOffsetMismatch.as_u16(),
                    checked_items: values.len() as u32,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_struct_offsets_lp64_and_llp64() {
        let s = "struct Packet { uint32_t tag; uint8_t flags; uint64_t payload; long count; };";
        let ParsedTypeClaim::Composite { fields: lp64 } =
            parse_type_claim(s, DataModel::Lp64).unwrap()
        else {
            panic!("expected struct");
        };
        assert_eq!(lp64[0].offset, 0);
        assert_eq!(lp64[1].offset, 4);
        assert_eq!(lp64[2].offset, 8);
        assert_eq!(lp64[3].offset, 16);
        assert_eq!(lp64[3].total_size, 8);

        let ParsedTypeClaim::Composite { fields: llp64 } =
            parse_type_claim(s, DataModel::Llp64).unwrap()
        else {
            panic!("expected struct");
        };
        assert_eq!(llp64[3].offset, 16);
        assert_eq!(llp64[3].total_size, 4);
    }

    #[test]
    fn parses_sig_parameter_classes() {
        let p = parse_sig_claim(
            "int compute(const char *buf, size_t len, double scale)",
            DataModel::Lp64,
        )
        .unwrap();
        assert!(!p.returns_void);
        assert!(!p.returns_float);
        assert!(!p.variadic);
        assert_eq!(p.param_is_float, vec![false, false, true]);

        let p2 = parse_sig_claim("void noop(void)", DataModel::Lp64).unwrap();
        assert!(p2.returns_void);
        assert!(p2.param_is_float.is_empty());
    }
}
