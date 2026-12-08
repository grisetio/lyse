#![forbid(unsafe_code)]

//! Clean-room Component #3 (`docs/ARCHITECTURE.md` §8.3; see `PROVENANCE.md`):
//! - Mach-O `LC_DYLD_CHAINED_FIXUPS` header, imports, segment starts, and pointer chain walker
//!   covering `DYLD_CHAINED_PTR_64`, `DYLD_CHAINED_PTR_64_OFFSET`, `DYLD_CHAINED_PTR_ARM64E`,
//!   `DYLD_CHAINED_PTR_ARM64E_USERLAND`, and `DYLD_CHAINED_PTR_ARM64E_USERLAND24` (with PAC metadata).
//! - Mach-O `LC_FUNCTION_STARTS` ULEB128 function-start decoder.
//! - Mach-O `LC_CODE_SIGNATURE` `CS_SuperBlob`, `CS_BlobIndex`, `CS_CodeDirectory`, and
//!   entitlement presence parser.
//! - Mach-O `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` FairPlay detection for 32-bit and
//!   64-bit, little- and big-endian thin slices (fail-closed gate, `E_FAIRPLAY_ENCRYPTED`).
//!
//! Redaction guarantee (`INV-RED-1..7`): raw symbol names, code-directory identifiers, and
//! entitlement payloads NEVER leave this module as raw text. Only canonical `Handle`s,
//! `SAFE_TOKENS` indices, addresses, and closed enums/flags are exposed.

use std::collections::BTreeSet;

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::wire::{ErrorCode, TypedError};

use crate::demangle::{Demangler, canonical_sym_handle, is_known_noreturn, match_safe_token};

// Public Mach-O load command constants (`mach-o/loader.h`).
const MH_MAGIC: u32 = 0xfeed_face;
const MH_CIGAM: u32 = 0xcefa_edfe;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM_64: u32 = 0xcffa_edfe;
const MACH_HEADER_SIZE: usize = 28;
const MACH_HEADER_64_SIZE: usize = 32;
const LC_ENCRYPTION_INFO: u32 = 0x21;
const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
/// `sizeof(struct encryption_info_command)`.
const ENCRYPTION_INFO_SIZE: usize = 20;
/// `sizeof(struct encryption_info_command_64)` (includes trailing `pad`).
const ENCRYPTION_INFO_64_SIZE: usize = 24;
const LC_SEGMENT_64: u32 = 0x19;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;

// Public chained fixup constants (`mach-o/fixup-chains.h`).
const DYLD_CHAINED_IMPORT: u32 = 1;
const DYLD_CHAINED_IMPORT_ADDEND: u32 = 2;
const DYLD_CHAINED_IMPORT_ADDEND64: u32 = 3;

const DYLD_CHAINED_PTR_START_NONE: u16 = 0xFFFF;
const DYLD_CHAINED_PTR_START_MULTI: u16 = 0x8000;
const DYLD_CHAINED_PTR_START_LAST: u16 = 0x8000;

// Public code-signature constants (`osfmk/kern/cs_blobs.h`, `Security/CSCommon.h`).
pub const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
pub const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
pub const CSMAGIC_REQUIREMENTS: u32 = 0xfade_0c01;
pub const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
pub const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS: u32 = 0xfade_7172;
pub const CSMAGIC_BLOBWRAPPER: u32 = 0xfade_0b01;

const CSSLOT_CODEDIRECTORY: u32 = 0;
const CSSLOT_REQUIREMENTS: u32 = 2;
const CSSLOT_ENTITLEMENTS: u32 = 5;
const CSSLOT_DER_ENTITLEMENTS: u32 = 7;
const CSSLOT_ALTERNATE_CODEDIRECTORIES: u32 = 0x1000;
const CSSLOT_ALTERNATE_CODEDIRECTORIES_LIMIT: u32 = 0x1005;
const CSSLOT_SIGNATURESLOT: u32 = 0x10000;

/// Cap on total chained fixup entries walked per binary (guards hostile circular chains).
const MAX_CHAINED_FIXUPS: usize = 524_288;
/// Cap on function starts decoded from `LC_FUNCTION_STARTS`.
const MAX_FUNCTION_STARTS: usize = 262_144;
/// Cap on SuperBlob index entries.
const MAX_SUPERBLOB_SLOTS: u32 = 1024;
/// Cap on chained import table entries.
const MAX_CHAINED_IMPORTS: u32 = 131_072;
/// Cap on load commands walked by the strict FairPlay gate (larger `ncmds` fails closed).
const MAX_LOAD_COMMANDS: u32 = 4096;

// `E_VALIDATION_FAILED` details for the strict encryption load-command walker.
const ENC_DETAIL_TRUNCATED_HEADER: u64 = 0x2c01;
const ENC_DETAIL_TOO_MANY_CMDS: u64 = 0x2c02;
const ENC_DETAIL_CMDS_OUT_OF_BOUNDS: u64 = 0x2c03;
const ENC_DETAIL_BAD_CMDSIZE: u64 = 0x2c04;
const ENC_DETAIL_TRUNCATED_ENCRYPTION_CMD: u64 = 0x2c05;
const ENC_DETAIL_ENCRYPTED_RANGE_OUT_OF_BOUNDS: u64 = 0x2c06;

/// Chained pointer format (`mach-o/fixup-chains.h`).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainedPtrFormat {
    Arm64e = 1,
    Ptr64 = 2,
    Ptr64Offset = 6,
    Arm64eUserland = 7,
    Arm64eUserland24 = 12,
}

impl ChainedPtrFormat {
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::Arm64e),
            2 => Some(Self::Ptr64),
            6 => Some(Self::Ptr64Offset),
            7 => Some(Self::Arm64eUserland),
            12 => Some(Self::Arm64eUserland24),
            _ => None,
        }
    }

    /// Stride in bytes multiplied by the `next` delta field.
    pub const fn stride(self) -> u64 {
        match self {
            Self::Arm64e => 8,
            Self::Ptr64 | Self::Ptr64Offset | Self::Arm64eUserland | Self::Arm64eUserland24 => 4,
        }
    }
}

/// ARM64e Pointer Authentication key identifier.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PacKey {
    Ia = 0,
    Ib = 1,
    Da = 2,
    Db = 3,
}

impl PacKey {
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x3 {
            0 => Self::Ia,
            1 => Self::Ib,
            2 => Self::Da,
            _ => Self::Db,
        }
    }
}

/// Typed Pointer Authentication signing metadata carried on authenticated ARM64e fixups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacMetadata {
    pub key: PacKey,
    pub addr_diversified: bool,
    pub diversity: u16,
}

/// One chained rebase fixup location and resolved target VA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainedRebase {
    pub va: u64,
    pub file_off: u64,
    pub target_va: u64,
    pub format: ChainedPtrFormat,
    pub pac: Option<PacMetadata>,
}

/// One chained bind fixup location with redacted symbol handle and optional allowlist index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainedBind {
    pub va: u64,
    pub file_off: u64,
    pub ordinal: u32,
    pub addend: i64,
    pub lib_ordinal: i16,
    pub weak_import: bool,
    pub format: ChainedPtrFormat,
    pub pac: Option<PacMetadata>,
    pub sym_handle: Handle,
    pub safe_token: Option<u16>,
    /// True if the bound symbol matches a known non-returning library function.
    pub is_noreturn: bool,
    /// Slice-relative file offset of the import name bytes hashed into `sym_handle`.
    pub name_file_off: u64,
    /// Length of those name bytes; `0` when the import has no name in the file.
    pub name_len: u32,
}

/// Parsed `LC_DYLD_CHAINED_FIXUPS` summary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChainedFixupsInfo {
    pub pointer_formats: BTreeSet<ChainedPtrFormat>,
    pub rebases: Vec<ChainedRebase>,
    pub binds: Vec<ChainedBind>,
    /// `(va, 8)` relocation ranges for `lyse-disasm` `fn_content_hash` v1 normalization.
    pub fixup_ranges: Vec<(u64, u8)>,
    pub pac_fixup_count: u32,
}

/// Hash algorithm declared by `CS_CodeDirectory` (`CS_HASHTYPE_*`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CsHashType {
    NoHash = 0,
    Sha1 = 1,
    Sha256 = 2,
    Sha256Truncated = 3,
    Sha384 = 4,
    Unknown(u8),
}

impl CsHashType {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::NoHash,
            1 => Self::Sha1,
            2 => Self::Sha256,
            3 => Self::Sha256Truncated,
            4 => Self::Sha384,
            other => Self::Unknown(other),
        }
    }
}

/// Typed `CS_CodeDirectory` flags (`Security/CSCommon.h`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CodeDirFlags {
    pub raw: u32,
    pub adhoc: bool,
    pub hard: bool,
    pub kill: bool,
    pub runtime: bool,
    pub linker_signed: bool,
}

impl CodeDirFlags {
    pub const fn from_raw(raw: u32) -> Self {
        Self {
            raw,
            adhoc: (raw & 0x0000_0002) != 0,
            hard: (raw & 0x0000_0100) != 0,
            kill: (raw & 0x0000_0200) != 0,
            runtime: (raw & 0x0001_0000) != 0,
            linker_signed: (raw & 0x0002_0000) != 0,
        }
    }
}

/// Parsed `LC_CODE_SIGNATURE` SuperBlob metadata (strictly redacted; zero raw strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeSignatureInfo {
    pub version: u32,
    pub flags: CodeDirFlags,
    pub page_size: u32,
    pub hash_type: CsHashType,
    pub hash_size: u8,
    pub code_limit: u32,
    pub code_slots: u32,
    pub special_slots: u32,
    pub has_entitlements: bool,
    pub entitlements_len: u32,
    pub has_der_entitlements: bool,
    pub has_requirements: bool,
    pub has_cms_signature: bool,
    /// Canonical redacted handle of the CodeDirectory identifier (`sym@fo:0x...#...`), if present.
    pub ident_handle: Option<Handle>,
    /// Canonical redacted handle of the XML entitlements blob (`str@fo:0x...#...`), if present.
    pub entitlements_handle: Option<Handle>,
}

/// Combined clean-room Mach-O metadata extracted from a single 64-bit Mach-O slice.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MachoCleanroomFacts {
    pub text_vmaddr: u64,
    pub function_starts: Vec<u64>,
    pub chained_fixups: Option<ChainedFixupsInfo>,
    pub code_signature: Option<CodeSignatureInfo>,
    /// `LC_ENCRYPTION_INFO{,_64}` summary (first with `cryptid != 0`, else first seen).
    pub encryption_info: Option<EncryptionInfo>,
}

/// Typed `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` contents (numeric fields only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptionInfo {
    /// File offset of the encrypted range, relative to the slice start.
    pub cryptoff: u32,
    /// Length of the encrypted range in bytes.
    pub cryptsize: u32,
    /// FairPlay encryption system id; `0` means not encrypted (or already decrypted).
    pub cryptid: u32,
    /// `true` for `LC_ENCRYPTION_INFO_64`, `false` for `LC_ENCRYPTION_INFO`.
    pub is_64: bool,
}

#[derive(Debug, Clone, Copy)]
struct Seg64 {
    vmaddr: u64,
    fileoff: u64,
    filesize: u64,
}

#[derive(Debug, Clone, Copy)]
struct LinkeditData {
    dataoff: u32,
    datasize: u32,
}

#[derive(Debug, Clone, Copy)]
struct MachoLayout {
    big_endian: bool,
    text_vmaddr: u64,
    segments: [Option<Seg64>; 64],
    seg_count: usize,
    chained_fixups: Option<LinkeditData>,
    function_starts: Option<LinkeditData>,
    code_signature: Option<LinkeditData>,
}

#[inline]
fn read_u16(buf: &[u8], off: usize, be: bool) -> Option<u16> {
    let b = buf.get(off..off.checked_add(2)?)?;
    Some(if be {
        u16::from_be_bytes([b[0], b[1]])
    } else {
        u16::from_le_bytes([b[0], b[1]])
    })
}

#[inline]
fn read_u32(buf: &[u8], off: usize, be: bool) -> Option<u32> {
    let b = buf.get(off..off.checked_add(4)?)?;
    Some(if be {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    })
}

#[inline]
fn read_u64(buf: &[u8], off: usize, be: bool) -> Option<u64> {
    let b = buf.get(off..off.checked_add(8)?)?;
    Some(if be {
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    } else {
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    })
}

#[inline]
fn read_be_u32(buf: &[u8], off: usize) -> Option<u32> {
    read_u32(buf, off, true)
}

fn parse_layout(bytes: &[u8]) -> Option<MachoLayout> {
    if bytes.len() < 32 {
        return None;
    }
    let magic_le = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let big_endian = match magic_le {
        MH_MAGIC_64 => false,
        MH_CIGAM_64 => true,
        _ => return None,
    };

    let ncmds = read_u32(bytes, 16, big_endian)?;
    let sizeofcmds = read_u32(bytes, 20, big_endian)? as usize;
    let cmds_end = 32usize.checked_add(sizeofcmds)?;
    if cmds_end > bytes.len() {
        return None;
    }

    let mut segments = [None; 64];
    let mut seg_count = 0usize;
    let mut text_vmaddr = 0u64;
    let mut has_text = false;
    let mut chained_fixups = None;
    let mut function_starts = None;
    let mut code_signature = None;

    let mut pos = 32usize;
    for _ in 0..ncmds.min(4096) {
        if pos.checked_add(8)? > cmds_end {
            break;
        }
        let cmd = read_u32(bytes, pos, big_endian)?;
        let cmdsize = read_u32(bytes, pos + 4, big_endian)? as usize;
        if cmdsize < 8 || pos.checked_add(cmdsize)? > cmds_end {
            break;
        }

        match cmd {
            LC_SEGMENT_64 if cmdsize >= 72 => {
                let segname = &bytes[pos + 8..pos + 24];
                let vmaddr = read_u64(bytes, pos + 24, big_endian)?;
                let fileoff = read_u64(bytes, pos + 40, big_endian)?;
                let filesize = read_u64(bytes, pos + 48, big_endian)?;
                let is_text = segname.starts_with(b"__TEXT\0");
                if is_text && !has_text {
                    text_vmaddr = vmaddr;
                    has_text = true;
                }
                if seg_count < segments.len() {
                    segments[seg_count] = Some(Seg64 {
                        vmaddr,
                        fileoff,
                        filesize,
                    });
                    seg_count += 1;
                }
            }
            LC_DYLD_CHAINED_FIXUPS if cmdsize >= 16 => {
                chained_fixups = Some(LinkeditData {
                    dataoff: read_u32(bytes, pos + 8, big_endian)?,
                    datasize: read_u32(bytes, pos + 12, big_endian)?,
                });
            }
            LC_FUNCTION_STARTS if cmdsize >= 16 => {
                function_starts = Some(LinkeditData {
                    dataoff: read_u32(bytes, pos + 8, big_endian)?,
                    datasize: read_u32(bytes, pos + 12, big_endian)?,
                });
            }
            LC_CODE_SIGNATURE if cmdsize >= 16 => {
                code_signature = Some(LinkeditData {
                    dataoff: read_u32(bytes, pos + 8, big_endian)?,
                    datasize: read_u32(bytes, pos + 12, big_endian)?,
                });
            }
            _ => {}
        }

        pos = pos.checked_add(cmdsize)?;
    }

    Some(MachoLayout {
        big_endian,
        text_vmaddr,
        segments,
        seg_count,
        chained_fixups,
        function_starts,
        code_signature,
    })
}

/// Decode `LC_FUNCTION_STARTS` ULEB128 delta-encoded function entry addresses.
pub fn parse_function_starts(blob: &[u8], text_vmaddr: u64) -> Vec<u64> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut addr = text_vmaddr;

    while pos < blob.len() && out.len() < MAX_FUNCTION_STARTS {
        let mut delta = 0u64;
        let mut shift = 0u32;
        let mut terminated = false;

        while pos < blob.len() {
            let byte = blob[pos];
            pos += 1;
            if shift < 64 {
                delta |= u64::from(byte & 0x7f) << shift;
            }
            if (byte & 0x80) == 0 {
                terminated = true;
                break;
            }
            shift = shift.saturating_add(7);
            if shift >= 70 {
                return out;
            }
        }

        if !terminated || delta == 0 {
            break;
        }
        let Some(next) = addr.checked_add(delta) else {
            break;
        };
        addr = next;
        out.push(addr);
    }

    out
}

#[derive(Debug, Clone, Copy)]
struct ParsedImportEntry {
    lib_ordinal: i16,
    weak_import: bool,
    addend: i64,
    sym_handle: Handle,
    safe_token: Option<u16>,
    is_noreturn: bool,
    name_file_off: u64,
    name_len: u32,
}

fn read_cstr_bytes(buf: &[u8], start: usize) -> Option<&[u8]> {
    if start >= buf.len() {
        return None;
    }
    let tail = &buf[start..];
    let len = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    let capped = len.min(4096);
    Some(&tail[..capped])
}

struct ChainedImportsHeader {
    blob_file_off: u64,
    imports_offset: u32,
    symbols_offset: u32,
    imports_count: u32,
    imports_format: u32,
    big_endian: bool,
}

fn parse_chained_imports(
    blob: &[u8],
    hdr: &ChainedImportsHeader,
    demangler: &dyn Demangler,
) -> Vec<ParsedImportEntry> {
    let count = hdr.imports_count.min(MAX_CHAINED_IMPORTS) as usize;
    let mut out = Vec::with_capacity(count.min(256));
    let sym_base = hdr.symbols_offset as usize;
    let imp_base = hdr.imports_offset as usize;
    let be = hdr.big_endian;
    let blob_file_off = hdr.blob_file_off;
    let imports_format = hdr.imports_format;

    for i in 0..count {
        let parsed = match imports_format {
            DYLD_CHAINED_IMPORT => {
                let Some(off) = imp_base.checked_add(i.saturating_mul(4)) else {
                    break;
                };
                let Some(word) = read_u32(blob, off, be) else {
                    break;
                };
                let lib_ordinal = i16::from((word & 0xff) as i8);
                let weak_import = ((word >> 8) & 1) != 0;
                let name_offset = (word >> 9) as usize;
                (lib_ordinal, weak_import, name_offset, 0i64)
            }
            DYLD_CHAINED_IMPORT_ADDEND => {
                let Some(off) = imp_base.checked_add(i.saturating_mul(8)) else {
                    break;
                };
                let Some(word) = read_u32(blob, off, be) else {
                    break;
                };
                let Some(addend_u) = read_u32(blob, off + 4, be) else {
                    break;
                };
                let lib_ordinal = i16::from((word & 0xff) as i8);
                let weak_import = ((word >> 8) & 1) != 0;
                let name_offset = (word >> 9) as usize;
                (
                    lib_ordinal,
                    weak_import,
                    name_offset,
                    i64::from(addend_u as i32),
                )
            }
            DYLD_CHAINED_IMPORT_ADDEND64 => {
                let Some(off) = imp_base.checked_add(i.saturating_mul(16)) else {
                    break;
                };
                let Some(word) = read_u64(blob, off, be) else {
                    break;
                };
                let Some(addend_u) = read_u64(blob, off + 8, be) else {
                    break;
                };
                let lib_ordinal = (word & 0xffff) as i16;
                let weak_import = ((word >> 16) & 1) != 0;
                let name_offset = (word >> 32) as usize;
                (lib_ordinal, weak_import, name_offset, addend_u as i64)
            }
            _ => break,
        };

        let (lib_ordinal, weak_import, name_offset, addend) = parsed;
        let name_pos = sym_base.saturating_add(name_offset);
        let raw_name = read_cstr_bytes(blob, name_pos).unwrap_or(b"");
        let name_file_off = blob_file_off.saturating_add(name_pos as u64);
        let sym_handle = canonical_sym_handle(HandleLoc::FileOff(name_file_off), raw_name);
        let name_str = std::str::from_utf8(raw_name).unwrap_or("");
        let safe_token = match_safe_token(name_str, demangler);
        let is_noreturn = is_known_noreturn(name_str, demangler);

        out.push(ParsedImportEntry {
            lib_ordinal,
            weak_import,
            addend,
            sym_handle,
            safe_token,
            is_noreturn,
            name_file_off: if raw_name.is_empty() {
                0
            } else {
                name_file_off
            },
            name_len: raw_name.len() as u32,
        });
    }

    out
}

#[inline]
fn sign_extend(val: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((val << shift) as i64) >> shift
}

/// Result of decoding one 64-bit chained pointer word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodedChainedPtr {
    Rebase {
        target_va: u64,
        pac: Option<PacMetadata>,
        next: u64,
    },
    Bind {
        ordinal: u32,
        inline_addend: i64,
        pac: Option<PacMetadata>,
        next: u64,
    },
}

/// Decode one 64-bit chained pointer word for the given [`ChainedPtrFormat`].
pub fn decode_chained_ptr(
    raw: u64,
    format: ChainedPtrFormat,
    text_vmaddr: u64,
) -> DecodedChainedPtr {
    match format {
        ChainedPtrFormat::Ptr64 | ChainedPtrFormat::Ptr64Offset => {
            let bind = (raw >> 63) & 1 != 0;
            let next = (raw >> 51) & 0xfff;
            if bind {
                let ordinal = (raw & 0x00ff_ffff) as u32;
                let inline_addend = ((raw >> 24) & 0xff) as i64;
                DecodedChainedPtr::Bind {
                    ordinal,
                    inline_addend,
                    pac: None,
                    next,
                }
            } else {
                let target = raw & 0x000f_ffff_ffff; // 36 bits
                let high8 = (raw >> 36) & 0xff;
                let base_target = if format == ChainedPtrFormat::Ptr64Offset {
                    text_vmaddr.wrapping_add(target)
                } else {
                    target
                };
                let target_va = (high8 << 56) | (base_target & 0x00ff_ffff_ffff_ffff);
                DecodedChainedPtr::Rebase {
                    target_va,
                    pac: None,
                    next,
                }
            }
        }
        ChainedPtrFormat::Arm64e
        | ChainedPtrFormat::Arm64eUserland
        | ChainedPtrFormat::Arm64eUserland24 => {
            let auth = (raw >> 63) & 1 != 0;
            let bind = (raw >> 62) & 1 != 0;
            let next = (raw >> 51) & 0x7ff;

            let pac = if auth {
                Some(PacMetadata {
                    diversity: ((raw >> 32) & 0xffff) as u16,
                    addr_diversified: ((raw >> 48) & 1) != 0,
                    key: PacKey::from_bits(((raw >> 49) & 0x3) as u8),
                })
            } else {
                None
            };

            if bind {
                let ordinal = if format == ChainedPtrFormat::Arm64eUserland24 {
                    (raw & 0x00ff_ffff) as u32
                } else {
                    (raw & 0xffff) as u32
                };
                let inline_addend = if auth {
                    0
                } else {
                    sign_extend((raw >> 32) & 0x7_ffff, 19)
                };
                DecodedChainedPtr::Bind {
                    ordinal,
                    inline_addend,
                    pac,
                    next,
                }
            } else if auth {
                // Authenticated rebase always encodes a 32-bit offset from `__TEXT` base.
                let target_off = raw & 0xffff_ffff;
                DecodedChainedPtr::Rebase {
                    target_va: text_vmaddr.wrapping_add(target_off),
                    pac,
                    next,
                }
            } else {
                // Unauthenticated ARM64e rebase: 43-bit target + 8-bit high8.
                let target = raw & 0x07ff_ffff_ffff;
                let high8 = (raw >> 43) & 0xff;
                let base_target = if matches!(
                    format,
                    ChainedPtrFormat::Arm64eUserland | ChainedPtrFormat::Arm64eUserland24
                ) {
                    text_vmaddr.wrapping_add(target)
                } else {
                    target
                };
                let target_va = (high8 << 56) | (base_target & 0x00ff_ffff_ffff_ffff);
                DecodedChainedPtr::Rebase {
                    target_va,
                    pac: None,
                    next,
                }
            }
        }
    }
}

struct ChainWalkCtx<'a> {
    slice_bytes: &'a [u8],
    seg: Seg64,
    format: ChainedPtrFormat,
    text_vmaddr: u64,
    big_endian: bool,
    imports: &'a [ParsedImportEntry],
}

fn walk_chain(ctx: &ChainWalkCtx<'_>, start_file_off: u64, info: &mut ChainedFixupsInfo) {
    let slice_bytes = ctx.slice_bytes;
    let seg = ctx.seg;
    let format = ctx.format;
    let text_vmaddr = ctx.text_vmaddr;
    let be = ctx.big_endian;
    let imports = ctx.imports;
    let stride = format.stride();
    let mut cur_file_off = start_file_off;
    let seg_file_end = seg
        .fileoff
        .saturating_add(seg.filesize)
        .min(slice_bytes.len() as u64);

    while info.fixup_ranges.len() < MAX_CHAINED_FIXUPS {
        if cur_file_off < seg.fileoff || cur_file_off.saturating_add(8) > seg_file_end {
            break;
        }
        let Some(raw) = read_u64(slice_bytes, cur_file_off as usize, be) else {
            break;
        };
        let va = seg.vmaddr.wrapping_add(cur_file_off - seg.fileoff);
        info.fixup_ranges.push((va, 8));

        let next = match decode_chained_ptr(raw, format, text_vmaddr) {
            DecodedChainedPtr::Rebase {
                target_va,
                pac,
                next,
            } => {
                if pac.is_some() {
                    info.pac_fixup_count = info.pac_fixup_count.saturating_add(1);
                }
                info.rebases.push(ChainedRebase {
                    va,
                    file_off: cur_file_off,
                    target_va,
                    format,
                    pac,
                });
                next
            }
            DecodedChainedPtr::Bind {
                ordinal,
                inline_addend,
                pac,
                next,
            } => {
                if pac.is_some() {
                    info.pac_fixup_count = info.pac_fixup_count.saturating_add(1);
                }
                let imp = imports.get(ordinal as usize).copied();
                let entry = imp.unwrap_or(ParsedImportEntry {
                    lib_ordinal: 0,
                    weak_import: false,
                    addend: 0,
                    sym_handle: canonical_sym_handle(HandleLoc::Va(va), &ordinal.to_le_bytes()),
                    safe_token: None,
                    is_noreturn: false,
                    name_file_off: 0,
                    name_len: 0,
                });
                info.binds.push(ChainedBind {
                    va,
                    file_off: cur_file_off,
                    ordinal,
                    addend: entry.addend.wrapping_add(inline_addend),
                    lib_ordinal: entry.lib_ordinal,
                    weak_import: entry.weak_import,
                    format,
                    pac,
                    sym_handle: entry.sym_handle,
                    safe_token: entry.safe_token,
                    is_noreturn: entry.is_noreturn,
                    name_file_off: entry.name_file_off,
                    name_len: entry.name_len,
                });
                next
            }
        };

        if next == 0 {
            break;
        }
        let delta = next.saturating_mul(stride);
        if delta == 0 {
            break;
        }
        let Some(next_off) = cur_file_off.checked_add(delta) else {
            break;
        };
        if next_off <= cur_file_off {
            break;
        }
        cur_file_off = next_off;
    }
}

fn parse_chained_fixups(
    slice_bytes: &[u8],
    layout: &MachoLayout,
    loc: LinkeditData,
    demangler: &dyn Demangler,
) -> Option<ChainedFixupsInfo> {
    let start = loc.dataoff as usize;
    let end = start.checked_add(loc.datasize as usize)?;
    let blob = slice_bytes.get(start..end)?;
    if blob.len() < 28 {
        return None;
    }

    let be = layout.big_endian;
    let version = read_u32(blob, 0, be)?;
    if version != 0 {
        return None;
    }
    let starts_offset = read_u32(blob, 4, be)? as usize;
    let imports_offset = read_u32(blob, 8, be)?;
    let symbols_offset = read_u32(blob, 12, be)?;
    let imports_count = read_u32(blob, 16, be)?;
    let imports_format = read_u32(blob, 20, be)?;
    let symbols_format = read_u32(blob, 24, be)?;

    // Only uncompressed symbols (0) are supported directly; if compressed, still parse fixup ranges.
    let imports = if symbols_format == 0 {
        parse_chained_imports(
            blob,
            &ChainedImportsHeader {
                blob_file_off: u64::from(loc.dataoff),
                imports_offset,
                symbols_offset,
                imports_count,
                imports_format,
                big_endian: be,
            },
            demangler,
        )
    } else {
        Vec::new()
    };

    let seg_count = read_u32(blob, starts_offset, be)? as usize;
    let seg_count = seg_count.min(64);
    let mut info = ChainedFixupsInfo::default();

    for seg_idx in 0..seg_count {
        let off_pos = starts_offset.checked_add(4)?.checked_add(seg_idx * 4)?;
        let seg_info_rel = read_u32(blob, off_pos, be)? as usize;
        if seg_info_rel == 0 {
            continue;
        }
        let seg_info_pos = starts_offset.checked_add(seg_info_rel)?;
        if seg_info_pos.checked_add(22)? > blob.len() {
            continue;
        }

        let seg_info_size = read_u32(blob, seg_info_pos, be)? as usize;
        let page_size = u64::from(read_u16(blob, seg_info_pos + 4, be)?);
        let pointer_format_raw = read_u16(blob, seg_info_pos + 6, be)?;
        let segment_offset = read_u64(blob, seg_info_pos + 8, be)?;
        let page_count = read_u16(blob, seg_info_pos + 20, be)? as usize;

        if page_size == 0 || page_count == 0 {
            continue;
        }
        let Some(format) = ChainedPtrFormat::from_u16(pointer_format_raw) else {
            continue;
        };
        info.pointer_formats.insert(format);

        // Locate matching LC_SEGMENT_64 (by index first, fallback by fileoff == segment_offset).
        let seg = layout
            .segments
            .get(seg_idx)
            .and_then(|s| *s)
            .or_else(|| {
                layout.segments[..layout.seg_count]
                    .iter()
                    .flatten()
                    .copied()
                    .find(|s| s.fileoff == segment_offset)
            })
            .unwrap_or(Seg64 {
                vmaddr: layout.text_vmaddr.wrapping_add(segment_offset),
                fileoff: segment_offset,
                filesize: (slice_bytes.len() as u64).saturating_sub(segment_offset),
            });

        let page_starts_base = seg_info_pos + 22;
        let seg_info_end = seg_info_pos
            .saturating_add(seg_info_size.max(22 + page_count * 2))
            .min(blob.len());

        for page_idx in 0..page_count {
            let ps_off = page_starts_base.checked_add(page_idx * 2)?;
            if ps_off + 2 > seg_info_end {
                break;
            }
            let page_start = read_u16(blob, ps_off, be)?;
            if page_start == DYLD_CHAINED_PTR_START_NONE {
                continue;
            }

            let page_file_base = seg
                .fileoff
                .saturating_add((page_idx as u64).saturating_mul(page_size));

            let walk_ctx = ChainWalkCtx {
                slice_bytes,
                seg,
                format,
                text_vmaddr: layout.text_vmaddr,
                big_endian: be,
                imports: &imports,
            };

            if (page_start & DYLD_CHAINED_PTR_START_MULTI) != 0 {
                // Overflow table of multiple chain starts for one page.
                let first_idx = usize::from(page_start & !DYLD_CHAINED_PTR_START_MULTI);
                for overflow_idx in (first_idx..).take(256) {
                    let entry_off = page_starts_base.checked_add(overflow_idx.saturating_mul(2))?;
                    if entry_off + 2 > seg_info_end {
                        break;
                    }
                    let entry = read_u16(blob, entry_off, be)?;
                    let offset_in_page = u64::from(entry & !DYLD_CHAINED_PTR_START_LAST);
                    walk_chain(
                        &walk_ctx,
                        page_file_base.saturating_add(offset_in_page),
                        &mut info,
                    );
                    if (entry & DYLD_CHAINED_PTR_START_LAST) != 0 {
                        break;
                    }
                }
            } else {
                walk_chain(
                    &walk_ctx,
                    page_file_base.saturating_add(u64::from(page_start)),
                    &mut info,
                );
            }
        }
    }

    Some(info)
}

/// Parse an `LC_CODE_SIGNATURE` SuperBlob (`0xfade0cc0`) into typed, redacted metadata.
///
/// Never emits raw identifier text or raw entitlement XML/DER bytes.
pub fn parse_code_signature_superblob(
    blob: &[u8],
    blob_file_off: u64,
) -> Option<CodeSignatureInfo> {
    if blob.len() < 12 {
        return None;
    }
    let magic = read_be_u32(blob, 0)?;
    if magic != CSMAGIC_EMBEDDED_SIGNATURE {
        return None;
    }
    let total_len = read_be_u32(blob, 4)? as usize;
    if total_len < 12 || total_len > blob.len() {
        return None;
    }
    let count = read_be_u32(blob, 8)?;
    if count > MAX_SUPERBLOB_SLOTS {
        return None;
    }

    let mut primary_cd: Option<(usize, usize)> = None;
    let mut alt_cd: Option<(usize, usize)> = None;
    let mut has_entitlements = false;
    let mut entitlements_len = 0u32;
    let mut entitlements_handle = None;
    let mut has_der_entitlements = false;
    let mut has_requirements = false;
    let mut has_cms_signature = false;

    for i in 0..count as usize {
        let idx_off = 12usize.checked_add(i.checked_mul(8)?)?;
        if idx_off + 8 > total_len {
            break;
        }
        let slot_type = read_be_u32(blob, idx_off)?;
        let slot_off = read_be_u32(blob, idx_off + 4)? as usize;
        if slot_off.checked_add(8)? > total_len {
            continue;
        }
        let slot_magic = read_be_u32(blob, slot_off)?;
        let slot_len = read_be_u32(blob, slot_off + 4)? as usize;
        if slot_len < 8 || slot_off.checked_add(slot_len)? > total_len {
            continue;
        }

        match slot_type {
            CSSLOT_CODEDIRECTORY if slot_magic == CSMAGIC_CODEDIRECTORY => {
                primary_cd = Some((slot_off, slot_len));
            }
            CSSLOT_ALTERNATE_CODEDIRECTORIES..=CSSLOT_ALTERNATE_CODEDIRECTORIES_LIMIT
                if slot_magic == CSMAGIC_CODEDIRECTORY && alt_cd.is_none() =>
            {
                alt_cd = Some((slot_off, slot_len));
            }
            CSSLOT_ENTITLEMENTS if slot_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS => {
                has_entitlements = true;
                let payload_len = slot_len.saturating_sub(8);
                entitlements_len = u32::try_from(payload_len).unwrap_or(u32::MAX);
                let payload = &blob[slot_off + 8..slot_off + slot_len];
                entitlements_handle = Some(Handle::from_raw_bytes(
                    HandleKind::Str,
                    HandleLoc::FileOff(blob_file_off.saturating_add((slot_off + 8) as u64)),
                    payload,
                ));
            }
            CSSLOT_DER_ENTITLEMENTS if slot_magic == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS => {
                has_der_entitlements = true;
            }
            CSSLOT_REQUIREMENTS if slot_magic == CSMAGIC_REQUIREMENTS => {
                has_requirements = true;
            }
            CSSLOT_SIGNATURESLOT if slot_magic == CSMAGIC_BLOBWRAPPER => {
                // An empty CMS wrapper (length == 8) indicates ad-hoc / unsigned.
                has_cms_signature = slot_len > 8;
            }
            _ => {
                if slot_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS {
                    has_entitlements = true;
                    entitlements_len =
                        u32::try_from(slot_len.saturating_sub(8)).unwrap_or(u32::MAX);
                } else if slot_magic == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS {
                    has_der_entitlements = true;
                }
            }
        }
    }

    let (cd_off, cd_len) = primary_cd.or(alt_cd)?;
    if cd_len < 44 {
        return None;
    }
    let cd = &blob[cd_off..cd_off + cd_len];

    let version = read_be_u32(cd, 8)?;
    let flags = CodeDirFlags::from_raw(read_be_u32(cd, 12)?);
    let ident_offset = read_be_u32(cd, 20)? as usize;
    let special_slots = read_be_u32(cd, 24)?;
    let code_slots = read_be_u32(cd, 28)?;
    let code_limit = read_be_u32(cd, 32)?;
    let hash_size = cd[36];
    let hash_type = CsHashType::from_u8(cd[37]);
    let page_size_log2 = cd[39];
    let page_size = if page_size_log2 == 0 || page_size_log2 >= 31 {
        0
    } else {
        1u32 << page_size_log2
    };

    let ident_handle = if ident_offset >= 44 && ident_offset < cd.len() {
        read_cstr_bytes(cd, ident_offset).map(|raw_ident| {
            canonical_sym_handle(
                HandleLoc::FileOff(
                    blob_file_off
                        .saturating_add(cd_off as u64)
                        .saturating_add(ident_offset as u64),
                ),
                raw_ident,
            )
        })
    } else {
        None
    };

    Some(CodeSignatureInfo {
        version,
        flags,
        page_size,
        hash_type,
        hash_size,
        code_limit,
        code_slots,
        special_slots,
        has_entitlements,
        entitlements_len,
        has_der_entitlements,
        has_requirements,
        has_cms_signature,
        ident_handle,
        entitlements_handle,
    })
}

/// Strictly walk every load command of a thin Mach-O (32/64-bit, either endianness) and
/// collect all `LC_ENCRYPTION_INFO{,_64}` commands.
///
/// Returns `Ok(vec![])` if `bytes` does not start with a thin Mach-O magic. Any structural
/// defect that prevents a complete walk fails closed with `E_VALIDATION_FAILED`, because an
/// incomplete walk cannot prove the absence of an encryption command.
fn collect_encryption_commands(bytes: &[u8]) -> Result<Vec<EncryptionInfo>, TypedError> {
    let invalid = |detail| TypedError::new(ErrorCode::ValidationFailed, detail);

    let Some(magic) = bytes.get(0..4) else {
        return Ok(Vec::new());
    };
    let (big_endian, header_size) =
        match u32::from_le_bytes([magic[0], magic[1], magic[2], magic[3]]) {
            MH_MAGIC => (false, MACH_HEADER_SIZE),
            MH_CIGAM => (true, MACH_HEADER_SIZE),
            MH_MAGIC_64 => (false, MACH_HEADER_64_SIZE),
            MH_CIGAM_64 => (true, MACH_HEADER_64_SIZE),
            _ => return Ok(Vec::new()),
        };
    if bytes.len() < header_size {
        return Err(invalid(ENC_DETAIL_TRUNCATED_HEADER));
    }

    let ncmds =
        read_u32(bytes, 16, big_endian).ok_or_else(|| invalid(ENC_DETAIL_TRUNCATED_HEADER))?;
    let sizeofcmds =
        read_u32(bytes, 20, big_endian).ok_or_else(|| invalid(ENC_DETAIL_TRUNCATED_HEADER))?;
    if ncmds > MAX_LOAD_COMMANDS {
        return Err(invalid(ENC_DETAIL_TOO_MANY_CMDS));
    }
    let cmds_end = usize::try_from(sizeofcmds)
        .ok()
        .and_then(|n| header_size.checked_add(n))
        .filter(|&end| end <= bytes.len())
        .ok_or_else(|| invalid(ENC_DETAIL_CMDS_OUT_OF_BOUNDS))?;

    let mut out = Vec::new();
    let mut pos = header_size;
    for _ in 0..ncmds {
        let hdr_end = pos
            .checked_add(8)
            .filter(|&end| end <= cmds_end)
            .ok_or_else(|| invalid(ENC_DETAIL_CMDS_OUT_OF_BOUNDS))?;
        let cmd = read_u32(bytes, pos, big_endian)
            .ok_or_else(|| invalid(ENC_DETAIL_CMDS_OUT_OF_BOUNDS))?;
        let cmdsize = read_u32(bytes, pos + 4, big_endian)
            .ok_or_else(|| invalid(ENC_DETAIL_CMDS_OUT_OF_BOUNDS))?;
        let cmd_end = usize::try_from(cmdsize)
            .ok()
            .filter(|&n| n >= 8)
            .and_then(|n| pos.checked_add(n))
            .filter(|&end| end >= hdr_end && end <= cmds_end)
            .ok_or_else(|| invalid(ENC_DETAIL_BAD_CMDSIZE))?;

        let min_size = match cmd {
            LC_ENCRYPTION_INFO => Some(ENCRYPTION_INFO_SIZE),
            LC_ENCRYPTION_INFO_64 => Some(ENCRYPTION_INFO_64_SIZE),
            _ => None,
        };
        if let Some(min_size) = min_size {
            if cmd_end - pos < min_size {
                return Err(invalid(ENC_DETAIL_TRUNCATED_ENCRYPTION_CMD));
            }
            let field = |off: usize| {
                read_u32(bytes, pos + off, big_endian)
                    .ok_or_else(|| invalid(ENC_DETAIL_TRUNCATED_ENCRYPTION_CMD))
            };
            let info = EncryptionInfo {
                cryptoff: field(8)?,
                cryptsize: field(12)?,
                cryptid: field(16)?,
                is_64: cmd == LC_ENCRYPTION_INFO_64,
            };
            let range_end = u64::from(info.cryptoff) + u64::from(info.cryptsize);
            if range_end > bytes.len() as u64 {
                return Err(invalid(ENC_DETAIL_ENCRYPTED_RANGE_OUT_OF_BOUNDS));
            }
            out.push(info);
        }

        pos = cmd_end;
    }

    Ok(out)
}

/// Inspect a thin Mach-O slice for `LC_ENCRYPTION_INFO{,_64}`.
///
/// Returns the first command with `cryptid != 0`, else the first command seen. Returns `None`
/// if the slice is not a thin Mach-O, has no encryption command, or its load commands are
/// malformed (use [`check_macho_not_fairplay_encrypted`] for the fail-closed gate).
pub fn inspect_macho_encryption(slice_bytes: &[u8]) -> Option<EncryptionInfo> {
    let infos = collect_encryption_commands(slice_bytes).ok()?;
    infos
        .iter()
        .find(|i| i.cryptid != 0)
        .or_else(|| infos.first())
        .copied()
}

/// Fail-closed FairPlay gate for a thin Mach-O slice.
///
/// - Any `LC_ENCRYPTION_INFO{,_64}` with `cryptid != 0` -> `E_FAIRPLAY_ENCRYPTED` (detail =
///   `cryptid`).
/// - Malformed header or load commands (`ncmds > 4096`, `cmdsize < 8`, overflowing or
///   out-of-bounds `cmdsize`, truncated encryption command, out-of-file encrypted range) ->
///   `E_VALIDATION_FAILED`.
/// - Non-Mach-O input passes (there is nothing to check).
pub fn check_macho_not_fairplay_encrypted(slice_bytes: &[u8]) -> Result<(), TypedError> {
    let infos = collect_encryption_commands(slice_bytes)?;
    match infos.iter().find(|i| i.cryptid != 0) {
        Some(enc) => Err(TypedError::new(
            ErrorCode::FairplayEncrypted,
            u64::from(enc.cryptid),
        )),
        None => Ok(()),
    }
}

/// Extract all Clean-room #3 Mach-O facts from a 64-bit Mach-O slice.
/// Returns `None` if `slice_bytes` is not a 64-bit Mach-O binary.
pub fn parse_macho_cleanroom(
    slice_bytes: &[u8],
    demangler: &dyn Demangler,
) -> Option<MachoCleanroomFacts> {
    let layout = parse_layout(slice_bytes)?;
    let mut facts = MachoCleanroomFacts {
        text_vmaddr: layout.text_vmaddr,
        encryption_info: inspect_macho_encryption(slice_bytes),
        ..MachoCleanroomFacts::default()
    };

    if let Some(fs) = layout.function_starts {
        let start = fs.dataoff as usize;
        if let Some(end) = start.checked_add(fs.datasize as usize)
            && let Some(blob) = slice_bytes.get(start..end)
        {
            facts.function_starts = parse_function_starts(blob, layout.text_vmaddr);
        }
    }

    if let Some(cf) = layout.chained_fixups {
        facts.chained_fixups = parse_chained_fixups(slice_bytes, &layout, cf, demangler);
    }

    if let Some(cs) = layout.code_signature {
        let start = cs.dataoff as usize;
        if let Some(end) = start.checked_add(cs.datasize as usize)
            && let Some(blob) = slice_bytes.get(start..end)
        {
            facts.code_signature = parse_code_signature_superblob(blob, u64::from(cs.dataoff));
        }
    }

    Some(facts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demangle::CompositeDemangler;

    #[test]
    fn decodes_uleb128_function_starts() {
        // Deltas: 0x400 (0x80 0x08), 0x40 (0x40), 0x100 (0x80 0x02), terminator 0x00
        let blob = [0x80, 0x08, 0x40, 0x80, 0x02, 0x00, 0x20];
        let starts = parse_function_starts(&blob, 0x1_0000_0000);
        assert_eq!(starts, vec![0x1_0000_0400, 0x1_0000_0440, 0x1_0000_0540]);
    }

    #[test]
    fn decodes_all_five_chained_pointer_formats_and_pac() {
        let base = 0x1_0000_0000u64;

        // 1. DYLD_CHAINED_PTR_64 rebase + bind
        let ptr64_rebase: u64 = (2u64 << 51) | (0x12u64 << 36) | 0x0000_4000;
        match decode_chained_ptr(ptr64_rebase, ChainedPtrFormat::Ptr64, base) {
            DecodedChainedPtr::Rebase {
                target_va,
                pac,
                next,
            } => {
                assert_eq!(target_va, 0x1200_0000_0000_4000);
                assert!(pac.is_none());
                assert_eq!(next, 2);
            }
            _ => panic!("expected rebase"),
        }

        let ptr64_bind: u64 = (1u64 << 63) | (3u64 << 51) | (5u64 << 24) | 7u64;
        match decode_chained_ptr(ptr64_bind, ChainedPtrFormat::Ptr64, base) {
            DecodedChainedPtr::Bind {
                ordinal,
                inline_addend,
                pac,
                next,
            } => {
                assert_eq!(ordinal, 7);
                assert_eq!(inline_addend, 5);
                assert!(pac.is_none());
                assert_eq!(next, 3);
            }
            _ => panic!("expected bind"),
        }

        // 2. DYLD_CHAINED_PTR_64_OFFSET rebase
        let ptr64_off_rebase: u64 = (1u64 << 51) | 0x2000;
        match decode_chained_ptr(ptr64_off_rebase, ChainedPtrFormat::Ptr64Offset, base) {
            DecodedChainedPtr::Rebase {
                target_va, next, ..
            } => {
                assert_eq!(target_va, base + 0x2000);
                assert_eq!(next, 1);
            }
            _ => panic!("expected rebase"),
        }

        // 3. DYLD_CHAINED_PTR_ARM64E auth rebase (key = IB (1), addrDiv = 1, diversity = 0x1234)
        let arm64e_auth_rebase: u64 = (1u64 << 63)
            | (4u64 << 51)
            | (1u64 << 49)
            | (1u64 << 48)
            | (0x1234u64 << 32)
            | 0x0000_8800;
        match decode_chained_ptr(arm64e_auth_rebase, ChainedPtrFormat::Arm64e, base) {
            DecodedChainedPtr::Rebase {
                target_va,
                pac,
                next,
            } => {
                assert_eq!(target_va, base + 0x8800);
                assert_eq!(next, 4);
                assert_eq!(
                    pac,
                    Some(PacMetadata {
                        key: PacKey::Ib,
                        addr_diversified: true,
                        diversity: 0x1234,
                    })
                );
            }
            _ => panic!("expected auth rebase"),
        }

        // 4. DYLD_CHAINED_PTR_ARM64E_USERLAND unauth rebase (offset from base)
        let userland_rebase: u64 = (2u64 << 51) | 0x3400;
        match decode_chained_ptr(userland_rebase, ChainedPtrFormat::Arm64eUserland, base) {
            DecodedChainedPtr::Rebase {
                target_va,
                pac,
                next,
            } => {
                assert_eq!(target_va, base + 0x3400);
                assert!(pac.is_none());
                assert_eq!(next, 2);
            }
            _ => panic!("expected userland rebase"),
        }

        // 5. DYLD_CHAINED_PTR_ARM64E_USERLAND24 auth bind with 24-bit ordinal > 65535
        let userland24_auth_bind: u64 = (1u64 << 63)
            | (1u64 << 62)
            | (1u64 << 51)
            | (2u64 << 49) // DA
            | (0xabcd_u64 << 32)
            | 0x0012_3456;
        match decode_chained_ptr(
            userland24_auth_bind,
            ChainedPtrFormat::Arm64eUserland24,
            base,
        ) {
            DecodedChainedPtr::Bind {
                ordinal, pac, next, ..
            } => {
                assert_eq!(ordinal, 0x0012_3456);
                assert_eq!(next, 1);
                assert_eq!(
                    pac,
                    Some(PacMetadata {
                        key: PacKey::Da,
                        addr_diversified: false,
                        diversity: 0xabcd,
                    })
                );
            }
            _ => panic!("expected auth bind"),
        }
    }

    #[test]
    fn parses_synthetic_superblob_and_redacts_entitlements() {
        let mut blob = Vec::new();
        // SuperBlob header: magic, length (patch later), count = 2
        blob.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
        blob.extend_from_slice(&0u32.to_be_bytes());
        blob.extend_from_slice(&2u32.to_be_bytes());

        let cd_off = 12 + 2 * 8;
        let ident = b"com.example.CANARY_IDENT\0";
        let cd_len = 44 + ident.len();
        let ent_off = cd_off + cd_len;
        let ent_xml = b"<plist><key>CANARY_ENTITLEMENT_SECRET</key><true/></plist>";
        let ent_len = 8 + ent_xml.len();

        // Slot 0: CodeDirectory
        blob.extend_from_slice(&CSSLOT_CODEDIRECTORY.to_be_bytes());
        blob.extend_from_slice(&(cd_off as u32).to_be_bytes());
        // Slot 5: Entitlements
        blob.extend_from_slice(&CSSLOT_ENTITLEMENTS.to_be_bytes());
        blob.extend_from_slice(&(ent_off as u32).to_be_bytes());

        // CodeDirectory body
        blob.extend_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
        blob.extend_from_slice(&(cd_len as u32).to_be_bytes());
        blob.extend_from_slice(&0x0002_0400u32.to_be_bytes()); // version
        blob.extend_from_slice(&0x0001_0002u32.to_be_bytes()); // adhoc | runtime
        blob.extend_from_slice(&44u32.to_be_bytes()); // hashOffset
        blob.extend_from_slice(&44u32.to_be_bytes()); // identOffset
        blob.extend_from_slice(&5u32.to_be_bytes()); // nSpecialSlots
        blob.extend_from_slice(&12u32.to_be_bytes()); // nCodeSlots
        blob.extend_from_slice(&0x8000u32.to_be_bytes()); // codeLimit
        blob.push(32); // hashSize
        blob.push(2); // SHA-256
        blob.push(0); // platform
        blob.push(12); // pageSize log2 -> 4096
        blob.extend_from_slice(&0u32.to_be_bytes()); // spare2
        blob.extend_from_slice(ident);

        // Entitlements blob
        blob.extend_from_slice(&CSMAGIC_EMBEDDED_ENTITLEMENTS.to_be_bytes());
        blob.extend_from_slice(&(ent_len as u32).to_be_bytes());
        blob.extend_from_slice(ent_xml);

        let total = blob.len() as u32;
        blob[4..8].copy_from_slice(&total.to_be_bytes());

        let cs = parse_code_signature_superblob(&blob, 0x4000).unwrap();
        assert_eq!(cs.version, 0x0002_0400);
        assert!(cs.flags.adhoc);
        assert!(cs.flags.runtime);
        assert!(!cs.flags.linker_signed);
        assert_eq!(cs.page_size, 4096);
        assert_eq!(cs.hash_type, CsHashType::Sha256);
        assert!(cs.has_entitlements);
        assert_eq!(cs.entitlements_len, ent_xml.len() as u32);
        assert!(cs.ident_handle.is_some());
        assert!(cs.entitlements_handle.is_some());

        // Verify debug representation never contains raw identifier or entitlement canary!
        let dbg = format!("{cs:?}");
        assert!(!dbg.contains("CANARY_IDENT"));
        assert!(!dbg.contains("CANARY_ENTITLEMENT_SECRET"));
    }

    #[test]
    fn handles_truncated_and_malformed_macho_without_panicking() {
        let d = CompositeDemangler;
        assert!(parse_macho_cleanroom(&[], &d).is_none());
        assert!(parse_macho_cleanroom(&[0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0], &d).is_none());
        let mut bogus = vec![0u8; 64];
        bogus[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        bogus[16..20].copy_from_slice(&999u32.to_le_bytes()); // huge ncmds
        bogus[20..24].copy_from_slice(&32u32.to_le_bytes());
        let _ = parse_macho_cleanroom(&bogus, &d);
    }
}
