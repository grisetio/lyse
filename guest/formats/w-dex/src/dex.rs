#![forbid(unsafe_code)]

//! Dalvik Executable (`DEX`, versions `035`..=`041`) parser.
//!
//! Reads header, `string_ids`, `type_ids`, `proto_ids`, `field_ids`,
//! `method_ids`, and `class_defs`, emitting all strings, descriptors, class
//! names, and method names strictly as canonical handles
//! (`str@fo:0x...#...` / `sym@fo:0x...#...`).

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::wire::{ErrorCode, TypedError};

use crate::DexLimits;

const ENDIAN_CONSTANT: u32 = 0x1234_5678;
const REVERSE_ENDIAN_CONSTANT: u32 = 0x7856_3412;

/// Redacted DEX string table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DexStringFact {
    pub index: u32,
    pub data_off: u64,
    pub byte_len: u32,
    pub handle: Handle,
}

/// Redacted DEX type descriptor entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DexTypeFact {
    pub index: u32,
    pub descriptor_idx: u32,
    pub handle: Handle,
}

/// Redacted DEX method_id_item entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DexMethodFact {
    pub index: u32,
    pub class_idx: u16,
    pub proto_idx: u16,
    pub class_handle: Handle,
    pub name_handle: Handle,
}

/// Redacted DEX class_def_item entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DexClassFact {
    pub class_idx: u32,
    pub class_handle: Handle,
    pub access_flags: u32,
    pub superclass_handle: Option<Handle>,
    pub source_file_handle: Option<Handle>,
    pub static_fields: u32,
    pub instance_fields: u32,
    pub direct_methods: u32,
    pub virtual_methods: u32,
}

/// Closed DEX analysis report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexReport {
    pub version: u16,
    pub file_size: u32,
    pub checksum: u32,
    pub signature_sha1: [u8; 20],
    pub proto_count: u32,
    pub field_count: u32,
    pub strings: Vec<DexStringFact>,
    pub types: Vec<DexTypeFact>,
    pub methods: Vec<DexMethodFact>,
    pub classes: Vec<DexClassFact>,
}

/// Returns true if `data` starts with a supported DEX magic (`dex\n035\0`..=`dex\n041\0`).
pub fn is_dex_magic(data: &[u8]) -> bool {
    parse_dex_version(data).is_some()
}

fn parse_dex_version(data: &[u8]) -> Option<u16> {
    if data.len() < 8 || &data[0..4] != b"dex\n" || data[7] != 0 {
        return None;
    }
    let d0 = data[4].checked_sub(b'0')?;
    let d1 = data[5].checked_sub(b'0')?;
    let d2 = data[6].checked_sub(b'0')?;
    if d0 > 9 || d1 > 9 || d2 > 9 {
        return None;
    }
    let ver = u16::from(d0) * 100 + u16::from(d1) * 10 + u16::from(d2);
    if (35..=41).contains(&ver) {
        Some(ver)
    } else {
        None
    }
}

#[derive(Clone, Copy)]
struct Endian {
    big: bool,
}

impl Endian {
    fn u16(self, data: &[u8], off: usize) -> Option<u16> {
        let b = data.get(off..off + 2)?;
        Some(if self.big {
            u16::from_be_bytes([b[0], b[1]])
        } else {
            u16::from_le_bytes([b[0], b[1]])
        })
    }

    fn u32(self, data: &[u8], off: usize) -> Option<u32> {
        let b = data.get(off..off + 4)?;
        Some(if self.big {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        })
    }
}

fn read_uleb128(data: &[u8], off: &mut usize) -> Option<u32> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let byte = *data.get(*off)?;
        *off += 1;
        result |= u32::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

/// Parse a DEX binary into strictly handle-redacted facts.
pub fn parse_dex(data: &[u8], limits: &DexLimits) -> Result<DexReport, TypedError> {
    let version =
        parse_dex_version(data).ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 400))?;
    if data.len() < 0x70 {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 401));
    }

    let endian_raw = u32::from_le_bytes([data[40], data[41], data[42], data[43]]);
    let endian = match endian_raw {
        ENDIAN_CONSTANT => Endian { big: false },
        REVERSE_ENDIAN_CONSTANT => Endian { big: true },
        _ => return Err(TypedError::new(ErrorCode::ValidationFailed, 402)),
    };

    let checksum = endian.u32(data, 8).unwrap_or(0);
    let mut signature_sha1 = [0u8; 20];
    signature_sha1.copy_from_slice(&data[12..32]);
    let file_size = endian.u32(data, 32).unwrap_or(0);
    let header_size = endian.u32(data, 36).unwrap_or(0);
    if header_size < 0x70 || (file_size as usize) > data.len() {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 403));
    }

    let string_ids_size = endian.u32(data, 56).unwrap_or(0) as usize;
    let string_ids_off = endian.u32(data, 60).unwrap_or(0) as usize;
    let type_ids_size = endian.u32(data, 64).unwrap_or(0) as usize;
    let type_ids_off = endian.u32(data, 68).unwrap_or(0) as usize;
    let proto_ids_size = endian.u32(data, 72).unwrap_or(0);
    let field_ids_size = endian.u32(data, 80).unwrap_or(0);
    let method_ids_size = endian.u32(data, 88).unwrap_or(0) as usize;
    let method_ids_off = endian.u32(data, 92).unwrap_or(0) as usize;
    let class_defs_size = endian.u32(data, 96).unwrap_or(0) as usize;
    let class_defs_off = endian.u32(data, 100).unwrap_or(0) as usize;

    if string_ids_size > limits.max_dex_strings
        || type_ids_size > limits.max_dex_strings
        || method_ids_size > limits.max_dex_strings
        || class_defs_size > limits.max_dex_classes
    {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 404));
    }

    // 1. Parse string_ids -> str@fo:0x...#... (and retain symbol-kind handle cache by index).
    let mut strings = Vec::with_capacity(string_ids_size.min(4096));
    let mut sym_handles: Vec<Handle> = Vec::with_capacity(string_ids_size.min(4096));
    for i in 0..string_ids_size {
        let id_off = string_ids_off
            .checked_add(i * 4)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 405))?;
        let str_data_off = endian
            .u32(data, id_off)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 405))?
            as usize;
        if str_data_off >= data.len() {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 406));
        }
        let mut cur = str_data_off;
        let _utf16_len = read_uleb128(data, &mut cur)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 407))?;
        let raw_start = cur;
        let mut raw_end = raw_start;
        while raw_end < data.len() && data[raw_end] != 0 {
            raw_end += 1;
        }
        let raw_bytes = &data[raw_start..raw_end];
        let str_handle = Handle::from_raw_bytes(
            HandleKind::Str,
            HandleLoc::FileOff(raw_start as u64),
            raw_bytes,
        );
        let sym_handle = Handle::from_raw_bytes(
            HandleKind::Sym,
            HandleLoc::FileOff(raw_start as u64),
            raw_bytes,
        );
        strings.push(DexStringFact {
            index: i as u32,
            data_off: raw_start as u64,
            byte_len: raw_bytes.len() as u32,
            handle: str_handle,
        });
        sym_handles.push(sym_handle);
    }

    // 2. Parse type_ids -> sym@fo:0x...#...
    let mut types = Vec::with_capacity(type_ids_size.min(4096));
    for i in 0..type_ids_size {
        let off = type_ids_off
            .checked_add(i * 4)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 408))?;
        let desc_idx = endian
            .u32(data, off)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 408))?;
        let handle = *sym_handles
            .get(desc_idx as usize)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 409))?;
        types.push(DexTypeFact {
            index: i as u32,
            descriptor_idx: desc_idx,
            handle,
        });
    }

    // 3. Parse method_ids -> (class sym handle, method name sym handle)
    let mut methods = Vec::with_capacity(method_ids_size.min(4096));
    for i in 0..method_ids_size {
        let off = method_ids_off
            .checked_add(i * 8)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 410))?;
        let class_idx = endian
            .u16(data, off)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 410))?;
        let proto_idx = endian
            .u16(data, off + 2)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 410))?;
        let name_idx = endian
            .u32(data, off + 4)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 410))?;
        let class_handle = types
            .get(usize::from(class_idx))
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 411))?
            .handle;
        let name_handle = *sym_handles
            .get(name_idx as usize)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 412))?;
        methods.push(DexMethodFact {
            index: i as u32,
            class_idx,
            proto_idx,
            class_handle,
            name_handle,
        });
    }

    // 4. Parse class_defs (32 bytes each)
    let mut classes = Vec::with_capacity(class_defs_size.min(4096));
    for i in 0..class_defs_size {
        let off = class_defs_off
            .checked_add(i * 32)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 413))?;
        if off + 32 > data.len() {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 413));
        }
        let class_idx = endian.u32(data, off).unwrap_or(0);
        let access_flags = endian.u32(data, off + 4).unwrap_or(0);
        let superclass_idx = endian.u32(data, off + 8).unwrap_or(u32::MAX);
        let source_file_idx = endian.u32(data, off + 16).unwrap_or(u32::MAX);
        let class_data_off = endian.u32(data, off + 24).unwrap_or(0) as usize;

        let class_handle = types
            .get(class_idx as usize)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 414))?
            .handle;
        let superclass_handle = if superclass_idx == u32::MAX {
            None
        } else {
            types.get(superclass_idx as usize).map(|t| t.handle)
        };
        let source_file_handle = if source_file_idx == u32::MAX {
            None
        } else {
            strings.get(source_file_idx as usize).map(|s| s.handle)
        };

        let (static_fields, instance_fields, direct_methods, virtual_methods) =
            if class_data_off != 0 && class_data_off < data.len() {
                let mut cur = class_data_off;
                let sf = read_uleb128(data, &mut cur).unwrap_or(0);
                let inf = read_uleb128(data, &mut cur).unwrap_or(0);
                let dm = read_uleb128(data, &mut cur).unwrap_or(0);
                let vm = read_uleb128(data, &mut cur).unwrap_or(0);
                (sf, inf, dm, vm)
            } else {
                (0, 0, 0, 0)
            };

        classes.push(DexClassFact {
            class_idx,
            class_handle,
            access_flags,
            superclass_handle,
            source_file_handle,
            static_fields,
            instance_fields,
            direct_methods,
            virtual_methods,
        });
    }

    Ok(DexReport {
        version,
        file_size,
        checksum,
        signature_sha1,
        proto_count: proto_ids_size,
        field_count: field_ids_size,
        strings,
        types,
        methods,
        classes,
    })
}
