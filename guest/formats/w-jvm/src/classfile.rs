#![forbid(unsafe_code)]

//! Pure-Rust JVM ClassFile parser (JVMS §4, `0xCAFEBABE`, major versions 45–69).
//!
//! Emits constant pool strings and symbols strictly with
//! [`HandleLoc::ConstPool`] (`str@cp:<idx>#...`, `sym@cp:<idx>#...`).

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::sha256;
use lyse_proto::wire::{ErrorCode, TypedError};

use crate::JvmLimits;

const CLASS_MAGIC: u32 = 0xCAFE_BABE;
pub const MIN_MAJOR_VERSION: u16 = 45;
pub const MAX_MAJOR_VERSION: u16 = 69;

/// Parsed JVM `Code` attribute metrics (no raw bytecode text exposed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeAttributeFact {
    pub max_stack: u16,
    pub max_locals: u16,
    pub code_length: u32,
    pub exception_table_length: u16,
    pub nested_attribute_count: u16,
    pub bytecode_sha256: [u8; 32],
}

/// Redacted JVM field fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldFact {
    pub access_flags: u16,
    pub name_cp_idx: u16,
    pub descriptor_cp_idx: u16,
    pub name_handle: Handle,
    pub descriptor_handle: Handle,
    pub attribute_count: u16,
}

/// Redacted JVM method fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodFact {
    pub access_flags: u16,
    pub name_cp_idx: u16,
    pub descriptor_cp_idx: u16,
    pub name_handle: Handle,
    pub descriptor_handle: Handle,
    pub attribute_count: u16,
    pub code: Option<CodeAttributeFact>,
}

/// Closed JVM classfile report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassReport {
    pub minor_version: u16,
    pub major_version: u16,
    pub const_pool_count: u16,
    pub access_flags: u16,
    pub this_class_handle: Handle,
    pub super_class_handle: Option<Handle>,
    pub interface_handles: Vec<Handle>,
    pub utf8_handles: Vec<Handle>,
    pub string_const_handles: Vec<Handle>,
    pub fields: Vec<FieldFact>,
    pub methods: Vec<MethodFact>,
    pub attribute_count: u16,
    pub source_file_handle: Option<Handle>,
    pub bootstrap_method_count: u16,
}

#[derive(Clone)]
enum CpEntry<'a> {
    Empty,
    Utf8(&'a [u8]),
    Class(u16),
    String(u16),
    Other,
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn u8(&mut self) -> Result<u8, TypedError> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 201))?;
        self.pos += 1;
        Ok(b)
    }

    fn u16(&mut self) -> Result<u16, TypedError> {
        let b = self
            .data
            .get(self.pos..self.pos + 2)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 201))?;
        self.pos += 2;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, TypedError> {
        let b = self
            .data
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 201))?;
        self.pos += 4;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], TypedError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 202))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 202))?;
        self.pos = end;
        Ok(slice)
    }
}

/// Returns true if `data` starts with `0xCAFEBABE` and has a JVM major version in `45..=69`.
/// (Disambiguates from Mach-O fat binaries whose second u32 is small slice count < 45.)
pub fn is_classfile_magic(data: &[u8]) -> bool {
    if data.len() < 8 {
        return false;
    }
    let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let major = u16::from_be_bytes([data[6], data[7]]);
    magic == CLASS_MAGIC && (MIN_MAJOR_VERSION..=MAX_MAJOR_VERSION).contains(&major)
}

fn cp_utf8<'a>(pool: &[CpEntry<'a>], idx: u16) -> Option<&'a [u8]> {
    match pool.get(usize::from(idx)) {
        Some(CpEntry::Utf8(b)) => Some(b),
        _ => None,
    }
}

fn cp_sym_handle(pool: &[CpEntry<'_>], utf8_idx: u16) -> Handle {
    let raw = cp_utf8(pool, utf8_idx).unwrap_or(&[]);
    Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::ConstPool(u32::from(utf8_idx)), raw)
}

fn cp_str_handle(pool: &[CpEntry<'_>], utf8_idx: u16) -> Handle {
    let raw = cp_utf8(pool, utf8_idx).unwrap_or(&[]);
    Handle::from_raw_bytes(HandleKind::Str, HandleLoc::ConstPool(u32::from(utf8_idx)), raw)
}

fn cp_class_handle(pool: &[CpEntry<'_>], class_idx: u16) -> Result<Handle, TypedError> {
    match pool.get(usize::from(class_idx)) {
        Some(CpEntry::Class(name_idx)) => Ok(cp_sym_handle(pool, *name_idx)),
        _ => Err(TypedError::new(ErrorCode::ValidationFailed, 208)),
    }
}

/// Parse a JVM classfile (major versions 45..=69) into strictly handle-redacted facts.
pub fn parse_classfile(data: &[u8], limits: &JvmLimits) -> Result<ClassReport, TypedError> {
    let mut c = Cursor::new(data);
    let magic = c.u32()?;
    if magic != CLASS_MAGIC {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 200));
    }
    let minor_version = c.u16()?;
    let major_version = c.u16()?;
    if !(MIN_MAJOR_VERSION..=MAX_MAJOR_VERSION).contains(&major_version) {
        return Err(TypedError::new(
            ErrorCode::Unsupported,
            u64::from(major_version),
        ));
    }

    let const_pool_count = c.u16()?;
    if const_pool_count == 0 || usize::from(const_pool_count) > limits.max_const_pool {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 203));
    }

    let mut pool = vec![CpEntry::Empty; usize::from(const_pool_count)];
    let mut utf8_handles = Vec::new();
    let mut idx = 1usize;
    while idx < usize::from(const_pool_count) {
        let tag = c.u8()?;
        match tag {
            1 => {
                // CONSTANT_Utf8
                let len = usize::from(c.u16()?);
                let bytes = c.bytes(len)?;
                pool[idx] = CpEntry::Utf8(bytes);
                utf8_handles.push(Handle::from_raw_bytes(
                    HandleKind::Str,
                    HandleLoc::ConstPool(idx as u32),
                    bytes,
                ));
                idx += 1;
            }
            3 | 4 => {
                // CONSTANT_Integer / CONSTANT_Float
                let _ = c.bytes(4)?;
                pool[idx] = CpEntry::Other;
                idx += 1;
            }
            5 | 6 => {
                // CONSTANT_Long / CONSTANT_Double (consumes TWO constant-pool slots!)
                let _ = c.bytes(8)?;
                pool[idx] = CpEntry::Other;
                if idx + 1 >= usize::from(const_pool_count) {
                    return Err(TypedError::new(ErrorCode::ValidationFailed, 204));
                }
                idx += 2;
            }
            7 => {
                // CONSTANT_Class
                let name_idx = c.u16()?;
                pool[idx] = CpEntry::Class(name_idx);
                idx += 1;
            }
            8 => {
                // CONSTANT_String
                let str_idx = c.u16()?;
                pool[idx] = CpEntry::String(str_idx);
                idx += 1;
            }
            9 | 10 | 11 | 12 | 17 | 18 => {
                // Fieldref / Methodref / InterfaceMethodref / NameAndType / Dynamic / InvokeDynamic
                let _ = c.bytes(4)?;
                pool[idx] = CpEntry::Other;
                idx += 1;
            }
            15 => {
                // CONSTANT_MethodHandle
                let _ = c.bytes(3)?;
                pool[idx] = CpEntry::Other;
                idx += 1;
            }
            16 | 19 | 20 => {
                // CONSTANT_MethodType / CONSTANT_Module / CONSTANT_Package
                let _ = c.bytes(2)?;
                pool[idx] = CpEntry::Other;
                idx += 1;
            }
            _ => {
                return Err(TypedError::new(ErrorCode::ValidationFailed, 205));
            }
        }
    }

    let mut string_const_handles = Vec::new();
    for entry in &pool {
        if let CpEntry::String(utf8_idx) = *entry {
            string_const_handles.push(cp_str_handle(&pool, utf8_idx));
        }
    }

    let access_flags = c.u16()?;
    let this_class = c.u16()?;
    let super_class = c.u16()?;
    let this_class_handle = cp_class_handle(&pool, this_class)?;
    let super_class_handle = if super_class == 0 {
        None
    } else {
        Some(cp_class_handle(&pool, super_class)?)
    };

    let interfaces_count = c.u16()?;
    if usize::from(interfaces_count) > limits.max_members {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 206));
    }
    let mut interface_handles = Vec::with_capacity(usize::from(interfaces_count));
    for _ in 0..interfaces_count {
        let iface_idx = c.u16()?;
        interface_handles.push(cp_class_handle(&pool, iface_idx)?);
    }

    // Fields
    let fields_count = c.u16()?;
    if usize::from(fields_count) > limits.max_members {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 206));
    }
    let mut fields = Vec::with_capacity(usize::from(fields_count));
    for _ in 0..fields_count {
        let f_flags = c.u16()?;
        let name_idx = c.u16()?;
        let desc_idx = c.u16()?;
        let attr_count = c.u16()?;
        if usize::from(attr_count) > limits.max_attributes {
            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 207));
        }
        for _ in 0..attr_count {
            let _attr_name = c.u16()?;
            let attr_len = c.u32()? as usize;
            let _ = c.bytes(attr_len)?;
        }
        fields.push(FieldFact {
            access_flags: f_flags,
            name_cp_idx: name_idx,
            descriptor_cp_idx: desc_idx,
            name_handle: cp_sym_handle(&pool, name_idx),
            descriptor_handle: cp_str_handle(&pool, desc_idx),
            attribute_count: attr_count,
        });
    }

    // Methods
    let methods_count = c.u16()?;
    if usize::from(methods_count) > limits.max_members {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 206));
    }
    let mut methods = Vec::with_capacity(usize::from(methods_count));
    for _ in 0..methods_count {
        let m_flags = c.u16()?;
        let name_idx = c.u16()?;
        let desc_idx = c.u16()?;
        let attr_count = c.u16()?;
        if usize::from(attr_count) > limits.max_attributes {
            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 207));
        }
        let mut code = None;
        for _ in 0..attr_count {
            let attr_name_idx = c.u16()?;
            let attr_len = c.u32()? as usize;
            let attr_bytes = c.bytes(attr_len)?;
            if cp_utf8(&pool, attr_name_idx) == Some(b"Code") {
                code = Some(parse_code_attribute(attr_bytes)?);
            }
        }
        methods.push(MethodFact {
            access_flags: m_flags,
            name_cp_idx: name_idx,
            descriptor_cp_idx: desc_idx,
            name_handle: cp_sym_handle(&pool, name_idx),
            descriptor_handle: cp_str_handle(&pool, desc_idx),
            attribute_count: attr_count,
            code,
        });
    }

    // Class attributes
    let attribute_count = c.u16()?;
    if usize::from(attribute_count) > limits.max_attributes {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 207));
    }
    let mut source_file_handle = None;
    let mut bootstrap_method_count = 0u16;
    for _ in 0..attribute_count {
        let attr_name_idx = c.u16()?;
        let attr_len = c.u32()? as usize;
        let attr_bytes = c.bytes(attr_len)?;
        match cp_utf8(&pool, attr_name_idx) {
            Some(b"SourceFile") if attr_bytes.len() == 2 => {
                let sf_idx = u16::from_be_bytes([attr_bytes[0], attr_bytes[1]]);
                source_file_handle = Some(cp_str_handle(&pool, sf_idx));
            }
            Some(b"BootstrapMethods") if attr_bytes.len() >= 2 => {
                bootstrap_method_count = u16::from_be_bytes([attr_bytes[0], attr_bytes[1]]);
            }
            _ => {}
        }
    }

    Ok(ClassReport {
        minor_version,
        major_version,
        const_pool_count,
        access_flags,
        this_class_handle,
        super_class_handle,
        interface_handles,
        utf8_handles,
        string_const_handles,
        fields,
        methods,
        attribute_count,
        source_file_handle,
        bootstrap_method_count,
    })
}

fn parse_code_attribute(attr: &[u8]) -> Result<CodeAttributeFact, TypedError> {
    let mut c = Cursor::new(attr);
    let max_stack = c.u16()?;
    let max_locals = c.u16()?;
    let code_length = c.u32()?;
    let code_bytes = c.bytes(code_length as usize)?;
    let exception_table_length = c.u16()?;
    let _ = c.bytes(usize::from(exception_table_length).saturating_mul(8))?;
    let nested_attribute_count = c.u16()?;
    Ok(CodeAttributeFact {
        max_stack,
        max_locals,
        code_length,
        exception_table_length,
        nested_attribute_count,
        bytecode_sha256: sha256(code_bytes),
    })
}
