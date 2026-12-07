#![forbid(unsafe_code)]

//! Android Binary XML (`AXML`) chunk walker and `ARSC` (`resources.arsc`)
//! header and string-pool redactor.
//!
//! Every string-pool entry and package name is redacted into a canonical
//! `str@fo:0x<off>#<hash12>` [`Handle`] (INV-RED-1..7).

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::id::Sha256;
use lyse_proto::wire::{ErrorCode, TypedError};

use crate::DexLimits;

pub const RES_NULL_TYPE: u16 = 0x0000;
pub const RES_STRING_POOL_TYPE: u16 = 0x0001;
pub const RES_TABLE_TYPE: u16 = 0x0002;
pub const RES_XML_TYPE: u16 = 0x0003;
pub const RES_XML_START_NAMESPACE_TYPE: u16 = 0x0100;
pub const RES_XML_END_NAMESPACE_TYPE: u16 = 0x0101;
pub const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
pub const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
pub const RES_XML_CDATA_TYPE: u16 = 0x0104;
pub const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;
pub const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
pub const RES_TABLE_TYPE_TYPE: u16 = 0x0201;
pub const RES_TABLE_TYPE_SPEC_TYPE: u16 = 0x0202;

const UTF8_FLAG: u32 = 1 << 8;

/// `ResXMLTree_attribute` index meaning "no string" (no namespace, no raw value).
const NO_INDEX: u32 = u32::MAX;
/// `Res_value::dataType` for a string-pool reference.
const RES_VALUE_TYPE_STRING: u8 = 0x03;
/// Fixed `ResXMLTree_attribute` prefix read here: ns, name, rawValue, `Res_value`.
const XML_ATTRIBUTE_LEN: usize = 20;

/// Redacted start-element fact from an AXML stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AxmlElementFact {
    pub file_off: u64,
    pub line_number: u32,
    pub ns_handle: Option<Handle>,
    pub name_handle: Option<Handle>,
    pub attribute_count: u16,
}

/// Closed report for an Android Binary XML (`AXML`) document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AxmlReport {
    pub total_chunks: u32,
    pub is_utf8_pool: bool,
    pub string_handles: Vec<Handle>,
    pub resource_ids: Vec<u32>,
    pub elements: Vec<AxmlElementFact>,
    pub namespace_count: u32,
    pub attribute_count: u32,
    pub cdata_count: u32,
    /// SHA-256 of the root `<manifest package="...">` value. The name itself is decoded
    /// and validated only inside this parser and never stored or returned as text.
    pub package_name_sha256: Option<Sha256>,
}

/// Closed report for one `ResTable_package` inside an `ARSC` resource table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArscPackageFact {
    pub package_id: u32,
    pub name_handle: Handle,
    pub type_string_handles: Vec<Handle>,
    pub key_string_handles: Vec<Handle>,
    pub type_spec_count: u32,
    pub type_config_count: u32,
}

/// Closed report for an Android `resources.arsc` (`ARSC`) table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArscReport {
    pub declared_package_count: u32,
    pub global_string_handles: Vec<Handle>,
    pub packages: Vec<ArscPackageFact>,
}

#[inline]
fn u16_le(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

#[inline]
fn u32_le(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Parse an Android `ResStringPool` chunk starting at `chunk_off` inside `data`.
pub fn parse_string_pool(
    data: &[u8],
    chunk_off: usize,
    chunk_size: usize,
    max_strings: usize,
) -> Result<(bool, Vec<Handle>), TypedError> {
    if chunk_size < 28 || chunk_off.saturating_add(chunk_size) > data.len() {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 301));
    }
    let header_size = u16_le(data, chunk_off + 2).unwrap_or(0) as usize;
    if header_size < 28 || header_size > chunk_size {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 302));
    }
    let string_count = u32_le(data, chunk_off + 8).unwrap_or(0) as usize;
    let flags = u32_le(data, chunk_off + 16).unwrap_or(0);
    let strings_start = u32_le(data, chunk_off + 20).unwrap_or(0) as usize;
    let is_utf8 = (flags & UTF8_FLAG) != 0;

    if string_count > max_strings {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 303));
    }

    let offsets_base = chunk_off + header_size;
    let offsets_end = offsets_base
        .checked_add(string_count.saturating_mul(4))
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 304))?;
    let chunk_end = chunk_off + chunk_size;
    if offsets_end > chunk_end || strings_start > chunk_size {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 304));
    }
    let pool_data_base = chunk_off + strings_start;

    let mut handles = Vec::with_capacity(string_count.min(4096));
    for i in 0..string_count {
        let rel_off = u32_le(data, offsets_base + i * 4).unwrap_or(0) as usize;
        let entry_off = match pool_data_base.checked_add(rel_off) {
            Some(o) if o < chunk_end => o,
            _ => continue,
        };
        let raw_bytes = if is_utf8 {
            read_axml_utf8_string(data, entry_off, chunk_end)
        } else {
            read_axml_utf16_string(data, entry_off, chunk_end)
        };
        if let Some((payload_off, raw)) = raw_bytes {
            handles.push(Handle::from_raw_bytes(
                HandleKind::Str,
                HandleLoc::FileOff(payload_off as u64),
                raw,
            ));
        }
    }

    Ok((is_utf8, handles))
}

fn read_axml_utf8_len(data: &[u8], off: usize, end: usize) -> Option<(usize, usize)> {
    let b0 = *data.get(off)?;
    if b0 & 0x80 != 0 {
        if off + 2 > end {
            return None;
        }
        let b1 = *data.get(off + 1)?;
        let len = (((b0 & 0x7f) as usize) << 8) | (b1 as usize);
        Some((len, 2))
    } else {
        Some((b0 as usize, 1))
    }
}

fn read_axml_utf8_string(data: &[u8], off: usize, end: usize) -> Option<(usize, &[u8])> {
    let (_char_len, n1) = read_axml_utf8_len(data, off, end)?;
    let (byte_len, n2) = read_axml_utf8_len(data, off + n1, end)?;
    let start = off + n1 + n2;
    let stop = start.checked_add(byte_len)?;
    if stop > end {
        return None;
    }
    Some((start, &data[start..stop]))
}

fn read_axml_utf16_string(data: &[u8], off: usize, end: usize) -> Option<(usize, &[u8])> {
    let first = u16_le(data, off)?;
    let (char_len, prefix) = if first & 0x8000 != 0 {
        let second = u16_le(data, off + 2)?;
        let len = (((first & 0x7fff) as usize) << 16) | (second as usize);
        (len, 4usize)
    } else {
        (first as usize, 2usize)
    };
    let start = off + prefix;
    let byte_len = char_len.checked_mul(2)?;
    let stop = start.checked_add(byte_len)?;
    if stop > end {
        return None;
    }
    Some((start, &data[start..stop]))
}

/// Decode string `idx` of the `ResStringPool` chunk at `pool_off` to UTF-8 text. The
/// result is used only for in-parser comparisons and hashing; it never leaves this module.
fn pool_string(data: &[u8], pool_off: usize, pool_size: usize, idx: u32) -> Option<String> {
    let header_size = usize::from(u16_le(data, pool_off + 2)?);
    let string_count = u32_le(data, pool_off + 8)?;
    let flags = u32_le(data, pool_off + 16)?;
    let strings_start = u32_le(data, pool_off + 20)? as usize;
    if idx >= string_count {
        return None;
    }
    let chunk_end = pool_off.checked_add(pool_size)?;
    let offsets_base = pool_off.checked_add(header_size)?;
    let slot = offsets_base.checked_add((idx as usize).checked_mul(4)?)?;
    if slot.checked_add(4)? > chunk_end {
        return None;
    }
    let rel_off = u32_le(data, slot)? as usize;
    let entry_off = pool_off.checked_add(strings_start)?.checked_add(rel_off)?;
    if entry_off >= chunk_end {
        return None;
    }
    if flags & UTF8_FLAG != 0 {
        let (_, raw) = read_axml_utf8_string(data, entry_off, chunk_end)?;
        core::str::from_utf8(raw).ok().map(str::to_owned)
    } else {
        let (_, raw) = read_axml_utf16_string(data, entry_off, chunk_end)?;
        let units = raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&u| u16::from_le_bytes(u));
        char::decode_utf16(units)
            .collect::<Result<String, _>>()
            .ok()
    }
}

/// `true` for a package name Android's `PackageParser` accepts: two or more `.`-separated
/// segments, each an ASCII letter followed by ASCII letters, digits, or `_`.
fn is_valid_package_name(name: &str) -> bool {
    let mut segments = 0usize;
    for seg in name.split('.') {
        let mut bytes = seg.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        if !first.is_ascii_alphabetic() || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
        segments += 1;
    }
    segments >= 2
}

/// SHA-256 of the `package` attribute on a root `<manifest>` start element whose
/// attribute extension begins at `ext` and whose chunk ends at `chunk_end`.
///
/// The tag and attribute must both be un-namespaced, as `PackageParser` reads them. The
/// value is the attribute's raw string, or its typed value when that is a string
/// reference.
fn manifest_package_sha256(
    data: &[u8],
    ext: usize,
    chunk_end: usize,
    pool: Option<(usize, usize)>,
) -> Option<Sha256> {
    let (pool_off, pool_size) = pool?;
    let tag_ns = u32_le(data, ext)?;
    let tag_name = u32_le(data, ext + 4)?;
    if tag_ns != NO_INDEX || pool_string(data, pool_off, pool_size, tag_name)? != "manifest" {
        return None;
    }
    let attr_start = usize::from(u16_le(data, ext + 8)?);
    let attr_size = usize::from(u16_le(data, ext + 10)?);
    let attr_count = usize::from(u16_le(data, ext + 12)?);
    if attr_size < XML_ATTRIBUTE_LEN {
        return None;
    }
    for i in 0..attr_count {
        let a = ext
            .checked_add(attr_start)?
            .checked_add(i.checked_mul(attr_size)?)?;
        if a.checked_add(XML_ATTRIBUTE_LEN)? > chunk_end {
            return None;
        }
        let ns = u32_le(data, a)?;
        let name = u32_le(data, a + 4)?;
        if ns != NO_INDEX
            || pool_string(data, pool_off, pool_size, name).as_deref() != Some("package")
        {
            continue;
        }
        let raw_value = u32_le(data, a + 8)?;
        let value_idx = if raw_value != NO_INDEX {
            raw_value
        } else if *data.get(a + 15)? == RES_VALUE_TYPE_STRING {
            u32_le(data, a + 16)?
        } else {
            return None;
        };
        let pkg = pool_string(data, pool_off, pool_size, value_idx)?;
        return is_valid_package_name(&pkg).then(|| Sha256::digest(pkg.as_bytes()));
    }
    None
}

/// Walk an Android Binary XML (`AXML`) stream and emit strictly redacted handles.
pub fn parse_axml(data: &[u8], limits: &DexLimits) -> Result<AxmlReport, TypedError> {
    if data.len() < 8 {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 310));
    }
    let root_type = u16_le(data, 0).unwrap_or(0);
    let root_hdr = u16_le(data, 2).unwrap_or(0) as usize;
    let root_size = u32_le(data, 4).unwrap_or(0) as usize;
    if root_type != RES_XML_TYPE || root_hdr < 8 || root_hdr > data.len() {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 311));
    }
    let limit_end = root_size.min(data.len());

    let mut is_utf8_pool = false;
    let mut string_handles = Vec::new();
    let mut pool_loc: Option<(usize, usize)> = None;
    let mut package_name_sha256 = None;
    let mut resource_ids = Vec::new();
    let mut elements = Vec::new();
    let mut namespace_count = 0u32;
    let mut attribute_count = 0u32;
    let mut cdata_count = 0u32;
    let mut total_chunks = 0u32;

    let mut pos = root_hdr;
    while pos + 8 <= limit_end {
        if total_chunks as usize >= limits.max_xml_chunks {
            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 312));
        }
        let ctype = u16_le(data, pos).unwrap_or(0);
        let chdr = u16_le(data, pos + 2).unwrap_or(0) as usize;
        let csize = u32_le(data, pos + 4).unwrap_or(0) as usize;
        if csize < 8 || chdr < 8 || chdr > csize || pos.saturating_add(csize) > limit_end {
            break;
        }
        total_chunks += 1;

        match ctype {
            RES_STRING_POOL_TYPE => {
                let (utf8, pool) = parse_string_pool(data, pos, csize, limits.max_dex_strings)?;
                is_utf8_pool = utf8;
                string_handles = pool;
                pool_loc = Some((pos, csize));
            }
            RES_XML_RESOURCE_MAP_TYPE => {
                let mut rpos = pos + chdr;
                let rend = pos + csize;
                while rpos + 4 <= rend && resource_ids.len() < limits.max_dex_strings {
                    if let Some(id) = u32_le(data, rpos) {
                        resource_ids.push(id);
                    }
                    rpos += 4;
                }
            }
            RES_XML_START_NAMESPACE_TYPE => {
                namespace_count = namespace_count.saturating_add(1);
            }
            RES_XML_START_ELEMENT_TYPE => {
                let line_number = u32_le(data, pos + 8).unwrap_or(0);
                let ext = pos + chdr;
                if ext + 20 <= pos + csize {
                    let ns_idx = u32_le(data, ext).unwrap_or(u32::MAX);
                    let name_idx = u32_le(data, ext + 4).unwrap_or(u32::MAX);
                    let attr_cnt = u16_le(data, ext + 12).unwrap_or(0);
                    attribute_count = attribute_count.saturating_add(u32::from(attr_cnt));
                    // Only the root element can be the manifest, as on device.
                    if elements.is_empty() {
                        package_name_sha256 =
                            manifest_package_sha256(data, ext, pos + csize, pool_loc);
                    }
                    elements.push(AxmlElementFact {
                        file_off: pos as u64,
                        line_number,
                        ns_handle: string_handles.get(ns_idx as usize).copied(),
                        name_handle: string_handles.get(name_idx as usize).copied(),
                        attribute_count: attr_cnt,
                    });
                }
            }
            RES_XML_CDATA_TYPE => {
                cdata_count = cdata_count.saturating_add(1);
            }
            _ => {}
        }
        pos += csize;
    }

    Ok(AxmlReport {
        total_chunks,
        is_utf8_pool,
        string_handles,
        resource_ids,
        elements,
        namespace_count,
        attribute_count,
        cdata_count,
        package_name_sha256,
    })
}

/// Parse an Android `resources.arsc` (`ARSC`) resource table, redacting every
/// package name and string pool strictly into handles.
pub fn parse_arsc(data: &[u8], limits: &DexLimits) -> Result<ArscReport, TypedError> {
    if data.len() < 12 {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 320));
    }
    let root_type = u16_le(data, 0).unwrap_or(0);
    let root_hdr = u16_le(data, 2).unwrap_or(0) as usize;
    let root_size = u32_le(data, 4).unwrap_or(0) as usize;
    let declared_package_count = u32_le(data, 8).unwrap_or(0);
    if root_type != RES_TABLE_TYPE || root_hdr < 12 || root_hdr > data.len() {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 321));
    }
    let limit_end = root_size.min(data.len());

    let mut global_string_handles = Vec::new();
    let mut packages = Vec::new();

    let mut pos = root_hdr;
    let mut chunks_seen = 0usize;
    while pos + 8 <= limit_end {
        if chunks_seen >= limits.max_xml_chunks {
            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 322));
        }
        chunks_seen += 1;
        let ctype = u16_le(data, pos).unwrap_or(0);
        let chdr = u16_le(data, pos + 2).unwrap_or(0) as usize;
        let csize = u32_le(data, pos + 4).unwrap_or(0) as usize;
        if csize < 8 || chdr < 8 || chdr > csize || pos.saturating_add(csize) > limit_end {
            break;
        }

        match ctype {
            RES_STRING_POOL_TYPE => {
                let (_, pool) = parse_string_pool(data, pos, csize, limits.max_dex_strings)?;
                global_string_handles = pool;
            }
            RES_TABLE_PACKAGE_TYPE if chdr >= 284 && pos + chdr <= pos + csize => {
                let package_id = u32_le(data, pos + 8).unwrap_or(0);
                // ResTable_package.name: 128 UTF-16LE code units (256 bytes) at offset +12.
                let name_slice = &data[pos + 12..pos + 268];
                let trimmed_len = trim_utf16_nul(name_slice);
                let name_handle = Handle::from_raw_bytes(
                    HandleKind::Str,
                    HandleLoc::FileOff((pos + 12) as u64),
                    &name_slice[..trimmed_len],
                );
                let type_strings_off = u32_le(data, pos + 268).unwrap_or(0) as usize;
                let key_strings_off = u32_le(data, pos + 276).unwrap_or(0) as usize;

                let mut type_string_handles = Vec::new();
                let mut key_string_handles = Vec::new();
                let mut type_spec_count = 0u32;
                let mut type_config_count = 0u32;

                let mut sub = pos + chdr;
                let pkg_end = pos + csize;
                while sub + 8 <= pkg_end {
                    let stype = u16_le(data, sub).unwrap_or(0);
                    let shdr = u16_le(data, sub + 2).unwrap_or(0) as usize;
                    let ssize = u32_le(data, sub + 4).unwrap_or(0) as usize;
                    if ssize < 8 || shdr < 8 || shdr > ssize || sub.saturating_add(ssize) > pkg_end
                    {
                        break;
                    }
                    match stype {
                        RES_STRING_POOL_TYPE => {
                            let (_, pool) =
                                parse_string_pool(data, sub, ssize, limits.max_dex_strings)?;
                            let rel = sub - pos;
                            if rel == type_strings_off {
                                type_string_handles = pool;
                            } else if rel == key_strings_off {
                                key_string_handles = pool;
                            }
                        }
                        RES_TABLE_TYPE_SPEC_TYPE => {
                            type_spec_count = type_spec_count.saturating_add(1);
                        }
                        RES_TABLE_TYPE_TYPE => {
                            type_config_count = type_config_count.saturating_add(1);
                        }
                        _ => {}
                    }
                    sub += ssize;
                }

                packages.push(ArscPackageFact {
                    package_id,
                    name_handle,
                    type_string_handles,
                    key_string_handles,
                    type_spec_count,
                    type_config_count,
                });
            }
            _ => {}
        }
        pos += csize;
    }

    Ok(ArscReport {
        declared_package_count,
        global_string_handles,
        packages,
    })
}

fn trim_utf16_nul(raw: &[u8]) -> usize {
    let mut i = 0;
    while i + 2 <= raw.len() {
        if raw[i] == 0 && raw[i + 1] == 0 {
            return i;
        }
        i += 2;
    }
    raw.len()
}
