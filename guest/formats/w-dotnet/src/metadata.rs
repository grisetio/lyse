#![forbid(unsafe_code)]

//! Clean-room ECMA-335 PE/CLI metadata parser (`IMAGE_COR20_HEADER`, `BSJB`
//! metadata root, `#~`/`#-` tables, `#Strings`, `#US`, `#GUID`, `#Blob`).

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::wire::{ErrorCode, TypedError};
use object::LittleEndian as LE;
use object::pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR;
use object::read::pe::{ImageNtHeaders, PeFile32, PeFile64};

const BSJB_SIGNATURE: u32 = 0x424a_5342;

/// Resource limits for ECMA-335 metadata parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DotNetLimits {
    pub max_streams: usize,
    pub max_table_rows: usize,
    pub max_user_strings: usize,
    pub max_guids: usize,
}

impl Default for DotNetLimits {
    fn default() -> Self {
        Self {
            max_streams: 64,
            max_table_rows: 262_144,
            max_user_strings: 262_144,
            max_guids: 65_536,
        }
    }
}

/// Parsed `IMAGE_COR20_HEADER` (ECMA-335 II.25.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cor20Header {
    pub cb: u32,
    pub major_runtime_version: u16,
    pub minor_runtime_version: u16,
    pub metadata_rva: u32,
    pub metadata_size: u32,
    pub flags: u32,
    pub entry_point_token: u32,
    pub resources_rva: u32,
    pub resources_size: u32,
    pub strong_name_rva: u32,
    pub strong_name_size: u32,
}

/// Redacted ECMA-335 `TypeDef` table row (table 0x02).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeDefFact {
    pub rid: u32,
    pub flags: u32,
    pub name_handle: Handle,
    pub namespace_handle: Handle,
    pub extends_coded: u32,
    pub field_list: u32,
    pub method_list: u32,
}

/// Redacted ECMA-335 `TypeRef` table row (table 0x01).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeRefFact {
    pub rid: u32,
    pub resolution_scope: u32,
    pub name_handle: Handle,
    pub namespace_handle: Handle,
}

/// Redacted ECMA-335 `MethodDef` table row (table 0x06).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodDefFact {
    pub rid: u32,
    pub rva: u32,
    pub impl_flags: u16,
    pub flags: u16,
    pub name_handle: Handle,
    pub sig_handle: Handle,
    pub param_list: u32,
}

/// Redacted ECMA-335 `MemberRef` table row (table 0x0A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberRefFact {
    pub rid: u32,
    pub class_coded: u32,
    pub name_handle: Handle,
    pub sig_handle: Handle,
}

/// Redacted ECMA-335 `#US` User String entry (`str@us:0x<off>#<hash12>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserStringFact {
    pub heap_offset: u32,
    pub byte_len: u32,
    pub handle: Handle,
}

/// Closed ECMA-335 metadata report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DotNetReport {
    pub is_pe64: bool,
    pub cor20: Cor20Header,
    pub metadata_major: u16,
    pub metadata_minor: u16,
    pub metadata_version_handle: Handle,
    pub is_compressed_tables: bool,
    pub valid_tables_mask: u64,
    pub table_row_counts: [u32; 64],
    pub type_refs: Vec<TypeRefFact>,
    pub type_defs: Vec<TypeDefFact>,
    pub method_defs: Vec<MethodDefFact>,
    pub member_refs: Vec<MemberRefFact>,
    pub user_strings: Vec<UserStringFact>,
    pub guids: Vec<[u8; 16]>,
    pub blob_count: u32,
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

#[inline]
fn u64_le(data: &[u8], off: usize) -> Option<u64> {
    let b = data.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// Read an ECMA-335 compressed unsigned integer (II.23.2).
fn read_compressed_uint(data: &[u8], off: &mut usize) -> Option<u32> {
    let b0 = *data.get(*off)?;
    if b0 & 0x80 == 0 {
        *off += 1;
        Some(u32::from(b0))
    } else if b0 & 0xc0 == 0x80 {
        let b1 = *data.get(*off + 1)?;
        *off += 2;
        Some((u32::from(b0 & 0x3f) << 8) | u32::from(b1))
    } else if b0 & 0xe0 == 0xc0 {
        let b1 = *data.get(*off + 1)?;
        let b2 = *data.get(*off + 2)?;
        let b3 = *data.get(*off + 3)?;
        *off += 4;
        Some(
            (u32::from(b0 & 0x1f) << 24)
                | (u32::from(b1) << 16)
                | (u32::from(b2) << 8)
                | u32::from(b3),
        )
    } else {
        None
    }
}

struct SectionMap {
    va: u32,
    vsize: u32,
    raw_off: u32,
    raw_size: u32,
}

fn rva_to_offset(sections: &[SectionMap], rva: u32) -> Option<usize> {
    for s in sections {
        let span = s.vsize.max(s.raw_size);
        if rva >= s.va && rva < s.va.saturating_add(span) {
            let delta = rva - s.va;
            if delta < s.raw_size {
                return Some((s.raw_off + delta) as usize);
            }
        }
    }
    None
}

fn extract_pe_clr_location(data: &[u8]) -> Result<(bool, u32, u32, Vec<SectionMap>), TypedError> {
    if let Ok(pe) = PeFile64::parse(data) {
        return extract_from_pe(pe, true);
    }
    if let Ok(pe) = PeFile32::parse(data) {
        return extract_from_pe(pe, false);
    }
    Err(TypedError::new(ErrorCode::ValidationFailed, 100))
}

fn extract_from_pe<Pe: ImageNtHeaders>(
    pe: object::read::pe::PeFile<'_, Pe>,
    is_pe64: bool,
) -> Result<(bool, u32, u32, Vec<SectionMap>), TypedError> {
    let dir = pe
        .data_directory(IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)
        .ok_or_else(|| TypedError::new(ErrorCode::Unsupported, 101))?;
    let clr_rva = dir.virtual_address.get(LE);
    let clr_size = dir.size.get(LE);
    if clr_rva == 0 || clr_size < 72 {
        return Err(TypedError::new(ErrorCode::Unsupported, 102));
    }
    let sections = pe
        .section_table()
        .iter()
        .map(|s| SectionMap {
            va: s.virtual_address.get(LE),
            vsize: s.virtual_size.get(LE),
            raw_off: s.pointer_to_raw_data.get(LE),
            raw_size: s.size_of_raw_data.get(LE),
        })
        .collect();
    Ok((is_pe64, clr_rva, clr_size, sections))
}

#[derive(Clone, Copy)]
struct StreamRange {
    file_off: usize,
    size: usize,
}

struct Heaps<'a> {
    data: &'a [u8],
    strings: Option<StreamRange>,
    blobs: Option<StreamRange>,
}

impl<'a> Heaps<'a> {
    fn string_handle(&self, idx: u32) -> Handle {
        if let Some(sr) = self.strings {
            let start = sr.file_off.saturating_add(idx as usize);
            let end_limit = sr.file_off.saturating_add(sr.size).min(self.data.len());
            if start < end_limit {
                let mut end = start;
                while end < end_limit && self.data[end] != 0 {
                    end += 1;
                }
                return Handle::from_raw_bytes(
                    HandleKind::Sym,
                    HandleLoc::FileOff(start as u64),
                    &self.data[start..end],
                );
            }
        }
        Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::FileOff(0), &[])
    }

    fn blob_handle(&self, idx: u32) -> Handle {
        if let Some(sr) = self.blobs {
            let mut cur = sr.file_off.saturating_add(idx as usize);
            let end_limit = sr.file_off.saturating_add(sr.size).min(self.data.len());
            if cur < end_limit
                && let Some(len) = read_compressed_uint(self.data, &mut cur)
            {
                let stop = cur.saturating_add(len as usize).min(end_limit);
                return Handle::from_raw_bytes(
                    HandleKind::Str,
                    HandleLoc::FileOff(cur as u64),
                    &self.data[cur..stop],
                );
            }
        }
        Handle::from_raw_bytes(HandleKind::Str, HandleLoc::FileOff(0), &[])
    }
}

/// Parse a .NET PE32/PE32+ assembly and emit strictly redacted ECMA-335 facts.
pub fn parse_dotnet_pe(data: &[u8], limits: &DotNetLimits) -> Result<DotNetReport, TypedError> {
    let (is_pe64, clr_rva, _clr_size, sections) = extract_pe_clr_location(data)?;
    let cor20_off = rva_to_offset(&sections, clr_rva)
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 103))?;
    if cor20_off.saturating_add(72) > data.len() {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 104));
    }

    let cor20 = Cor20Header {
        cb: u32_le(data, cor20_off).unwrap_or(0),
        major_runtime_version: u16_le(data, cor20_off + 4).unwrap_or(0),
        minor_runtime_version: u16_le(data, cor20_off + 6).unwrap_or(0),
        metadata_rva: u32_le(data, cor20_off + 8).unwrap_or(0),
        metadata_size: u32_le(data, cor20_off + 12).unwrap_or(0),
        flags: u32_le(data, cor20_off + 16).unwrap_or(0),
        entry_point_token: u32_le(data, cor20_off + 20).unwrap_or(0),
        resources_rva: u32_le(data, cor20_off + 24).unwrap_or(0),
        resources_size: u32_le(data, cor20_off + 28).unwrap_or(0),
        strong_name_rva: u32_le(data, cor20_off + 32).unwrap_or(0),
        strong_name_size: u32_le(data, cor20_off + 36).unwrap_or(0),
    };
    if cor20.cb < 72 || cor20.metadata_rva == 0 {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 105));
    }

    let meta_off = rva_to_offset(&sections, cor20.metadata_rva)
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 106))?;
    let meta_end = meta_off
        .checked_add(cor20.metadata_size as usize)
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 106))?;
    if meta_end > data.len() || cor20.metadata_size < 20 {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 107));
    }

    // BSJB Metadata Root (ECMA-335 II.24.2.1)
    if u32_le(data, meta_off) != Some(BSJB_SIGNATURE) {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 108));
    }
    let metadata_major = u16_le(data, meta_off + 4).unwrap_or(0);
    let metadata_minor = u16_le(data, meta_off + 6).unwrap_or(0);
    let ver_len = u32_le(data, meta_off + 12).unwrap_or(0) as usize;
    let ver_start = meta_off + 16;
    let ver_end = ver_start
        .checked_add(ver_len)
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 109))?;
    if ver_end + 4 > meta_end {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 109));
    }
    let ver_raw = &data[ver_start..ver_end];
    let ver_trim = ver_raw.iter().position(|&b| b == 0).unwrap_or(ver_raw.len());
    let metadata_version_handle = Handle::from_raw_bytes(
        HandleKind::Str,
        HandleLoc::FileOff(ver_start as u64),
        &ver_raw[..ver_trim],
    );

    // Flags (u16) + Streams count (u16)
    let stream_count = u16_le(data, ver_end + 2).unwrap_or(0) as usize;
    if stream_count > limits.max_streams {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 110));
    }

    let mut cur = ver_end + 4;
    let mut tables_stream: Option<(StreamRange, bool)> = None;
    let mut strings_stream: Option<StreamRange> = None;
    let mut us_stream: Option<StreamRange> = None;
    let mut guid_stream: Option<StreamRange> = None;
    let mut blob_stream: Option<StreamRange> = None;

    for _ in 0..stream_count {
        if cur + 8 >= meta_end {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 111));
        }
        let s_off = u32_le(data, cur).unwrap_or(0) as usize;
        let s_size = u32_le(data, cur + 4).unwrap_or(0) as usize;
        let name_start = cur + 8;
        let mut name_end = name_start;
        while name_end < meta_end && name_end - name_start < 32 && data[name_end] != 0 {
            name_end += 1;
        }
        if name_end >= meta_end {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 112));
        }
        let name = &data[name_start..name_end];
        let aligned = ((name_end - name_start) + 4) & !3;
        cur = name_start + aligned;

        let abs_off = meta_off
            .checked_add(s_off)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 113))?;
        let abs_end = abs_off
            .checked_add(s_size)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 113))?;
        if abs_end > meta_end {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 113));
        }
        let range = StreamRange {
            file_off: abs_off,
            size: s_size,
        };
        match name {
            b"#~" => tables_stream = Some((range, true)),
            b"#-" => tables_stream = Some((range, false)),
            b"#Strings" => strings_stream = Some(range),
            b"#US" => us_stream = Some(range),
            b"#GUID" => guid_stream = Some(range),
            b"#Blob" => blob_stream = Some(range),
            _ => {}
        }
    }

    // Parse #US heap (User Strings -> HandleLoc::UserStr!)
    let mut user_strings = Vec::new();
    if let Some(us) = us_stream {
        let mut off = 1usize; // byte 0 is empty sentinel
        while off < us.size {
            if user_strings.len() >= limits.max_user_strings {
                return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 114));
            }
            let heap_off = off as u32;
            let mut abs = us.file_off + off;
            let Some(blob_len) = read_compressed_uint(data, &mut abs) else {
                break;
            };
            let hdr_bytes = abs - (us.file_off + off);
            let blob_len_usize = blob_len as usize;
            let payload_end = abs.saturating_add(blob_len_usize);
            if payload_end > us.file_off + us.size {
                break;
            }
            if blob_len_usize > 0 {
                // ECMA-335 II.24.2.4: UTF-16LE bytes followed by 1 terminal byte.
                let str_len = blob_len_usize.saturating_sub(1);
                let raw_utf16 = &data[abs..abs + str_len];
                if !raw_utf16.is_empty() {
                    let handle = Handle::from_raw_bytes(
                        HandleKind::Str,
                        HandleLoc::UserStr(heap_off),
                        raw_utf16,
                    );
                    user_strings.push(UserStringFact {
                        heap_offset: heap_off,
                        byte_len: str_len as u32,
                        handle,
                    });
                }
            }
            off = off.saturating_add(hdr_bytes).saturating_add(blob_len_usize);
        }
    }

    // Parse #GUID heap
    let mut guids = Vec::new();
    if let Some(g) = guid_stream {
        let count = g.size / 16;
        if count > limits.max_guids {
            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 115));
        }
        for i in 0..count {
            let mut guid = [0u8; 16];
            guid.copy_from_slice(&data[g.file_off + i * 16..g.file_off + (i + 1) * 16]);
            guids.push(guid);
        }
    }

    // Count #Blob entries
    let mut blob_count = 0u32;
    if let Some(bl) = blob_stream {
        let mut off = 1usize;
        while off < bl.size {
            let mut abs = bl.file_off + off;
            let Some(len) = read_compressed_uint(data, &mut abs) else {
                break;
            };
            let hdr = abs - (bl.file_off + off);
            let step = hdr.saturating_add(len as usize);
            if step == 0 || off + step > bl.size {
                break;
            }
            if len > 0 {
                blob_count = blob_count.saturating_add(1);
            }
            off += step;
        }
    }

    let heaps = Heaps {
        data,
        strings: strings_stream,
        blobs: blob_stream,
    };

    // Parse #~ or #- metadata tables
    let mut is_compressed_tables = true;
    let mut valid_tables_mask = 0u64;
    let mut table_row_counts = [0u32; 64];
    let mut type_refs = Vec::new();
    let mut type_defs = Vec::new();
    let mut method_defs = Vec::new();
    let mut member_refs = Vec::new();

    if let Some((tbl, compressed)) = tables_stream {
        is_compressed_tables = compressed;
        if tbl.size < 24 {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 116));
        }
        let heap_sizes = data[tbl.file_off + 6];
        valid_tables_mask = u64_le(data, tbl.file_off + 8).unwrap_or(0);
        let mut pos = tbl.file_off + 24;
        let tbl_end = tbl.file_off + tbl.size;

        for (tid, slot) in table_row_counts.iter_mut().enumerate() {
            if (valid_tables_mask >> tid) & 1 != 0 {
                let rows = u32_le(data, pos)
                    .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 117))?;
                if rows as usize > limits.max_table_rows {
                    return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 118));
                }
                *slot = rows;
                pos += 4;
            }
        }

        let str_w: usize = if heap_sizes & 0x01 != 0 { 4 } else { 2 };
        let guid_w: usize = if heap_sizes & 0x02 != 0 { 4 } else { 2 };
        let blob_w: usize = if heap_sizes & 0x04 != 0 { 4 } else { 2 };

        let tbl_w = |tid: usize| -> usize {
            if table_row_counts[tid] < 65_536 { 2 } else { 4 }
        };
        let coded_w = |bits: u32, tids: &[usize]| -> usize {
            let max_rows = tids
                .iter()
                .map(|&t| table_row_counts[t])
                .max()
                .unwrap_or(0);
            let limit = 1u32 << (16 - bits);
            if max_rows < limit { 2 } else { 4 }
        };

        let read_idx = |pos: &mut usize, width: usize| -> Result<u32, TypedError> {
            let val = if width == 2 {
                u16_le(data, *pos).map(u32::from)
            } else {
                u32_le(data, *pos)
            }
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 119))?;
            *pos += width;
            Ok(val)
        };

        // Walk tables 0x00..=0x0A in ECMA-335 order (stopping after MemberRef 0x0A,
        // since all required core tables live in 0x00..=0x0A).
        let typedef_or_ref_w = coded_w(2, &[0x02, 0x01, 0x1B]);
        let resolution_scope_w = coded_w(2, &[0x00, 0x1A, 0x23, 0x01]);
        let member_ref_parent_w = coded_w(3, &[0x02, 0x01, 0x1A, 0x06, 0x1B]);

        for (tid, &rows) in table_row_counts.iter().enumerate().take(0x0A + 1) {
            if rows == 0 {
                continue;
            }
            match tid {
                0x00 => {
                    // Module: Generation(2) + Name(str) + Mvid(guid) + EncId(guid) + EncBaseId(guid)
                    let row_sz = 2 + str_w + 3 * guid_w;
                    let skip = (rows as usize)
                        .checked_mul(row_sz)
                        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 120))?;
                    pos = pos
                        .checked_add(skip)
                        .filter(|&p| p <= tbl_end)
                        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 120))?;
                }
                0x01 => {
                    // TypeRef: ResolutionScope + TypeName(str) + TypeNamespace(str)
                    for rid in 1..=rows {
                        let scope = read_idx(&mut pos, resolution_scope_w)?;
                        let name_i = read_idx(&mut pos, str_w)?;
                        let ns_i = read_idx(&mut pos, str_w)?;
                        type_refs.push(TypeRefFact {
                            rid,
                            resolution_scope: scope,
                            name_handle: heaps.string_handle(name_i),
                            namespace_handle: heaps.string_handle(ns_i),
                        });
                    }
                }
                0x02 => {
                    // TypeDef: Flags(4) + TypeName(str) + TypeNamespace(str) + Extends(TypeDefOrRef) + FieldList + MethodList
                    let field_w = tbl_w(0x04);
                    let method_w = tbl_w(0x06);
                    for rid in 1..=rows {
                        let flags = u32_le(data, pos)
                            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 121))?;
                        pos += 4;
                        let name_i = read_idx(&mut pos, str_w)?;
                        let ns_i = read_idx(&mut pos, str_w)?;
                        let extends = read_idx(&mut pos, typedef_or_ref_w)?;
                        let field_list = read_idx(&mut pos, field_w)?;
                        let method_list = read_idx(&mut pos, method_w)?;
                        type_defs.push(TypeDefFact {
                            rid,
                            flags,
                            name_handle: heaps.string_handle(name_i),
                            namespace_handle: heaps.string_handle(ns_i),
                            extends_coded: extends,
                            field_list,
                            method_list,
                        });
                    }
                }
                0x03 => {
                    // FieldPtr (uncompressed #- only): Field(tbl 0x04)
                    let skip = (rows as usize).saturating_mul(tbl_w(0x04));
                    pos = pos
                        .checked_add(skip)
                        .filter(|&p| p <= tbl_end)
                        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 122))?;
                }
                0x04 => {
                    // Field: Flags(2) + Name(str) + Signature(blob)
                    let row_sz = 2 + str_w + blob_w;
                    let skip = (rows as usize).saturating_mul(row_sz);
                    pos = pos
                        .checked_add(skip)
                        .filter(|&p| p <= tbl_end)
                        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 122))?;
                }
                0x05 => {
                    // MethodPtr (uncompressed #- only): Method(tbl 0x06)
                    let skip = (rows as usize).saturating_mul(tbl_w(0x06));
                    pos = pos
                        .checked_add(skip)
                        .filter(|&p| p <= tbl_end)
                        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 122))?;
                }
                0x06 => {
                    // MethodDef: RVA(4) + ImplFlags(2) + Flags(2) + Name(str) + Signature(blob) + ParamList(tbl 0x08)
                    let param_w = tbl_w(0x08);
                    for rid in 1..=rows {
                        let rva = u32_le(data, pos)
                            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 123))?;
                        let impl_flags = u16_le(data, pos + 4)
                            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 123))?;
                        let flags = u16_le(data, pos + 6)
                            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 123))?;
                        pos += 8;
                        let name_i = read_idx(&mut pos, str_w)?;
                        let sig_i = read_idx(&mut pos, blob_w)?;
                        let param_list = read_idx(&mut pos, param_w)?;
                        method_defs.push(MethodDefFact {
                            rid,
                            rva,
                            impl_flags,
                            flags,
                            name_handle: heaps.string_handle(name_i),
                            sig_handle: heaps.blob_handle(sig_i),
                            param_list,
                        });
                    }
                }
                0x07 => {
                    // ParamPtr (uncompressed #- only)
                    let skip = (rows as usize).saturating_mul(tbl_w(0x08));
                    pos = pos
                        .checked_add(skip)
                        .filter(|&p| p <= tbl_end)
                        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 124))?;
                }
                0x08 => {
                    // Param: Flags(2) + Sequence(2) + Name(str)
                    let row_sz = 4 + str_w;
                    let skip = (rows as usize).saturating_mul(row_sz);
                    pos = pos
                        .checked_add(skip)
                        .filter(|&p| p <= tbl_end)
                        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 124))?;
                }
                0x09 => {
                    // InterfaceImpl: Class(tbl 0x02) + Interface(TypeDefOrRef)
                    let row_sz = tbl_w(0x02) + typedef_or_ref_w;
                    let skip = (rows as usize).saturating_mul(row_sz);
                    pos = pos
                        .checked_add(skip)
                        .filter(|&p| p <= tbl_end)
                        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 124))?;
                }
                0x0A => {
                    // MemberRef: Class(MemberRefParent) + Name(str) + Signature(blob)
                    for rid in 1..=rows {
                        let class_coded = read_idx(&mut pos, member_ref_parent_w)?;
                        let name_i = read_idx(&mut pos, str_w)?;
                        let sig_i = read_idx(&mut pos, blob_w)?;
                        member_refs.push(MemberRefFact {
                            rid,
                            class_coded,
                            name_handle: heaps.string_handle(name_i),
                            sig_handle: heaps.blob_handle(sig_i),
                        });
                    }
                }
                _ => {}
            }
        }
    }

    Ok(DotNetReport {
        is_pe64,
        cor20,
        metadata_major,
        metadata_minor,
        metadata_version_handle,
        is_compressed_tables,
        valid_tables_mask,
        table_row_counts,
        type_refs,
        type_defs,
        method_defs,
        member_refs,
        user_strings,
        guids,
        blob_count,
    })
}
