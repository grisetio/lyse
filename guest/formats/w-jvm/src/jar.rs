#![forbid(unsafe_code)]

//! Safe bounded JAR archive parser extracting `.class` reports and redacted
//! `META-INF/MANIFEST.MF` handles.

use std::io::Read;

use flate2::read::DeflateDecoder;
use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::sha256;
use lyse_proto::wire::{ErrorCode, TypedError};

use crate::JvmLimits;
use crate::classfile::{ClassReport, is_classfile_magic, parse_classfile};

const SIG_LFH: u32 = 0x0403_4b50;
const SIG_CDH: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;

/// Redacted JAR member fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JarEntryFact {
    pub name_handle: Handle,
    pub compression_method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub payload_sha256: [u8; 32],
}

/// Closed JAR analysis report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JarReport {
    pub entries: Vec<JarEntryFact>,
    pub classes: Vec<ClassReport>,
    pub manifest_handles: Vec<Handle>,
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

pub fn looks_like_jar(data: &[u8]) -> bool {
    if data.len() >= 4 {
        let sig = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if sig == SIG_LFH || sig == SIG_EOCD || sig == SIG_CDH {
            return true;
        }
    }
    find_eocd(data).is_some()
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let max_back = (data.len() - 22).min(65_535);
    let start = data.len() - 22;
    let end = start.saturating_sub(max_back);
    (end..=start)
        .rev()
        .find(|&pos| u32_le(data, pos) == Some(SIG_EOCD))
}

fn inflate_bounded(compressed: &[u8], limit: usize) -> Result<Vec<u8>, TypedError> {
    let mut dec = DeflateDecoder::new(compressed);
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = dec
            .read(&mut buf)
            .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 305))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > limit {
            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 306));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Parse a JAR archive into strictly handle-redacted entries, parsed classfiles,
/// and redacted manifest line handles.
pub fn parse_jar(data: &[u8], limits: &JvmLimits) -> Result<JarReport, TypedError> {
    let eocd_off =
        find_eocd(data).ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 300))?;
    let entry_count = u16_le(data, eocd_off + 10)
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 301))?
        as usize;
    let cd_size = u32_le(data, eocd_off + 12)
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 301))?
        as usize;
    let cd_start = u32_le(data, eocd_off + 16)
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 301))?
        as usize;

    if entry_count > limits.max_jar_entries {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 302));
    }
    let cd_end = cd_start
        .checked_add(cd_size)
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 303))?;
    if cd_end > data.len() {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 303));
    }

    let mut entries = Vec::new();
    let mut classes = Vec::new();
    let mut manifest_handles = Vec::new();
    let mut total_uncomp = 0usize;

    let mut cur = cd_start;
    while cur < cd_end {
        if entries.len() >= limits.max_jar_entries {
            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 302));
        }
        if cur + 46 > cd_end || u32_le(data, cur) != Some(SIG_CDH) {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 304));
        }
        let method = u16_le(data, cur + 10).unwrap_or(0);
        let comp_size = u32_le(data, cur + 20).unwrap_or(0) as usize;
        let uncomp_size = u32_le(data, cur + 24).unwrap_or(0) as u64;
        let name_len = u16_le(data, cur + 28).unwrap_or(0) as usize;
        let extra_len = u16_le(data, cur + 30).unwrap_or(0) as usize;
        let comment_len = u16_le(data, cur + 32).unwrap_or(0) as usize;
        let lfh_off = u32_le(data, cur + 42).unwrap_or(0) as usize;

        let name_start = cur + 46;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 304))?;
        let next_cur = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 304))?;
        if next_cur > cd_end {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 304));
        }

        let name_bytes = &data[name_start..name_end];
        let name_handle = Handle::from_raw_bytes(
            HandleKind::Str,
            HandleLoc::FileOff(name_start as u64),
            name_bytes,
        );

        let mut payload_sha256 = [0u8; 32];
        if lfh_off + 30 <= data.len() && u32_le(data, lfh_off) == Some(SIG_LFH) {
            let lfh_nlen = u16_le(data, lfh_off + 26).unwrap_or(0) as usize;
            let lfh_elen = u16_le(data, lfh_off + 28).unwrap_or(0) as usize;
            let payload_start = lfh_off + 30 + lfh_nlen + lfh_elen;
            if let Some(comp_slice) = data.get(payload_start..payload_start.saturating_add(comp_size))
            {
                let budget = limits
                    .max_uncompressed_entry
                    .min(limits.max_total_uncompressed.saturating_sub(total_uncomp));
                let payload = match method {
                    0 => {
                        if comp_slice.len() > budget {
                            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 306));
                        }
                        comp_slice.to_vec()
                    }
                    8 => inflate_bounded(comp_slice, budget)?,
                    _ => return Err(TypedError::new(ErrorCode::Unsupported, 307)),
                };
                total_uncomp = total_uncomp.saturating_add(payload.len());
                payload_sha256 = sha256(&payload);

                if name_bytes.ends_with(b".class") && is_classfile_magic(&payload) {
                    classes.push(parse_classfile(&payload, limits)?);
                } else if name_bytes.eq_ignore_ascii_case(b"META-INF/MANIFEST.MF") {
                    let mut line_off = 0usize;
                    for raw_line in payload.split(|&b| b == b'\n') {
                        let trimmed = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
                        if !trimmed.is_empty() {
                            manifest_handles.push(Handle::from_raw_bytes(
                                HandleKind::Str,
                                HandleLoc::FileOff((payload_start + line_off) as u64),
                                trimmed,
                            ));
                        }
                        line_off = line_off.saturating_add(raw_line.len() + 1);
                    }
                }
            }
        }

        entries.push(JarEntryFact {
            name_handle,
            compression_method: method,
            compressed_size: comp_size as u64,
            uncompressed_size: uncomp_size,
            payload_sha256,
        });
        cur = next_cur;
    }

    Ok(JarReport {
        entries,
        classes,
        manifest_handles,
    })
}
