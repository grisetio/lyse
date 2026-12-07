#![forbid(unsafe_code)]

//! BadPack-robust ZIP/APK central-directory parser and APK Signing Block
//! (`APK Sig Block 42`) extractor.

use std::io::Read;

use flate2::read::DeflateDecoder;
use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::sha256;
use lyse_proto::wire::{ErrorCode, TypedError};

use crate::DexLimits;
use crate::axml::{self, ArscReport, AxmlReport};
use crate::dex::{self, DexReport};

const SIG_LFH: u32 = 0x0403_4b50;
const SIG_CDH: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_ZIP64_LOCATOR: u32 = 0x0706_4b50;
const SIG_ZIP64_EOCD: u32 = 0x0606_4b50;
const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";

/// Bitflags recording BadPack / ZIP structural tampering anomalies.
pub mod badpack {
    pub const COMPRESSION_MISMATCH: u32 = 1 << 0;
    pub const SIZE_MISMATCH: u32 = 1 << 1;
    pub const NAME_MISMATCH: u32 = 1 << 2;
    pub const ENCRYPTED_BIT_SPOOFED: u32 = 1 << 3;
    pub const OVERLAPPING_ENTRIES: u32 = 1 << 4;
    pub const EXTRA_GAP_DATA: u32 = 1 << 5;
    pub const MISSING_LFH: u32 = 1 << 6;
    pub const UNKNOWN_COMPRESSION: u32 = 1 << 7;
    pub const DUPLICATE_ENTRY_NAME: u32 = 1 << 8;
}

/// Known APK Signing Block v2/v3/SourceStamp scheme IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApkSigScheme {
    V2,
    V3,
    V3_1,
    SourceStampV1,
    SourceStampV2,
    DependencyInfo,
    VerityPadding,
    Unknown,
}

impl ApkSigScheme {
    pub const fn from_id(id: u32) -> Self {
        match id {
            0x7109_871a => Self::V2,
            0xf053_68c0 => Self::V3,
            0x1b93_ad61 => Self::V3_1,
            0x4272_6577 => Self::SourceStampV1,
            0x6dff_800d => Self::SourceStampV2,
            0x504b_4453 => Self::DependencyInfo,
            0x7177_7777 => Self::VerityPadding,
            _ => Self::Unknown,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V2 => "apk_sig_v2",
            Self::V3 => "apk_sig_v3",
            Self::V3_1 => "apk_sig_v3_1",
            Self::SourceStampV1 => "source_stamp_v1",
            Self::SourceStampV2 => "source_stamp_v2",
            Self::DependencyInfo => "dependency_info",
            Self::VerityPadding => "verity_padding",
            Self::Unknown => "unknown_scheme",
        }
    }
}

/// One ID-value entry inside an APK Signing Block (strictly redacted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApkSigEntry {
    pub id: u32,
    pub scheme: ApkSigScheme,
    pub file_off: u64,
    pub length: u64,
    pub sha256: [u8; 32],
}

/// Parsed APK Signing Block (`APK Sig Block 42`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApkSigningBlock {
    pub file_off: u64,
    pub block_size: u64,
    pub entries: Vec<ApkSigEntry>,
}

/// Closed metadata for one Central Directory entry in a ZIP/APK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntryFact {
    pub name_handle: Handle,
    pub cdh_off: u64,
    pub local_header_off: u64,
    pub compression_method: u16,
    pub lfh_compression_method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub crc32: u32,
    pub flags: u16,
    pub anomaly_flags: u32,
    pub payload_sha256: [u8; 32],
}

/// Closed APK analysis report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApkReport {
    pub cd_offset: u64,
    pub cd_size: u64,
    pub badpack_flags: u32,
    pub signing_block: Option<ApkSigningBlock>,
    pub entries: Vec<ZipEntryFact>,
    pub manifest_axml: Option<AxmlReport>,
    pub resources_arsc: Option<ArscReport>,
    pub dex_files: Vec<DexReport>,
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

/// Returns true if bytes begin with PK local/CD/EOCD magic or contain an EOCD.
pub fn looks_like_zip(data: &[u8]) -> bool {
    if data.len() >= 4 {
        let sig = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if sig == SIG_LFH || sig == SIG_EOCD || sig == SIG_CDH {
            return true;
        }
    }
    find_eocd(data).is_some()
}

/// Locate the End of Central Directory (EOCD) scanning backwards up to 64 KiB + 22 bytes.
fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let max_back = (data.len() - 22).min(65_535);
    let start = data.len() - 22;
    let end = start.saturating_sub(max_back);
    for pos in (end..=start).rev() {
        if u32_le(data, pos) == Some(SIG_EOCD) {
            let comment_len = u16_le(data, pos + 20)? as usize;
            if pos + 22 + comment_len == data.len() {
                return Some(pos);
            }
        }
    }
    // BadPack fallback: accept last EOCD signature even if trailing junk follows.
    (end..=start)
        .rev()
        .find(|&pos| u32_le(data, pos) == Some(SIG_EOCD))
}

/// Parse an APK Signing Block immediately preceding `cd_offset`.
pub fn parse_apk_signing_block(data: &[u8], cd_offset: usize) -> Option<ApkSigningBlock> {
    // Layout:
    //   [block_size_top: u64]
    //   [id-value pairs...]
    //   [block_size_bottom: u64]
    //   [magic: 16 bytes = "APK Sig Block 42"]
    if cd_offset < 32 || cd_offset > data.len() {
        return None;
    }
    let magic_off = cd_offset - 16;
    if data.get(magic_off..cd_offset) != Some(APK_SIG_BLOCK_MAGIC.as_slice()) {
        return None;
    }
    let size_bottom = u64_le(data, cd_offset - 24)?;
    if size_bottom < 24 {
        return None;
    }
    let total_block_bytes = usize::try_from(size_bottom.checked_add(8)?).ok()?;
    if total_block_bytes > cd_offset {
        return None;
    }
    let block_start = cd_offset - total_block_bytes;
    let size_top = u64_le(data, block_start)?;
    if size_top != size_bottom {
        return None;
    }

    let pairs_start = block_start + 8;
    let pairs_end = cd_offset - 24;
    let mut cursor = pairs_start;
    let mut entries = Vec::new();
    while cursor < pairs_end {
        if entries.len() >= 256 {
            break;
        }
        let pair_len = u64_le(data, cursor)?;
        cursor = cursor.checked_add(8)?;
        if pair_len < 4 {
            return None;
        }
        let pair_len_usize = usize::try_from(pair_len).ok()?;
        let pair_end = cursor.checked_add(pair_len_usize)?;
        if pair_end > pairs_end {
            return None;
        }
        let id = u32_le(data, cursor)?;
        let val_start = cursor + 4;
        let val_bytes = data.get(val_start..pair_end)?;
        entries.push(ApkSigEntry {
            id,
            scheme: ApkSigScheme::from_id(id),
            file_off: val_start as u64,
            length: val_bytes.len() as u64,
            sha256: sha256(val_bytes),
        });
        cursor = pair_end;
    }

    Some(ApkSigningBlock {
        file_off: block_start as u64,
        block_size: size_bottom,
        entries,
    })
}

fn inflate_bounded(compressed: &[u8], limit: usize) -> Result<Vec<u8>, TypedError> {
    let mut decoder = DeflateDecoder::new(compressed);
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = decoder
            .read(&mut buf)
            .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 205))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > limit {
            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 206));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn extract_entry_payload(
    data: &[u8],
    data_start: usize,
    comp_size: usize,
    cdh_method: u16,
    lfh_method: u16,
    max_uncompressed: usize,
) -> Result<(Vec<u8>, u32), TypedError> {
    let mut extra_anomaly = 0u32;
    let slice = data
        .get(data_start..data_start.saturating_add(comp_size))
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 204))?;

    // BadPack defense: if LFH and CDH disagree on method, try the CDH method first
    // (Android's zipflinger / libziparchive trusts CDH) and fall back to LFH / stored.
    let try_method = |m: u16| -> Result<Vec<u8>, TypedError> {
        match m {
            0 => {
                if slice.len() > max_uncompressed {
                    return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 206));
                }
                Ok(slice.to_vec())
            }
            8 => inflate_bounded(slice, max_uncompressed),
            _ => Err(TypedError::new(ErrorCode::ValidationFailed, 207)),
        }
    };

    if cdh_method != lfh_method {
        extra_anomaly |= badpack::COMPRESSION_MISMATCH;
    }

    match try_method(cdh_method) {
        Ok(bytes) => Ok((bytes, extra_anomaly)),
        Err(TypedError {
            code: ErrorCode::SizeLimitExceeded,
            detail,
        }) => Err(TypedError::new(ErrorCode::SizeLimitExceeded, detail)),
        Err(_) if lfh_method != cdh_method => match try_method(lfh_method) {
            Ok(bytes) => Ok((bytes, extra_anomaly)),
            Err(TypedError {
                code: ErrorCode::SizeLimitExceeded,
                detail,
            }) => Err(TypedError::new(ErrorCode::SizeLimitExceeded, detail)),
            Err(_) => {
                // BadPack fallback: raw bytes if inflate fails despite method 8.
                extra_anomaly |= badpack::UNKNOWN_COMPRESSION;
                if slice.len() > max_uncompressed {
                    return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 206));
                }
                Ok((slice.to_vec(), extra_anomaly))
            }
        },
        Err(_) => {
            extra_anomaly |= badpack::UNKNOWN_COMPRESSION;
            if slice.len() > max_uncompressed {
                return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 206));
            }
            Ok((slice.to_vec(), extra_anomaly))
        }
    }
}

/// Parse an APK or ZIP container with BadPack hardening and strict redaction.
pub fn parse_apk(data: &[u8], limits: &DexLimits) -> Result<ApkReport, TypedError> {
    let eocd_off = find_eocd(data).ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 200))?;
    let mut cd_entries = u16_le(data, eocd_off + 10)
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 201))?
        as u64;
    let mut cd_size = u32_le(data, eocd_off + 12)
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 201))?
        as u64;
    let mut cd_offset = u32_le(data, eocd_off + 16)
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 201))?
        as u64;

    // Optional ZIP64 EOCD locator right before EOCD (20 bytes).
    if eocd_off >= 20
        && u32_le(data, eocd_off - 20) == Some(SIG_ZIP64_LOCATOR)
        && let Some(z64_off) = u64_le(data, eocd_off - 12).and_then(|v| usize::try_from(v).ok())
        && u32_le(data, z64_off) == Some(SIG_ZIP64_EOCD)
        && z64_off + 56 <= data.len()
    {
        if let Some(e) = u64_le(data, z64_off + 32) {
            cd_entries = e;
        }
        if let Some(s) = u64_le(data, z64_off + 40) {
            cd_size = s;
        }
        if let Some(o) = u64_le(data, z64_off + 48) {
            cd_offset = o;
        }
    }

    if cd_entries as usize > limits.max_entries {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 202));
    }

    let cd_start =
        usize::try_from(cd_offset).map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 203))?;
    let cd_len =
        usize::try_from(cd_size).map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 203))?;
    let cd_end = cd_start
        .checked_add(cd_len)
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 203))?;
    if cd_end > data.len() {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 203));
    }

    let signing_block = parse_apk_signing_block(data, cd_start);

    let mut entries = Vec::new();
    let mut seen_names = std::collections::BTreeSet::<[u8; 32]>::new();
    let mut byte_ranges: Vec<(usize, usize)> = Vec::new();
    let mut badpack_flags = 0u32;
    let mut total_uncompressed = 0usize;

    let mut manifest_axml: Option<AxmlReport> = None;
    let mut resources_arsc: Option<ArscReport> = None;
    let mut dex_files: Vec<DexReport> = Vec::new();

    let mut cursor = cd_start;
    while cursor < cd_end {
        if entries.len() >= limits.max_entries {
            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 202));
        }
        if u32_le(data, cursor) != Some(SIG_CDH) {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 208));
        }
        if cursor + 46 > cd_end {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 208));
        }

        let flags = u16_le(data, cursor + 8).unwrap_or(0);
        let cdh_method = u16_le(data, cursor + 10).unwrap_or(0);
        let crc32 = u32_le(data, cursor + 16).unwrap_or(0);
        let comp_size = u32_le(data, cursor + 20).unwrap_or(0) as u64;
        let uncomp_size = u32_le(data, cursor + 24).unwrap_or(0) as u64;
        let name_len = u16_le(data, cursor + 28).unwrap_or(0) as usize;
        let extra_len = u16_le(data, cursor + 30).unwrap_or(0) as usize;
        let comment_len = u16_le(data, cursor + 32).unwrap_or(0) as usize;
        let lfh_off = u32_le(data, cursor + 42).unwrap_or(0) as u64;

        let name_start = cursor + 46;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 209))?;
        let next_cdh = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 209))?;
        if next_cdh > cd_end {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 209));
        }

        let name_bytes = &data[name_start..name_end];
        let name_handle = Handle::from_raw_bytes(
            HandleKind::Str,
            HandleLoc::FileOff(name_start as u64),
            name_bytes,
        );
        let name_digest = sha256(name_bytes);

        let mut anomaly = 0u32;
        if !seen_names.insert(name_digest) {
            anomaly |= badpack::DUPLICATE_ENTRY_NAME;
        }
        if flags & 0x0001 != 0 {
            // Android APK BadPack trick: setting the encrypted GP flag bit 0 even on plaintext entries.
            anomaly |= badpack::ENCRYPTED_BIT_SPOOFED;
        }

        let lfh_pos = usize::try_from(lfh_off).unwrap_or(usize::MAX);
        let mut lfh_method = cdh_method;
        let mut payload_sha256 = [0u8; 32];
        let mut payload_opt: Option<Vec<u8>> = None;

        if lfh_pos.saturating_add(30) <= data.len() && u32_le(data, lfh_pos) == Some(SIG_LFH) {
            let lfh_flags = u16_le(data, lfh_pos + 6).unwrap_or(0);
            lfh_method = u16_le(data, lfh_pos + 8).unwrap_or(0);
            let lfh_comp = u32_le(data, lfh_pos + 18).unwrap_or(0) as u64;
            let lfh_uncomp = u32_le(data, lfh_pos + 22).unwrap_or(0) as u64;
            let lfh_name_len = u16_le(data, lfh_pos + 26).unwrap_or(0) as usize;
            let lfh_extra_len = u16_le(data, lfh_pos + 28).unwrap_or(0) as usize;

            if lfh_method != cdh_method {
                anomaly |= badpack::COMPRESSION_MISMATCH;
            }
            if lfh_flags & 0x0008 == 0 && (lfh_comp != comp_size || lfh_uncomp != uncomp_size) {
                anomaly |= badpack::SIZE_MISMATCH;
            }
            let lfh_name_start = lfh_pos + 30;
            if let Some(lfh_name) = data.get(lfh_name_start..lfh_name_start.saturating_add(lfh_name_len)) {
                if lfh_name != name_bytes {
                    anomaly |= badpack::NAME_MISMATCH;
                }
            } else {
                anomaly |= badpack::MISSING_LFH;
            }

            let data_start = lfh_name_start
                .saturating_add(lfh_name_len)
                .saturating_add(lfh_extra_len);
            let comp_usize = usize::try_from(comp_size).unwrap_or(usize::MAX);
            if let Some(data_end) = data_start.checked_add(comp_usize)
                && data_end <= data.len()
            {
                byte_ranges.push((lfh_pos, data_end));
                let budget = limits
                    .max_uncompressed_entry
                    .min(limits.max_total_uncompressed.saturating_sub(total_uncompressed));
                let (payload, extract_anom) =
                    extract_entry_payload(data, data_start, comp_usize, cdh_method, lfh_method, budget)?;
                anomaly |= extract_anom;
                total_uncompressed = total_uncompressed.saturating_add(payload.len());
                if total_uncompressed > limits.max_total_uncompressed {
                    return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 210));
                }
                if payload.len() as u64 != uncomp_size {
                    anomaly |= badpack::SIZE_MISMATCH;
                }
                payload_sha256 = sha256(&payload);
                payload_opt = Some(payload);
            } else {
                anomaly |= badpack::SIZE_MISMATCH;
            }
        } else {
            anomaly |= badpack::MISSING_LFH;
        }

        // Dispatch known Android APK payload entries internally without emitting names.
        if let Some(payload) = payload_opt {
            if name_bytes == b"AndroidManifest.xml" && manifest_axml.is_none() {
                if let Ok(parsed) = axml::parse_axml(&payload, limits) {
                    manifest_axml = Some(parsed);
                }
            } else if name_bytes == b"resources.arsc" && resources_arsc.is_none() {
                if let Ok(parsed) = axml::parse_arsc(&payload, limits) {
                    resources_arsc = Some(parsed);
                }
            } else if is_apk_dex_entry(name_bytes)
                && dex::is_dex_magic(&payload)
                && let Ok(parsed) = dex::parse_dex(&payload, limits)
            {
                dex_files.push(parsed);
            }
        }

        badpack_flags |= anomaly;
        entries.push(ZipEntryFact {
            name_handle,
            cdh_off: cursor as u64,
            local_header_off: lfh_off,
            compression_method: cdh_method,
            lfh_compression_method: lfh_method,
            compressed_size: comp_size,
            uncompressed_size: uncomp_size,
            crc32,
            flags,
            anomaly_flags: anomaly,
            payload_sha256,
        });
        cursor = next_cdh;
    }

    // Detect overlapping local entries or unreferenced gap data before CD / signing block.
    byte_ranges.sort_unstable();
    let mut prev_end = 0usize;
    for &(start, end) in &byte_ranges {
        if start < prev_end {
            badpack_flags |= badpack::OVERLAPPING_ENTRIES;
        } else if start > prev_end {
            badpack_flags |= badpack::EXTRA_GAP_DATA;
        }
        prev_end = prev_end.max(end);
    }
    let expected_end = signing_block
        .as_ref()
        .map_or(cd_start, |sb| sb.file_off as usize);
    if prev_end < expected_end {
        badpack_flags |= badpack::EXTRA_GAP_DATA;
    }

    Ok(ApkReport {
        cd_offset,
        cd_size,
        badpack_flags,
        signing_block,
        entries,
        manifest_axml,
        resources_arsc,
        dex_files,
    })
}

fn is_apk_dex_entry(name: &[u8]) -> bool {
    name.ends_with(b".dex") && !name.contains(&b'/')
}
