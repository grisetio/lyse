#![forbid(unsafe_code)]

//! BadPack-robust ZIP/APK central-directory parser, APK Signing Block
//! (`APK Sig Block 42`) extractor, Zone 2A [`MobileContainerFacts`] builder, and
//! bounded native `.so` slice extraction.

use std::io::Read;

use flate2::read::DeflateDecoder;
use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::sha256;
use lyse_proto::id::Sha256;
use lyse_proto::wire::{
    ContainerKind, EmbeddedSliceMeta, ErrorCode, MAX_MOBILE_FACT_HANDLES, MAX_SLICE_CHUNK_BYTES,
    MAX_SLICES_PER_BINARY, MobileContainerFacts, TypedError,
};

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

/// One Central Directory record with its local file header resolved. No payload is
/// inflated at this stage.
struct CdRecord {
    cdh_off: usize,
    name_start: usize,
    name_end: usize,
    flags: u16,
    cdh_method: u16,
    lfh_method: u16,
    crc32: u32,
    comp_size: u64,
    uncomp_size: u64,
    lfh_off: u64,
    lfh_pos: usize,
    /// Compressed payload byte range, present when the local header was found and the
    /// payload lies inside the file.
    payload_range: Option<(usize, usize)>,
    /// Header-level anomalies (payload-level anomalies are added when inflating).
    anomaly: u32,
}

/// Central Directory layout of a ZIP/APK container.
struct ZipLayout {
    cd_offset: u64,
    cd_size: u64,
    cd_start: usize,
    signing_block: Option<ApkSigningBlock>,
    records: Vec<CdRecord>,
}

impl CdRecord {
    fn name<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        &data[self.name_start..self.name_end]
    }
}

/// Walk the EOCD, optional ZIP64 locator, APK Signing Block, and every Central Directory
/// header plus its local file header, without inflating any payload.
fn scan_zip(data: &[u8], limits: &DexLimits) -> Result<ZipLayout, TypedError> {
    let eocd_off =
        find_eocd(data).ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 200))?;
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

    if cd_entries > limits.max_entries as u64 {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 202));
    }

    let cd_start = usize::try_from(cd_offset)
        .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 203))?;
    let cd_len =
        usize::try_from(cd_size).map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 203))?;
    let cd_end = cd_start
        .checked_add(cd_len)
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 203))?;
    if cd_end > data.len() {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 203));
    }

    let signing_block = parse_apk_signing_block(data, cd_start);

    let mut records = Vec::new();
    let mut seen_names = std::collections::BTreeSet::<[u8; 32]>::new();

    let mut cursor = cd_start;
    while cursor < cd_end {
        if records.len() >= limits.max_entries {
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
        let mut anomaly = 0u32;
        if !seen_names.insert(sha256(name_bytes)) {
            anomaly |= badpack::DUPLICATE_ENTRY_NAME;
        }
        if flags & 0x0001 != 0 {
            // Android APK BadPack trick: setting the encrypted GP flag bit 0 even on plaintext entries.
            anomaly |= badpack::ENCRYPTED_BIT_SPOOFED;
        }

        let lfh_pos = usize::try_from(lfh_off).unwrap_or(usize::MAX);
        let mut lfh_method = cdh_method;
        let mut payload_range = None;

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
            if let Some(lfh_name) =
                data.get(lfh_name_start..lfh_name_start.saturating_add(lfh_name_len))
            {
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
                payload_range = Some((data_start, data_end));
            } else {
                anomaly |= badpack::SIZE_MISMATCH;
            }
        } else {
            anomaly |= badpack::MISSING_LFH;
        }

        records.push(CdRecord {
            cdh_off: cursor,
            name_start,
            name_end,
            flags,
            cdh_method,
            lfh_method,
            crc32,
            comp_size,
            uncomp_size,
            lfh_off,
            lfh_pos,
            payload_range,
            anomaly,
        });
        cursor = next_cdh;
    }

    Ok(ZipLayout {
        cd_offset,
        cd_size,
        cd_start,
        signing_block,
        records,
    })
}

/// Inflate one record's payload under `max_uncompressed`. Returns `None` when the record
/// has no in-file payload. Both `parse_apk` and slice extraction go through this function,
/// so extracted bytes always match the SHA-256 reported in the facts.
fn inflate_record(
    data: &[u8],
    rec: &CdRecord,
    max_uncompressed: usize,
) -> Result<Option<(Vec<u8>, u32)>, TypedError> {
    let Some((start, end)) = rec.payload_range else {
        return Ok(None);
    };
    extract_entry_payload(
        data,
        start,
        end - start,
        rec.cdh_method,
        rec.lfh_method,
        max_uncompressed,
    )
    .map(Some)
}

/// Parse an APK or ZIP container with BadPack hardening and strict redaction.
pub fn parse_apk(data: &[u8], limits: &DexLimits) -> Result<ApkReport, TypedError> {
    let layout = scan_zip(data, limits)?;
    parse_layout(data, &layout, limits, |_, _, _| {})
}

/// Inflate every entry of `layout` under the per-entry and total budgets, dispatch the
/// known Android entries, and hand each payload to `on_payload(entry_index, name, payload)`.
fn parse_layout(
    data: &[u8],
    layout: &ZipLayout,
    limits: &DexLimits,
    mut on_payload: impl FnMut(usize, &[u8], &[u8]),
) -> Result<ApkReport, TypedError> {
    let mut entries = Vec::with_capacity(layout.records.len());
    let mut byte_ranges: Vec<(usize, usize)> = Vec::new();
    let mut badpack_flags = 0u32;
    let mut total_uncompressed = 0usize;

    let mut manifest_axml: Option<AxmlReport> = None;
    let mut resources_arsc: Option<ArscReport> = None;
    let mut dex_files: Vec<DexReport> = Vec::new();

    for (index, rec) in layout.records.iter().enumerate() {
        let name_bytes = rec.name(data);
        let mut anomaly = rec.anomaly;
        let mut payload_sha256 = [0u8; 32];

        if let Some((_, data_end)) = rec.payload_range {
            byte_ranges.push((rec.lfh_pos, data_end));
        }
        let budget = limits.max_uncompressed_entry.min(
            limits
                .max_total_uncompressed
                .saturating_sub(total_uncompressed),
        );
        if let Some((payload, extract_anom)) = inflate_record(data, rec, budget)? {
            anomaly |= extract_anom;
            total_uncompressed = total_uncompressed.saturating_add(payload.len());
            if total_uncompressed > limits.max_total_uncompressed {
                return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 210));
            }
            if payload.len() as u64 != rec.uncomp_size {
                anomaly |= badpack::SIZE_MISMATCH;
            }
            payload_sha256 = sha256(&payload);

            // Dispatch known Android APK payload entries internally without emitting names.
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
            on_payload(index, name_bytes, &payload);
        }

        badpack_flags |= anomaly;
        entries.push(ZipEntryFact {
            name_handle: Handle::from_raw_bytes(
                HandleKind::Str,
                HandleLoc::FileOff(rec.name_start as u64),
                name_bytes,
            ),
            cdh_off: rec.cdh_off as u64,
            local_header_off: rec.lfh_off,
            compression_method: rec.cdh_method,
            lfh_compression_method: rec.lfh_method,
            compressed_size: rec.comp_size,
            uncompressed_size: rec.uncomp_size,
            crc32: rec.crc32,
            flags: rec.flags,
            anomaly_flags: anomaly,
            payload_sha256,
        });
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
    let expected_end = layout
        .signing_block
        .as_ref()
        .map_or(layout.cd_start, |sb| sb.file_off as usize);
    if prev_end < expected_end {
        badpack_flags |= badpack::EXTRA_GAP_DATA;
    }

    Ok(ApkReport {
        cd_offset: layout.cd_offset,
        cd_size: layout.cd_size,
        badpack_flags,
        signing_block: layout.signing_block.clone(),
        entries,
        manifest_axml,
        resources_arsc,
        dex_files,
    })
}

// ---------------------------------------------------------------------------
// Zone 2A mobile container facts and native slice extraction
// ---------------------------------------------------------------------------

/// Signing scheme bits in [`MobileContainerFacts::signing_scheme_mask`].
pub mod signing_scheme {
    pub const V2: u32 = 1 << 0;
    pub const V3: u32 = 1 << 1;
    pub const V3_1: u32 = 1 << 2;
    pub const SOURCE_STAMP_V1: u32 = 1 << 3;
    pub const SOURCE_STAMP_V2: u32 = 1 << 4;
}

const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const ET_DYN: u16 = 3;
const ELF64_EHDR_LEN: usize = 64;

/// Expected ISA of an Android native library entry named exactly `lib/<abi>/<file>.so`.
///
/// Hostile names are rejected: a leading `/`, backslashes, NUL bytes, empty, `.` or `..`
/// components, and nested directories. Only the arm64-v8a and x86_64 ABIs map to a
/// supported native ISA row.
fn native_lib_abi(name: &[u8]) -> Option<TargetFormatIsa> {
    if name.first() == Some(&b'/') || name.contains(&b'\\') || name.contains(&0) {
        return None;
    }
    let parts: Vec<&[u8]> = name.split(|&b| b == b'/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == b"." || *p == b"..")
    {
        return None;
    }
    let [b"lib", abi, file] = parts.as_slice() else {
        return None;
    };
    if file.len() <= 3 || !file.ends_with(b".so") {
        return None;
    }
    match *abi {
        b"arm64-v8a" => Some(TargetFormatIsa::ElfAarch64),
        b"x86_64" => Some(TargetFormatIsa::ElfX86_64),
        _ => None,
    }
}

/// ISA of a 64-bit little-endian ELF shared object, read from its header only.
fn elf64_shared_object_isa(payload: &[u8]) -> Option<TargetFormatIsa> {
    let h = payload.get(..ELF64_EHDR_LEN)?;
    // EI_MAG, EI_CLASS = ELFCLASS64, EI_DATA = ELFDATA2LSB, EI_VERSION = EV_CURRENT.
    if h[..4] != *b"\x7fELF" || h[4] != 2 || h[5] != 1 || h[6] != 1 {
        return None;
    }
    if u16::from_le_bytes([h[16], h[17]]) != ET_DYN {
        return None;
    }
    match u16::from_le_bytes([h[18], h[19]]) {
        EM_AARCH64 => Some(TargetFormatIsa::ElfAarch64),
        EM_X86_64 => Some(TargetFormatIsa::ElfX86_64),
        _ => None,
    }
}

/// Native ISA of an entry when both its path and its ELF header agree.
fn classify_native_slice(name: &[u8], payload: &[u8]) -> Option<TargetFormatIsa> {
    let abi = native_lib_abi(name)?;
    (elf64_shared_object_isa(payload)? == abi).then_some(abi)
}

/// `classes.dex`, `classes2.dex`, ... at the archive root.
fn is_classes_dex_name(name: &[u8]) -> bool {
    name.strip_prefix(b"classes")
        .and_then(|rest| rest.strip_suffix(b".dex"))
        .is_some_and(|mid| mid.iter().all(u8::is_ascii_digit))
}

/// `true` when the ZIP carries an Android marker: `AndroidManifest.xml`, an APK Signing
/// Block, or a root `classes*.dex` whose payload has DEX magic. Plain ZIPs and IPAs have
/// none of these.
fn is_apk_container(data: &[u8], layout: &ZipLayout, limits: &DexLimits) -> bool {
    if layout.signing_block.is_some()
        || layout
            .records
            .iter()
            .any(|r| r.name(data) == b"AndroidManifest.xml")
    {
        return true;
    }
    let mut remaining = limits.max_total_uncompressed;
    for r in layout
        .records
        .iter()
        .filter(|r| is_classes_dex_name(r.name(data)))
    {
        if remaining == 0 {
            break;
        }
        let entry_cap = limits.max_uncompressed_entry.min(remaining);
        match inflate_record(data, r, entry_cap) {
            Ok(Some((payload, _))) => {
                if dex::is_dex_magic(&payload) {
                    return true;
                }
                remaining = remaining.saturating_sub(payload.len());
            }
            Err(_) => {
                // Over-cap entry exhausts the probe budget instead of multiplying work.
                remaining = remaining.saturating_sub(entry_cap);
            }
            Ok(None) => {}
        }
    }
    false
}

fn not_apk() -> TypedError {
    TypedError::new(ErrorCode::Unsupported, 1)
}

fn sat_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// First 6 bytes of SHA-256 of `name` in the string pool encoding, for comparing AXML
/// element name handles against fixed manifest tag names.
fn pool_hash6(name: &str, utf8: bool) -> [u8; 6] {
    let digest = if utf8 {
        sha256(name.as_bytes())
    } else {
        let utf16: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        sha256(&utf16)
    };
    let mut out = [0u8; 6];
    out.copy_from_slice(&digest[..6]);
    out
}

/// Count manifest elements whose tag name is one of `tags`.
fn count_manifest_elements(manifest: &AxmlReport, tags: &[&str]) -> u32 {
    let wanted: Vec<[u8; 6]> = tags
        .iter()
        .map(|t| pool_hash6(t, manifest.is_utf8_pool))
        .collect();
    let n = manifest
        .elements
        .iter()
        .filter(|e| e.name_handle.is_some_and(|h| wanted.contains(&h.hash6)))
        .count();
    sat_u32(n)
}

const PERMISSION_TAGS: &[&str] = &[
    "uses-permission",
    "uses-permission-sdk-23",
    "uses-permission-sdk-m",
];
const COMPONENT_TAGS: &[&str] = &[
    "activity",
    "activity-alias",
    "service",
    "receiver",
    "provider",
];

/// Closed Zone 2A facts for an APK: counts, bitmasks, canonical handles, and verified
/// native ELF slices. No target text leaves this function (INV-RED-1..7).
///
/// Returns `Unsupported(1)` for a ZIP that is not an APK so `lysed` can route it to
/// `InspectIpa`.
pub fn inspect_apk_facts(
    data: &[u8],
    limits: &DexLimits,
) -> Result<MobileContainerFacts, TypedError> {
    let layout = scan_zip(data, limits)?;
    if !is_apk_container(data, &layout, limits) {
        return Err(not_apk());
    }

    // (entry index, ISA, uncompressed size, SHA-256 of the soname).
    let mut native: Vec<(usize, TargetFormatIsa, u64, Sha256)> = Vec::new();
    let report = parse_layout(data, &layout, limits, |index, name, payload| {
        if native.len() < MAX_SLICES_PER_BINARY
            && let Some(isa) = classify_native_slice(name, payload)
        {
            native.push((
                index,
                isa,
                payload.len() as u64,
                Sha256::digest(entry_basename(name)),
            ));
        }
    })?;

    let primary = native
        .iter()
        .position(|&(_, isa, _, _)| isa == TargetFormatIsa::ElfAarch64)
        .or_else(|| {
            native
                .iter()
                .position(|&(_, isa, _, _)| isa == TargetFormatIsa::ElfX86_64)
        });
    let embedded_slices = native
        .iter()
        .enumerate()
        .map(
            |(pos, &(index, format, uncompressed_size, basename_sha256))| {
                let entry = &report.entries[index];
                EmbeddedSliceMeta {
                    entry_index: sat_u32(index),
                    name_handle: entry.name_handle,
                    format,
                    uncompressed_size,
                    sha256: Sha256::from_bytes(entry.payload_sha256),
                    is_primary: primary == Some(pos),
                    basename_sha256,
                }
            },
        )
        .collect();

    let signing_scheme_mask = report.signing_block.as_ref().map_or(0, |sb| {
        sb.entries.iter().fold(0u32, |mask, e| {
            mask | match e.scheme {
                ApkSigScheme::V2 => signing_scheme::V2,
                ApkSigScheme::V3 => signing_scheme::V3,
                ApkSigScheme::V3_1 => signing_scheme::V3_1,
                ApkSigScheme::SourceStampV1 => signing_scheme::SOURCE_STAMP_V1,
                ApkSigScheme::SourceStampV2 => signing_scheme::SOURCE_STAMP_V2,
                _ => 0,
            }
        })
    });

    let (axml_permission_count, axml_component_count) =
        report.manifest_axml.as_ref().map_or((0, 0), |m| {
            (
                count_manifest_elements(m, PERMISSION_TAGS),
                count_manifest_elements(m, COMPONENT_TAGS),
            )
        });
    let arsc_entry_count = report.resources_arsc.as_ref().map_or(0, |a| {
        sat_u32(a.packages.iter().map(|p| p.key_string_handles.len()).sum())
    });

    // Fact handles in priority order: manifest strings, DEX classes, ARSC package names,
    // then entry names; truncated at the wire cap.
    let manifest_handles = report
        .manifest_axml
        .iter()
        .flat_map(|m| m.string_handles.iter().copied());
    let class_handles = report
        .dex_files
        .iter()
        .flat_map(|d| d.classes.iter().map(|c| c.class_handle));
    let package_handles = report
        .resources_arsc
        .iter()
        .flat_map(|a| a.packages.iter().map(|p| p.name_handle));
    let entry_handles = report.entries.iter().map(|e| e.name_handle);
    let fact_handles = manifest_handles
        .chain(class_handles)
        .chain(package_handles)
        .chain(entry_handles)
        .take(MAX_MOBILE_FACT_HANDLES)
        .collect();

    Ok(MobileContainerFacts {
        kind: ContainerKind::Apk,
        entry_count: sat_u32(report.entries.len()),
        badpack_flags: report.badpack_flags,
        signing_scheme_mask,
        dex_count: sat_u32(report.dex_files.len()),
        dex_class_count: sat_u32(report.dex_files.iter().map(|d| d.classes.len()).sum()),
        dex_method_count: sat_u32(report.dex_files.iter().map(|d| d.methods.len()).sum()),
        axml_permission_count,
        axml_component_count,
        arsc_entry_count,
        info_plist_present: false,
        entitlements_count: 0,
        objc_class_count: 0,
        objc_method_count: 0,
        swift_type_count: 0,
        code_sig_flags: 0,
        fact_handles,
        embedded_slices,
        package_name_sha256: report
            .manifest_axml
            .as_ref()
            .and_then(|m| m.package_name_sha256),
    })
}

/// Bytes of a ZIP entry name after its last `/` (`libdemo.so` for
/// `lib/arm64-v8a/libdemo.so`).
fn entry_basename(name: &[u8]) -> &[u8] {
    name.rsplit(|&b| b == b'/').next().unwrap_or(name)
}

/// Read up to `max_len` bytes of the native ELF slice at Central Directory index
/// `entry_index`, starting at `offset` of its uncompressed bytes. Returns `(chunk, eof)`;
/// an empty chunk always has `eof == true`.
///
/// Only entries named `lib/<abi>/<file>.so` whose payload is a 64-bit little-endian ELF
/// shared object of the matching ISA can be read. Every other entry is refused, so this
/// call can never move manifest, DEX, or resource bytes out of the worker.
pub fn extract_apk_slice_chunk(
    data: &[u8],
    entry_index: u32,
    offset: u64,
    max_len: u32,
    limits: &DexLimits,
) -> Result<(Vec<u8>, bool), TypedError> {
    if max_len == 0 || max_len as usize > MAX_SLICE_CHUNK_BYTES {
        return Err(TypedError::new(ErrorCode::InvalidRequest, 220));
    }
    let layout = scan_zip(data, limits)?;
    if !is_apk_container(data, &layout, limits) {
        return Err(not_apk());
    }
    let rec = usize::try_from(entry_index)
        .ok()
        .and_then(|i| layout.records.get(i))
        .ok_or_else(|| TypedError::new(ErrorCode::NotFound, 221))?;
    let abi = native_lib_abi(rec.name(data))
        .ok_or_else(|| TypedError::new(ErrorCode::InvalidRequest, 222))?;
    let (payload, _) = inflate_record(data, rec, limits.max_uncompressed_entry)?
        .ok_or_else(|| TypedError::new(ErrorCode::NotFound, 223))?;
    if elf64_shared_object_isa(&payload) != Some(abi) {
        return Err(TypedError::new(ErrorCode::InvalidRequest, 224));
    }

    let len = payload.len() as u64;
    if offset >= len {
        return Ok((Vec::new(), true));
    }
    // `offset < len <= usize::MAX`, so both conversions are lossless.
    let start = offset as usize;
    let take = (len - offset).min(u64::from(max_len)) as usize;
    let end = start + take;
    Ok((payload[start..end].to_vec(), end == payload.len()))
}

fn is_apk_dex_entry(name: &[u8]) -> bool {
    name.ends_with(b".dex") && !name.contains(&b'/')
}

#[cfg(test)]
mod hash_fact_tests {
    use lyse_proto::wire::{MAX_FRAME_LEN, WireCodec, WorkerResponse};

    use super::*;
    use crate::axml::{RES_STRING_POOL_TYPE, RES_XML_START_ELEMENT_TYPE, RES_XML_TYPE};

    const PKG: &str = "com.example.demo";
    const NO: u32 = u32::MAX;

    fn string_pool(strings: &[&str], utf8: bool) -> Vec<u8> {
        let mut offsets = Vec::new();
        let mut body = Vec::new();
        for s in strings {
            offsets.push(body.len() as u32);
            if utf8 {
                body.extend_from_slice(&[s.chars().count() as u8, s.len() as u8]);
                body.extend_from_slice(s.as_bytes());
                body.push(0);
            } else {
                let units: Vec<u16> = s.encode_utf16().collect();
                body.extend_from_slice(&(units.len() as u16).to_le_bytes());
                body.extend(units.iter().flat_map(|u| u.to_le_bytes()));
                body.extend_from_slice(&[0, 0]);
            }
        }
        while body.len() % 4 != 0 {
            body.push(0);
        }
        let strings_start = 28 + 4 * strings.len() as u32;
        let mut c = Vec::new();
        c.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
        c.extend_from_slice(&28u16.to_le_bytes());
        c.extend_from_slice(&(strings_start + body.len() as u32).to_le_bytes());
        c.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        c.extend_from_slice(&0u32.to_le_bytes());
        c.extend_from_slice(&(if utf8 { 1u32 << 8 } else { 0 }).to_le_bytes());
        c.extend_from_slice(&strings_start.to_le_bytes());
        c.extend_from_slice(&0u32.to_le_bytes());
        c.extend(offsets.iter().flat_map(|o| o.to_le_bytes()));
        c.extend_from_slice(&body);
        c
    }

    /// One attribute: (ns, name, raw value, typed data type, typed data).
    type Attr = (u32, u32, u32, u8, u32);

    fn start_element(ns: u32, name: u32, attrs: &[Attr]) -> Vec<u8> {
        let size = 16 + 20 + 20 * attrs.len() as u32;
        let mut e = Vec::new();
        e.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
        e.extend_from_slice(&16u16.to_le_bytes());
        e.extend_from_slice(&size.to_le_bytes());
        e.extend_from_slice(&1u32.to_le_bytes()); // line
        e.extend_from_slice(&NO.to_le_bytes()); // comment
        e.extend_from_slice(&ns.to_le_bytes());
        e.extend_from_slice(&name.to_le_bytes());
        e.extend_from_slice(&20u16.to_le_bytes()); // attributeStart
        e.extend_from_slice(&20u16.to_le_bytes()); // attributeSize
        e.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
        e.extend_from_slice(&[0; 6]); // id, class, style indices
        for &(ans, aname, raw, dtype, data) in attrs {
            e.extend_from_slice(&ans.to_le_bytes());
            e.extend_from_slice(&aname.to_le_bytes());
            e.extend_from_slice(&raw.to_le_bytes());
            e.extend_from_slice(&8u16.to_le_bytes());
            e.extend_from_slice(&[0, dtype]);
            e.extend_from_slice(&data.to_le_bytes());
        }
        e
    }

    /// AXML whose pool is `strings` and whose elements are `(ns, name, attrs)` in order.
    fn axml(strings: &[&str], utf8: bool, elements: &[(u32, u32, &[Attr])]) -> Vec<u8> {
        let mut body = string_pool(strings, utf8);
        for &(ns, name, attrs) in elements {
            body.extend(start_element(ns, name, attrs));
        }
        let mut out = Vec::new();
        out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&(8 + body.len() as u32).to_le_bytes());
        out.extend(body);
        out
    }

    /// Pool used by most cases: 0 manifest, 1 package, 2 the package name, 3 an
    /// Android namespace URI, 4 `application`.
    const POOL: &[&str] = &[
        "manifest",
        "package",
        PKG,
        "http://schemas.android.com/apk/res/android",
        "application",
    ];
    const PKG_ATTR: Attr = (NO, 1, 2, 0x03, 2);

    fn package_hash(doc: &[u8]) -> Option<Sha256> {
        crate::axml::parse_axml(doc, &DexLimits::default())
            .unwrap()
            .package_name_sha256
    }

    fn arm64_so() -> Vec<u8> {
        let mut h = vec![0u8; 256];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4..7].copy_from_slice(&[2, 1, 1]);
        h[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        h[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        h
    }

    /// Stored (uncompressed) ZIP of `entries`.
    fn zip(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, payload) in entries {
            let lfh = out.len() as u32;
            let n = name.len() as u16;
            let len = payload.len() as u32;
            out.extend_from_slice(&SIG_LFH.to_le_bytes());
            out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&n.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name);
            out.extend_from_slice(payload);

            cd.extend_from_slice(&SIG_CDH.to_le_bytes());
            cd.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend_from_slice(&len.to_le_bytes());
            cd.extend_from_slice(&len.to_le_bytes());
            cd.extend_from_slice(&n.to_le_bytes());
            cd.extend_from_slice(&[0; 12]);
            cd.extend_from_slice(&lfh.to_le_bytes());
            cd.extend_from_slice(name);
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&SIG_EOCD.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn assert_absent(frame: &[u8], text: &str) {
        let utf8 = text.as_bytes().to_vec();
        let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        for needle in [utf8, utf16] {
            assert!(
                !frame.windows(needle.len()).any(|w| w == needle),
                "{text:?} leaked into the wire frame"
            );
        }
    }

    #[test]
    fn apk_facts_carry_package_and_soname_hashes_without_text() {
        for utf8 in [true, false] {
            let manifest = axml(POOL, utf8, &[(NO, 0, &[PKG_ATTR])]);
            let so = arm64_so();
            let apk = zip(&[
                (b"AndroidManifest.xml", &manifest),
                (b"lib/arm64-v8a/libdemo.so", &so),
            ]);
            let facts = inspect_apk_facts(&apk, &DexLimits::default()).unwrap();
            assert_eq!(
                facts.package_name_sha256,
                Some(Sha256::digest(b"com.example.demo"))
            );
            let [slice] = facts.embedded_slices.as_slice() else {
                panic!("expected one native slice");
            };
            assert_eq!(slice.basename_sha256, Sha256::digest(b"libdemo.so"));
            assert!(slice.is_primary);

            let resp = WorkerResponse::MobileContainerResult(Box::new(facts));
            let frame = resp.encode_frame().unwrap();
            assert_eq!(
                WorkerResponse::decode_frame(&frame, MAX_FRAME_LEN).unwrap(),
                resp
            );
            for text in [
                PKG,
                "libdemo.so",
                "lib/arm64-v8a/libdemo.so",
                "AndroidManifest",
            ] {
                assert_absent(&frame, text);
            }
        }
    }

    #[test]
    fn package_hash_reads_raw_or_typed_string_value() {
        let want = Some(Sha256::digest(PKG.as_bytes()));
        // Raw value absent: the typed string reference carries the name.
        let typed: Attr = (NO, 1, NO, 0x03, 2);
        assert_eq!(package_hash(&axml(POOL, true, &[(NO, 0, &[typed])])), want);
        // `package` after another attribute and with a following child element.
        let other: Attr = (3, 4, NO, 0x10, 7);
        assert_eq!(
            package_hash(&axml(
                POOL,
                false,
                &[(NO, 0, &[other, PKG_ATTR]), (NO, 4, &[])]
            )),
            want
        );
    }

    #[test]
    fn package_hash_is_none_unless_root_manifest_has_a_valid_package() {
        let none = |doc: Vec<u8>| assert_eq!(package_hash(&doc), None);
        // No package attribute.
        none(axml(POOL, true, &[(NO, 0, &[])]));
        // Namespaced `android:package` is not the manifest package.
        none(axml(POOL, true, &[(NO, 0, &[(3, 1, 2, 0x03, 2)])]));
        // Namespaced `<manifest>` tag.
        none(axml(POOL, true, &[(3, 0, &[PKG_ATTR])]));
        // Root is not `<manifest>`; a later `<manifest>` does not count.
        none(axml(POOL, true, &[(NO, 4, &[]), (NO, 0, &[PKG_ATTR])]));
        // Typed value that is not a string reference.
        none(axml(POOL, true, &[(NO, 0, &[(NO, 1, NO, 0x10, 2)])]));
        // Value index past the pool.
        none(axml(POOL, true, &[(NO, 0, &[(NO, 1, 99, 0x03, 99)])]));
        // Names Android rejects.
        for bad in [
            "",
            "demo",
            "com..demo",
            "com.1demo",
            "com.ex-ample",
            "com.exämple",
        ] {
            let pool = ["manifest", "package", bad];
            none(axml(&pool, true, &[(NO, 0, &[PKG_ATTR])]));
            none(axml(&pool, false, &[(NO, 0, &[PKG_ATTR])]));
        }
    }
}
