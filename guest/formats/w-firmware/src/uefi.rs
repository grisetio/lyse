#![forbid(unsafe_code)]

//! Pure-Rust UEFI Capsule (`EFI_CAPSULE_HEADER`), Firmware Volume (`_FVH`),
//! FFS file (`EFI_FFS_FILE_HEADER`), and Common Section parser.

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::sha256;
use lyse_proto::wire::{ErrorCode, TypedError};

use crate::FirmwareLimits;

const FVH_SIGNATURE: &[u8; 4] = b"_FVH";
const FFS_ATTRIB_LARGE_FILE: u8 = 0x01;

/// Known UEFI FMP Capsule GUID (`6dcbd5ed-e82d-4c44-bda1-7194199ad92a`).
pub const GUID_UEFI_FMP_CAPSULE: [u8; 16] = [
    0xed, 0xd5, 0xcb, 0x6d, 0x2d, 0xe8, 0x44, 0x4c, 0xbd, 0xa1, 0x71, 0x94, 0x19, 0x9a, 0xd9, 0x2a,
];

/// Known EFI Capsule GUID (`3b6686bd-0d76-4030-b70e-b5519e2fc5a0`).
pub const GUID_EFI_CAPSULE: [u8; 16] = [
    0xbd, 0x86, 0x66, 0x3b, 0x76, 0x0d, 0x30, 0x40, 0xb7, 0x0e, 0xb5, 0x51, 0x9e, 0x2f, 0xc5, 0xa0,
];

/// FFSv2 filesystem GUID (`8c8ce578-8a3d-4f1c-9935-896185c32dd3`).
pub const GUID_FFS2: [u8; 16] = [
    0x78, 0xe5, 0x8c, 0x8c, 0x3d, 0x8a, 0x1c, 0x4f, 0x99, 0x35, 0x89, 0x61, 0x85, 0xc3, 0x2d, 0xd3,
];

/// FFSv3 filesystem GUID (`5473c07a-3dcb-4dca-bd6f-1e9689e7349a`).
pub const GUID_FFS3: [u8; 16] = [
    0x7a, 0xc0, 0x73, 0x54, 0xcb, 0x3d, 0xca, 0x4d, 0xbd, 0x6f, 0x1e, 0x96, 0x89, 0xe7, 0x34, 0x9a,
];

/// UEFI FFS file types (PI Spec Vol. 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FfsFileType {
    Raw,
    Freeform,
    SecurityCore,
    PeiCore,
    DxeCore,
    Peim,
    Driver,
    CombinedPeimDriver,
    Application,
    Mm,
    FirmwareVolumeImage,
    CombinedMmDxe,
    MmCore,
    Pad,
    Unknown(u8),
}

impl FfsFileType {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0x01 => Self::Raw,
            0x02 => Self::Freeform,
            0x03 => Self::SecurityCore,
            0x04 => Self::PeiCore,
            0x05 => Self::DxeCore,
            0x06 => Self::Peim,
            0x07 => Self::Driver,
            0x08 => Self::CombinedPeimDriver,
            0x09 => Self::Application,
            0x0A => Self::Mm,
            0x0B => Self::FirmwareVolumeImage,
            0x0C => Self::CombinedMmDxe,
            0x0D => Self::MmCore,
            0xF0 => Self::Pad,
            other => Self::Unknown(other),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Freeform => "freeform",
            Self::SecurityCore => "security_core",
            Self::PeiCore => "pei_core",
            Self::DxeCore => "dxe_core",
            Self::Peim => "peim",
            Self::Driver => "driver",
            Self::CombinedPeimDriver => "combined_peim_driver",
            Self::Application => "application",
            Self::Mm => "mm",
            Self::FirmwareVolumeImage => "fv_image",
            Self::CombinedMmDxe => "combined_mm_dxe",
            Self::MmCore => "mm_core",
            Self::Pad => "pad",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// UEFI FFS section types (PI Spec Vol. 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FfsSectionType {
    Compression,
    GuidDefined,
    Pe32,
    Pic,
    Te,
    DxeDepex,
    Version,
    UserInterface,
    FirmwareVolumeImage,
    Raw,
    PeiDepex,
    MmDepex,
    Unknown(u8),
}

impl FfsSectionType {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0x01 => Self::Compression,
            0x02 => Self::GuidDefined,
            0x10 => Self::Pe32,
            0x11 => Self::Pic,
            0x12 => Self::Te,
            0x13 => Self::DxeDepex,
            0x14 => Self::Version,
            0x15 => Self::UserInterface,
            0x17 => Self::FirmwareVolumeImage,
            0x19 => Self::Raw,
            0x1B => Self::PeiDepex,
            0x1C => Self::MmDepex,
            other => Self::Unknown(other),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compression => "compression",
            Self::GuidDefined => "guid_defined",
            Self::Pe32 => "pe32",
            Self::Pic => "pic",
            Self::Te => "te",
            Self::DxeDepex => "dxe_depex",
            Self::Version => "version",
            Self::UserInterface => "user_interface",
            Self::FirmwareVolumeImage => "fv_image",
            Self::Raw => "raw",
            Self::PeiDepex => "pei_depex",
            Self::MmDepex => "mm_depex",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// Parsed UEFI Capsule header fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UefiCapsuleFact {
    pub file_off: u64,
    pub guid: [u8; 16],
    pub header_size: u32,
    pub flags: u32,
    pub image_size: u32,
}

/// Parsed UEFI FFS section fact (`USER_INTERFACE` / `VERSION` text strictly redacted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfsSectionFact {
    pub file_off: u64,
    pub section_type: FfsSectionType,
    pub size: u32,
    pub payload_sha256: [u8; 32],
    pub redacted_text_handle: Option<Handle>,
    pub nested_volume: Option<Box<FirmwareVolumeFact>>,
}

/// Parsed UEFI FFS file fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfsFileFact {
    pub file_off: u64,
    pub guid: [u8; 16],
    pub file_type: FfsFileType,
    pub attributes: u8,
    pub state: u8,
    pub size: u64,
    pub payload_sha256: [u8; 32],
    pub sections: Vec<FfsSectionFact>,
}

/// Parsed UEFI Firmware Volume (`_FVH`) fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareVolumeFact {
    pub file_off: u64,
    pub fs_guid: [u8; 16],
    pub fv_length: u64,
    pub header_length: u16,
    pub attributes: u32,
    pub revision: u8,
    pub checksum_valid: bool,
    pub files: Vec<FfsFileFact>,
}

/// Closed UEFI image report (capsules + top-level firmware volumes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UefiImageReport {
    pub capsules: Vec<UefiCapsuleFact>,
    pub volumes: Vec<FirmwareVolumeFact>,
}

/// Format a mixed-endian EFI GUID into canonical lowercase RFC-4122 hex.
pub fn format_guid(g: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let d2 = u16::from_le_bytes([g[4], g[5]]);
    let d3 = u16::from_le_bytes([g[6], g[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    )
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

fn is_known_capsule_header(data: &[u8], off: usize) -> Option<UefiCapsuleFact> {
    if off + 28 > data.len() {
        return None;
    }
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&data[off..off + 16]);
    if guid != GUID_UEFI_FMP_CAPSULE && guid != GUID_EFI_CAPSULE {
        return None;
    }
    let header_size = u32_le(data, off + 16)?;
    let flags = u32_le(data, off + 20)?;
    let image_size = u32_le(data, off + 24)?;
    if header_size < 28 || image_size < header_size {
        return None;
    }
    Some(UefiCapsuleFact {
        file_off: off as u64,
        guid,
        header_size,
        flags,
        image_size,
    })
}

/// Returns true if `data` starts with a known UEFI Capsule GUID or contains a `_FVH` volume header.
pub fn looks_like_uefi(data: &[u8]) -> bool {
    if is_known_capsule_header(data, 0).is_some() {
        return true;
    }
    find_next_fvh(data, 0).is_some()
}

fn find_next_fvh(data: &[u8], start: usize) -> Option<usize> {
    // `_FVH` sits at offset +0x28 inside EFI_FIRMWARE_VOLUME_HEADER (min 56 bytes).
    let mut pos = (start + 7) & !7;
    while pos + 56 <= data.len() {
        if data.get(pos + 0x28..pos + 0x2c) == Some(FVH_SIGNATURE.as_slice()) {
            return Some(pos);
        }
        pos += 8;
    }
    None
}

fn verify_fvh_checksum(header: &[u8]) -> bool {
    if header.len() < 56 || !header.len().is_multiple_of(2) {
        return false;
    }
    let mut sum = 0u16;
    for chunk in header.as_chunks::<2>().0 {
        sum = sum.wrapping_add(u16::from_le_bytes(*chunk));
    }
    sum == 0
}

/// Parse a UEFI firmware image or capsule into strictly redacted volume/FFS/section facts.
pub fn parse_uefi_image(
    data: &[u8],
    limits: &FirmwareLimits,
) -> Result<UefiImageReport, TypedError> {
    let mut capsules = Vec::new();
    let mut scan_start = 0usize;
    if let Some(cap) = is_known_capsule_header(data, 0) {
        scan_start = cap.header_size as usize;
        capsules.push(cap);
    }

    let mut volumes = Vec::new();
    let mut file_counter = 0usize;
    let mut cur = scan_start;
    while let Some(fv_off) = find_next_fvh(data, cur) {
        let fv = parse_firmware_volume(data, fv_off, 0, limits, &mut file_counter)?;
        let advance = usize::try_from(fv.fv_length).unwrap_or(56).max(56);
        volumes.push(fv);
        cur = fv_off.saturating_add(advance);
        if volumes.len() >= limits.max_files {
            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 940));
        }
    }

    if capsules.is_empty() && volumes.is_empty() {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 941));
    }

    Ok(UefiImageReport { capsules, volumes })
}

fn parse_firmware_volume(
    data: &[u8],
    fv_off: usize,
    depth: usize,
    limits: &FirmwareLimits,
    file_counter: &mut usize,
) -> Result<FirmwareVolumeFact, TypedError> {
    if depth > limits.max_depth {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 942));
    }
    if fv_off + 56 > data.len()
        || data.get(fv_off + 0x28..fv_off + 0x2c) != Some(FVH_SIGNATURE.as_slice())
    {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 943));
    }
    let mut fs_guid = [0u8; 16];
    fs_guid.copy_from_slice(&data[fv_off + 0x10..fv_off + 0x20]);
    let fv_length = u64_le(data, fv_off + 0x20).unwrap_or(0);
    let attributes = u32_le(data, fv_off + 0x2c).unwrap_or(0);
    let header_length = u16_le(data, fv_off + 0x30).unwrap_or(0);
    let ext_header_offset = u16_le(data, fv_off + 0x34).unwrap_or(0);
    let revision = data[fv_off + 0x37];

    let hdr_len = usize::from(header_length);
    if hdr_len < 56 || fv_off.saturating_add(hdr_len) > data.len() {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 944));
    }
    let checksum_valid = verify_fvh_checksum(&data[fv_off..fv_off + hdr_len]);

    let fv_end = fv_off
        .saturating_add(usize::try_from(fv_length).unwrap_or(data.len()))
        .min(data.len());
    let mut ffs_rel = hdr_len;
    if ext_header_offset != 0 {
        let ext_pos = fv_off + usize::from(ext_header_offset);
        if let Some(ext_sz) = u32_le(data, ext_pos + 16) {
            ffs_rel = usize::from(ext_header_offset).saturating_add(ext_sz as usize);
        }
    }
    ffs_rel = (ffs_rel + 7) & !7;
    let mut ffs_pos = fv_off.saturating_add(ffs_rel);

    let mut files = Vec::new();
    while ffs_pos + 24 <= fv_end {
        // Erased flash region (0xFF or 0x00) marks end of active FFS entries.
        let slice = &data[ffs_pos..ffs_pos + 24];
        if slice.iter().all(|&b| b == 0xff) || slice.iter().all(|&b| b == 0x00) {
            break;
        }
        if *file_counter >= limits.max_files {
            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 945));
        }

        let mut guid = [0u8; 16];
        guid.copy_from_slice(&data[ffs_pos..ffs_pos + 16]);
        let file_type = FfsFileType::from_u8(data[ffs_pos + 18]);
        let attrs = data[ffs_pos + 19];
        let size24 = u32::from(data[ffs_pos + 20])
            | (u32::from(data[ffs_pos + 21]) << 8)
            | (u32::from(data[ffs_pos + 22]) << 16);
        let state = data[ffs_pos + 23];

        let (hdr_sz, total_sz) = if (attrs & FFS_ATTRIB_LARGE_FILE) != 0 && ffs_pos + 32 <= fv_end {
            let ext_sz = u64_le(data, ffs_pos + 24).unwrap_or(0);
            (32usize, ext_sz)
        } else {
            (24usize, u64::from(size24))
        };

        if total_sz < hdr_sz as u64 {
            break;
        }
        let total_usize = usize::try_from(total_sz).unwrap_or(usize::MAX);
        if total_usize > limits.max_member_bytes {
            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 946));
        }
        let file_end = match ffs_pos.checked_add(total_usize) {
            Some(e) if e <= fv_end => e,
            _ => break,
        };
        let payload_start = ffs_pos + hdr_sz;
        let payload = &data[payload_start..file_end];
        let payload_sha256 = sha256(payload);

        let sections = match file_type {
            FfsFileType::Raw | FfsFileType::Pad => Vec::new(),
            _ => parse_ffs_sections(
                data,
                payload_start,
                file_end,
                depth,
                limits,
                file_counter,
            )?,
        };

        *file_counter += 1;
        files.push(FfsFileFact {
            file_off: ffs_pos as u64,
            guid,
            file_type,
            attributes: attrs,
            state,
            size: total_sz,
            payload_sha256,
            sections,
        });

        let rel_end = file_end.saturating_sub(fv_off);
        ffs_pos = fv_off.saturating_add((rel_end + 7) & !7);
    }

    Ok(FirmwareVolumeFact {
        file_off: fv_off as u64,
        fs_guid,
        fv_length,
        header_length,
        attributes,
        revision,
        checksum_valid,
        files,
    })
}

fn parse_ffs_sections(
    data: &[u8],
    start: usize,
    end: usize,
    depth: usize,
    limits: &FirmwareLimits,
    file_counter: &mut usize,
) -> Result<Vec<FfsSectionFact>, TypedError> {
    let mut sections = Vec::new();
    let mut pos = start;

    while pos + 4 <= end {
        let size24 = u32::from(data[pos])
            | (u32::from(data[pos + 1]) << 8)
            | (u32::from(data[pos + 2]) << 16);
        let sec_type = FfsSectionType::from_u8(data[pos + 3]);

        let (hdr_sz, sec_sz) = if size24 == 0x00ff_ffff && pos + 8 <= end {
            (8usize, u32_le(data, pos + 4).unwrap_or(0) as usize)
        } else {
            (4usize, size24 as usize)
        };
        if sec_sz < hdr_sz {
            break;
        }
        let sec_end = match pos.checked_add(sec_sz) {
            Some(e) if e <= end => e,
            _ => break,
        };
        let payload_off = pos + hdr_sz;
        let payload = &data[payload_off..sec_end];
        let payload_sha256 = sha256(payload);

        let redacted_text_handle = match sec_type {
            FfsSectionType::UserInterface => {
                // UTF-16LE driver name — strictly redacted to Handle!
                let trimmed = trim_utf16_nul(payload);
                Some(Handle::from_raw_bytes(
                    HandleKind::Str,
                    HandleLoc::FileOff(payload_off as u64),
                    &payload[..trimmed],
                ))
            }
            FfsSectionType::Version if payload.len() >= 2 => {
                // BuildNumber (u16) followed by UTF-16LE version string
                let ver_bytes = &payload[2..];
                let trimmed = trim_utf16_nul(ver_bytes);
                Some(Handle::from_raw_bytes(
                    HandleKind::Str,
                    HandleLoc::FileOff((payload_off + 2) as u64),
                    &ver_bytes[..trimmed],
                ))
            }
            _ => None,
        };

        let nested_volume = if sec_type == FfsSectionType::FirmwareVolumeImage
            && payload.len() >= 56
            && payload.get(0x28..0x2c) == Some(FVH_SIGNATURE.as_slice())
        {
            Some(Box::new(parse_firmware_volume(
                data,
                payload_off,
                depth + 1,
                limits,
                file_counter,
            )?))
        } else {
            None
        };

        sections.push(FfsSectionFact {
            file_off: pos as u64,
            section_type: sec_type,
            size: sec_sz as u32,
            payload_sha256,
            redacted_text_handle,
            nested_volume,
        });

        // Sections are 4-byte aligned relative to the start of the FFS file body.
        let rel_end = sec_end - start;
        pos = start + ((rel_end + 3) & !3);
    }

    Ok(sections)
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
