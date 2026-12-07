#![forbid(unsafe_code)]

//! `w-firmware`: Wave 2 firmware container analyzer covering pure-Rust
//! SquashFS (`hsqs`/`sqsh`), UEFI Firmware Volumes (`_FVH` / FFS / sections /
//! capsules), strict size/file-count quotas, path-traversal prevention, and an
//! optional out-of-process `sidecars/unblob` hook (`INV-LIC-6`).
//!
//! All target-derived member names, symlink targets, and UEFI UI/version
//! strings are emitted strictly as canonical [`lyse_proto::handle::Handle`]
//! values (`str@fo:0x<off>#<hash12>`) (INV-RED-1..7).

pub mod path_guard;
pub mod squashfs;
pub mod uefi;
pub mod unblob;

use lyse_proto::hash::sha256;
use lyse_proto::wire::{ErrorCode, TypedError};

/// Strict quotas enforced across SquashFS, UEFI, and optional unblob extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareLimits {
    pub max_files: usize,
    pub max_member_bytes: usize,
    pub max_total_bytes: usize,
    pub max_depth: usize,
}

impl Default for FirmwareLimits {
    fn default() -> Self {
        Self {
            max_files: 16_384,
            max_member_bytes: 64 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_depth: 8,
        }
    }
}

/// Closed firmware analysis report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirmwareReport {
    SquashFs(squashfs::SquashFsReport),
    Uefi(uefi::UefiImageReport),
}

/// Detect SquashFS or UEFI Firmware Volume / Capsule and parse into a redacted report.
pub fn analyze_bytes(data: &[u8], limits: &FirmwareLimits) -> Result<FirmwareReport, TypedError> {
    if data.len() < 4 {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 1));
    }
    if squashfs::is_squashfs_magic(data) {
        return Ok(FirmwareReport::SquashFs(squashfs::parse_squashfs(
            data, limits,
        )?));
    }
    if uefi::looks_like_uefi(data) {
        return Ok(FirmwareReport::Uefi(uefi::parse_uefi_image(data, limits)?));
    }
    Err(TypedError::new(ErrorCode::Unsupported, 100))
}

/// Format a closed tab-separated firmware report containing strictly enums,
/// numbers, GUIDs, hex SHA-256 hashes, and canonical handles.
pub fn format_closed_report(report: &FirmwareReport, sample_bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut out = String::new();
    let sample_hash = lyse_proto::hash::hex_encode(&sha256(sample_bytes));
    match report {
        FirmwareReport::SquashFs(sq) => {
            let _ = writeln!(
                out,
                "format=squashfs\tsample_sha256={sample_hash}\tver={}.{}\tcomp={}\tblock_size={}\tinodes={}\tmembers={}",
                sq.superblock.version_major,
                sq.superblock.version_minor,
                sq.superblock.compression.as_str(),
                sq.superblock.block_size,
                sq.superblock.inode_count,
                sq.members.len(),
            );
            for m in &sq.members {
                let _ = writeln!(
                    out,
                    "sqfs_member\tkind={}\tpath={}\tsize={}\tsha256={}",
                    m.kind.as_str(),
                    m.path_handle,
                    m.size,
                    lyse_proto::hash::hex_encode(&m.sha256),
                );
            }
        }
        FirmwareReport::Uefi(u) => {
            let _ = writeln!(
                out,
                "format=uefi\tsample_sha256={sample_hash}\tcapsules={}\tvolumes={}",
                u.capsules.len(),
                u.volumes.len(),
            );
            for cap in &u.capsules {
                let _ = writeln!(
                    out,
                    "uefi_capsule\tguid={}\thdr_size={}\timg_size={}\tflags=0x{:x}",
                    uefi::format_guid(&cap.guid),
                    cap.header_size,
                    cap.image_size,
                    cap.flags,
                );
            }
            for fv in &u.volumes {
                let _ = writeln!(
                    out,
                    "uefi_fv\toff=0x{:x}\tlen={}\tfs_guid={}\tfiles={}\tchecksum_ok={}",
                    fv.file_off,
                    fv.fv_length,
                    uefi::format_guid(&fv.fs_guid),
                    fv.files.len(),
                    fv.checksum_valid,
                );
                for f in &fv.files {
                    let _ = writeln!(
                        out,
                        "uefi_ffs\tguid={}\ttype={}\tsize={}\tsections={}\tsha256={}",
                        uefi::format_guid(&f.guid),
                        f.file_type.as_str(),
                        f.size,
                        f.sections.len(),
                        lyse_proto::hash::hex_encode(&f.payload_sha256),
                    );
                    for s in &f.sections {
                        let _ = writeln!(
                            out,
                            "uefi_sec\ttype={}\tsize={}\tsha256={}\ttext={}",
                            s.section_type.as_str(),
                            s.size,
                            lyse_proto::hash::hex_encode(&s.payload_sha256),
                            s.redacted_text_handle
                                .map_or_else(|| "-".to_string(), |h| h.to_string()),
                        );
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
