#![forbid(unsafe_code)]

//! Slice scanner (`WorkerRequest::SliceScan` -> `WorkerResponse::SliceTable`, §3.6, INV-OPEN-3).
//!
//! Recognizes thin ELF (`x86_64`, `aarch64`, `i386`, `arm`, `riscv32`, `riscv64`, `mips*`),
//! Mach-O (`x86_64`, `arm64`, `arm64e`), PE (`x86_64`, `i386`), and Universal Mach-O fat
//! binaries (32-bit and 64-bit).
//! Any unsupported container or architecture returns `ErrorCode::Unsupported`.
//! Any FairPlay-encrypted Mach-O slice (`LC_ENCRYPTION_INFO{,_64}` with `cryptid != 0`),
//! thin or inside a universal binary, fails closed with `ErrorCode::FairplayEncrypted`.
//!
//! ZIP containers (APK/IPA) are not native slices: [`scan_slices`] rejects them with
//! `ErrorCode::Unsupported`, and the worker checks [`is_zip_container`] first to answer
//! `WorkerResponse::ZipContainerDetected` instead.

use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::id::SliceId;
use lyse_proto::wire::{ErrorCode, MAX_SLICES_PER_BINARY, SliceRecord, TypedError, WorkerResponse};
use object::macho::{
    CPU_SUBTYPE_ARM64E, CPU_SUBTYPE_MASK, CPU_TYPE_ARM64, CPU_TYPE_X86_64, FAT_CIGAM, FAT_CIGAM_64,
    FAT_MAGIC, FAT_MAGIC_64, MH_CIGAM, MH_CIGAM_64, MH_MAGIC, MH_MAGIC_64,
};
use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
use object::{Architecture, BinaryFormat, File, Object};

use crate::macho_cleanroom::check_macho_not_fairplay_encrypted;

/// ZIP local file header signature (`PK\x03\x04`).
const ZIP_LOCAL_FILE_HEADER: [u8; 4] = *b"PK\x03\x04";
/// ZIP end-of-central-directory signature (`PK\x05\x06`), at offset 0 only for an empty archive.
const ZIP_EMPTY_EOCD: [u8; 4] = *b"PK\x05\x06";

/// `true` if `bytes` starts with a ZIP local file header or an empty-archive EOCD record.
///
/// Signature check only: `w-native` never parses ZIP structure.
pub fn is_zip_container(bytes: &[u8]) -> bool {
    bytes
        .get(0..4)
        .is_some_and(|sig| sig == ZIP_LOCAL_FILE_HEADER || sig == ZIP_EMPTY_EOCD)
}

/// One discovered slice with its format and ISA classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SliceDetail {
    pub slice_id: SliceId,
    pub offset: u64,
    pub length: u64,
    pub format: TargetFormatIsa,
}

impl SliceDetail {
    pub const fn to_record(self) -> SliceRecord {
        SliceRecord {
            slice_id: self.slice_id,
            offset: self.offset,
            length: self.length,
        }
    }
}

/// Complete slice scan result before converting to wire `WorkerResponse::SliceTable`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceScanResult {
    pub format: TargetFormatIsa,
    pub slices: Vec<SliceDetail>,
}

impl SliceScanResult {
    pub fn into_response(self) -> WorkerResponse {
        WorkerResponse::SliceTable {
            format: self.format,
            slices: self
                .slices
                .into_iter()
                .map(SliceDetail::to_record)
                .collect(),
        }
    }
}

/// Classify a Mach-O `(cputype, cpusubtype)` pair into a Wave 1 [`TargetFormatIsa`].
pub fn classify_macho_cpu(cputype: u32, cpusubtype: u32) -> TargetFormatIsa {
    let subtype_low = cpusubtype & !CPU_SUBTYPE_MASK;
    match cputype {
        x if x == CPU_TYPE_X86_64.0 => TargetFormatIsa::MachoX86_64,
        x if x == CPU_TYPE_ARM64.0 => {
            if subtype_low == CPU_SUBTYPE_ARM64E.0 {
                TargetFormatIsa::MachoArm64e
            } else {
                TargetFormatIsa::MachoArm64
            }
        }
        _ => TargetFormatIsa::Other,
    }
}

fn is_macho_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let m = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let m_le = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    matches!(m, MH_MAGIC | MH_CIGAM | MH_MAGIC_64 | MH_CIGAM_64)
        || matches!(m_le, MH_MAGIC | MH_CIGAM | MH_MAGIC_64 | MH_CIGAM_64)
}

/// Classify a thin binary slice (`ELF`, `Mach-O`, `PE`) into a Wave 1 [`TargetFormatIsa`].
pub fn classify_thin_slice(bytes: &[u8]) -> Result<TargetFormatIsa, TypedError> {
    if bytes.len() < 16 {
        return Err(TypedError::new(ErrorCode::Unsupported, 1));
    }

    // FairPlay gate first, so an encrypted Mach-O of any CPU type reports
    // `E_FAIRPLAY_ENCRYPTED` rather than a generic classification error. No-op for non-Mach-O.
    check_macho_not_fairplay_encrypted(bytes)?;

    // Fast path for Mach-O 64-bit so we reliably distinguish `arm64` vs `arm64e`.
    let magic_le = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let magic_be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if magic_le == MH_MAGIC_64 || magic_be == MH_MAGIC_64 {
        let (cputype, cpusubtype) = if magic_le == MH_MAGIC_64 {
            (
                u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
                u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            )
        } else {
            (
                u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
                u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            )
        };
        let fmt = classify_macho_cpu(cputype, cpusubtype);
        if fmt == TargetFormatIsa::Other {
            return Err(TypedError::new(ErrorCode::Unsupported, u64::from(cputype)));
        }
        // Validate structural parse via `object` as well.
        File::parse(bytes).map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 1))?;
        return Ok(fmt);
    }

    let parsed = File::parse(bytes).map_err(|_| TypedError::new(ErrorCode::Unsupported, 2))?;
    classify_parsed(
        parsed.format(),
        parsed.architecture(),
        parsed.is_little_endian(),
    )
    .ok_or_else(|| TypedError::new(ErrorCode::Unsupported, 3))
}

/// Classify a parsed `(format, architecture, byte order)` triple.
///
/// ELF `EM_386` maps to [`TargetFormatIsa::ElfX86`], `EM_ARM` (little-endian only: the AArch32
/// decoders read little-endian instruction words) to [`TargetFormatIsa::ElfArm32`], `EM_RISCV`
/// to [`TargetFormatIsa::ElfRiscv32`] or [`TargetFormatIsa::ElfRiscv64`] by `EI_CLASS`, and
/// `EM_MIPS` of either width and byte order to [`TargetFormatIsa::ElfMips`]. PE
/// `IMAGE_FILE_MACHINE_I386` maps to [`TargetFormatIsa::PeX86`].
pub fn classify_parsed(
    format: BinaryFormat,
    arch: Architecture,
    little_endian: bool,
) -> Option<TargetFormatIsa> {
    Some(match (format, arch) {
        (BinaryFormat::Elf, Architecture::X86_64) => TargetFormatIsa::ElfX86_64,
        (BinaryFormat::Elf, Architecture::Aarch64) => TargetFormatIsa::ElfAarch64,
        (BinaryFormat::Elf, Architecture::I386) => TargetFormatIsa::ElfX86,
        (BinaryFormat::Elf, Architecture::Arm) if little_endian => TargetFormatIsa::ElfArm32,
        (BinaryFormat::Elf, Architecture::Riscv64) => TargetFormatIsa::ElfRiscv64,
        (BinaryFormat::Elf, Architecture::Riscv32) => TargetFormatIsa::ElfRiscv32,
        (
            BinaryFormat::Elf,
            Architecture::Mips | Architecture::Mips64 | Architecture::Mips64_N32,
        ) => TargetFormatIsa::ElfMips,
        (BinaryFormat::Pe, Architecture::X86_64) => TargetFormatIsa::PeX86_64,
        (BinaryFormat::Pe, Architecture::I386) => TargetFormatIsa::PeX86,
        (BinaryFormat::MachO, Architecture::X86_64) => TargetFormatIsa::MachoX86_64,
        (BinaryFormat::MachO, Architecture::Aarch64) => TargetFormatIsa::MachoArm64,
        _ => return None,
    })
}

fn scan_fat_arches<A: FatArch>(bytes: &[u8], arches: &[A]) -> Result<SliceScanResult, TypedError> {
    if arches.is_empty() {
        return Err(TypedError::new(ErrorCode::Unsupported, 10));
    }
    if arches.len() > MAX_SLICES_PER_BINARY {
        return Err(TypedError::new(
            ErrorCode::SizeLimitExceeded,
            arches.len() as u64,
        ));
    }

    let file_len = bytes.len() as u64;
    let mut slices = Vec::with_capacity(arches.len());
    let mut primary_format: Option<TargetFormatIsa> = None;

    for arch in arches {
        let offset: u64 = arch.offset().into();
        let length: u64 = arch.size().into();
        let end = offset
            .checked_add(length)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 2))?;
        if end > file_len || length < 16 {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 3));
        }
        let slice_bytes = &bytes[offset as usize..end as usize];
        if !is_macho_magic(slice_bytes) {
            // Guards against Java `.class` files (0xCAFEBABE) or non-Mach-O payloads.
            return Err(TypedError::new(ErrorCode::Unsupported, 11));
        }
        // Every slice must be unencrypted, including ones we would not analyze.
        check_macho_not_fairplay_encrypted(slice_bytes)?;
        let cputype = arch.cputype().0;
        let cpusubtype = arch.cpusubtype().0;
        let fmt = classify_macho_cpu(cputype, cpusubtype);
        if fmt != TargetFormatIsa::Other && primary_format.is_none() {
            primary_format = Some(fmt);
        }
        slices.push(SliceDetail {
            slice_id: SliceId::MachO {
                cputype,
                cpusubtype,
            },
            offset,
            length,
            format: fmt,
        });
    }

    let format = primary_format.ok_or_else(|| TypedError::new(ErrorCode::Unsupported, 12))?;
    Ok(SliceScanResult { format, slices })
}

/// Scan raw sample bytes and return the typed slice table (INV-OPEN-3).
pub fn scan_slices(bytes: &[u8]) -> Result<SliceScanResult, TypedError> {
    if bytes.len() < 8 {
        return Err(TypedError::new(ErrorCode::Unsupported, 0));
    }

    let magic_be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);

    // 32-bit Universal Mach-O fat binary (`FAT_MAGIC` / `FAT_CIGAM`).
    if magic_be == FAT_MAGIC || magic_be == FAT_CIGAM {
        // Distinguish Java `.class` files (`0xCAFEBABE`, minor u16, major u16 >= 45).
        // In a 32-bit fat header, bytes 4..8 are big-endian `nfat_arch`.
        let nfat = if magic_be == FAT_MAGIC {
            u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
        } else {
            u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
        };
        if nfat == 0 || nfat as usize > MAX_SLICES_PER_BINARY {
            return Err(TypedError::new(ErrorCode::Unsupported, 13));
        }
        let fat = MachOFatFile32::parse(bytes)
            .map_err(|_| TypedError::new(ErrorCode::Unsupported, 14))?;
        return scan_fat_arches(bytes, fat.arches());
    }

    // 64-bit Universal Mach-O fat binary (`FAT_MAGIC_64` / `FAT_CIGAM_64`).
    if magic_be == FAT_MAGIC_64 || magic_be == FAT_CIGAM_64 {
        let fat = MachOFatFile64::parse(bytes)
            .map_err(|_| TypedError::new(ErrorCode::Unsupported, 15))?;
        return scan_fat_arches(bytes, fat.arches());
    }

    // Thin binary (`ELF`, `Mach-O`, `PE`).
    let format = classify_thin_slice(bytes)?;
    Ok(SliceScanResult {
        format,
        slices: vec![SliceDetail {
            slice_id: SliceId::Thin,
            offset: 0,
            length: bytes.len() as u64,
            format,
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_java_class_and_wasm_and_garbage() {
        // Java 21 `.class` header: 0xCAFEBABE, minor=0, major=65 (0x0041)
        let java_class = [
            0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x41, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let err = scan_slices(&java_class).unwrap_err();
        assert_eq!(err.code, ErrorCode::Unsupported);

        // WASM module header
        let wasm = b"\0asm\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        assert_eq!(scan_slices(wasm).unwrap_err().code, ErrorCode::Unsupported);

        // ZIP / APK header
        let zip = b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        assert_eq!(scan_slices(zip).unwrap_err().code, ErrorCode::Unsupported);
    }

    #[test]
    fn classifies_32_bit_and_v3_elf_and_pe_machines() {
        use BinaryFormat::{Elf, MachO, Pe};
        let cases = [
            (Elf, Architecture::I386, true, Some(TargetFormatIsa::ElfX86)),
            (
                Elf,
                Architecture::Arm,
                true,
                Some(TargetFormatIsa::ElfArm32),
            ),
            (Elf, Architecture::Arm, false, None),
            (
                Elf,
                Architecture::Riscv64,
                true,
                Some(TargetFormatIsa::ElfRiscv64),
            ),
            (
                Elf,
                Architecture::Riscv32,
                true,
                Some(TargetFormatIsa::ElfRiscv32),
            ),
            (
                Elf,
                Architecture::Mips,
                false,
                Some(TargetFormatIsa::ElfMips),
            ),
            (
                Elf,
                Architecture::Mips,
                true,
                Some(TargetFormatIsa::ElfMips),
            ),
            (
                Elf,
                Architecture::Mips64,
                false,
                Some(TargetFormatIsa::ElfMips),
            ),
            (
                Elf,
                Architecture::Mips64_N32,
                true,
                Some(TargetFormatIsa::ElfMips),
            ),
            (Pe, Architecture::I386, true, Some(TargetFormatIsa::PeX86)),
            (
                Pe,
                Architecture::X86_64,
                true,
                Some(TargetFormatIsa::PeX86_64),
            ),
            (Elf, Architecture::PowerPc64, false, None),
            (MachO, Architecture::I386, true, None),
        ];
        for (format, arch, le, want) in cases {
            assert_eq!(
                classify_parsed(format, arch, le),
                want,
                "{format:?} {arch:?} le={le}"
            );
        }
    }

    #[test]
    fn detects_zip_signatures_only_at_offset_zero() {
        assert!(is_zip_container(b"PK\x03\x04\x14\x00"));
        let mut empty_zip = [0u8; 22];
        empty_zip[..4].copy_from_slice(b"PK\x05\x06");
        assert!(is_zip_container(&empty_zip));

        assert!(!is_zip_container(b""));
        assert!(!is_zip_container(b"PK\x03"));
        assert!(!is_zip_container(b"PK\x01\x02"));
        assert!(!is_zip_container(b"\0PK\x03\x04"));
        assert!(!is_zip_container(&0xfeed_facfu32.to_le_bytes()));
    }

    #[test]
    fn classifies_arm64_and_arm64e_correctly() {
        assert_eq!(
            classify_macho_cpu(CPU_TYPE_ARM64.0, 0),
            TargetFormatIsa::MachoArm64
        );
        assert_eq!(
            classify_macho_cpu(CPU_TYPE_ARM64.0, 2),
            TargetFormatIsa::MachoArm64e
        );
        // With CPU_SUBTYPE_PTRAUTH_ABI flag in upper byte
        assert_eq!(
            classify_macho_cpu(CPU_TYPE_ARM64.0, 0x8000_0002),
            TargetFormatIsa::MachoArm64e
        );
        assert_eq!(
            classify_macho_cpu(CPU_TYPE_X86_64.0, 3),
            TargetFormatIsa::MachoX86_64
        );
    }
}
