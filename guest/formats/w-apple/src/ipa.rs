#![forbid(unsafe_code)]

//! Clean-room `.ipa` reader for the Zone 2A wire mode.
//!
//! An `.ipa` is a ZIP archive holding one `Payload/<App>.app/` bundle. This
//! module reads the archive strictly (EOCD, ZIP64 EOCD, central directory,
//! local headers, Store and Deflate), inspects every Mach-O in the bundle, and
//! returns closed [`MobileContainerFacts`] plus bounded chunks of native
//! Mach-O entries.
//!
//! FairPlay is never circumvented. If any Mach-O image in the bundle carries
//! `LC_ENCRYPTION_INFO{,_64}` with a nonzero `cryptid`, inspection and
//! extraction fail with [`ErrorCode::FairplayEncrypted`].
//!
//! Entry names, `Info.plist` contents, bundle IDs, ObjC and Swift names, and
//! entitlements are compared or hashed inside the worker only. Facts carry
//! counts, bitmasks, SHA-256 digests, and canonical handles (INV-RED-1..7).

use std::collections::HashSet;
use std::io::Read;

use flate2::read::DeflateDecoder;
use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::id::{BinarySha256, Sha256};
use lyse_proto::wire::{
    ContainerKind, EmbeddedSliceMeta, ErrorCode, MAX_MOBILE_FACT_HANDLES, MAX_SLICE_CHUNK_BYTES,
    MAX_SLICES_PER_BINARY, MobileContainerFacts, TypedError, WorkerRequest, WorkerResponse,
};

use crate::entitlements::{self, EntValue, Key, PlistFacts};
use crate::{macho, plist_parse};

/// Cap on central directory entries.
pub const MAX_IPA_ENTRIES: usize = 16_384;
/// Cap on the uncompressed size of one entry.
pub const MAX_IPA_ENTRY_BYTES: u64 = 128 * 1024 * 1024;
/// Cap on bytes inflated while inspecting one archive.
pub const MAX_IPA_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Cap on the uncompressed `Info.plist`.
pub const MAX_INFO_PLIST_BYTES: u64 = 8 * 1024 * 1024;

const SIG_LFH: u32 = 0x0403_4b50;
const SIG_CDH: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_ZIP64_LOCATOR: u32 = 0x0706_4b50;
const SIG_ZIP64_EOCD: u32 = 0x0606_4b50;
const EOCD_LEN: usize = 22;
const MAX_COMMENT: usize = 0xffff;
/// General-purpose flag bits for traditional encryption, strong encryption,
/// and a masked central directory.
const GP_ENCRYPTED: u16 = 1 | (1 << 6) | (1 << 13);
const METHOD_STORE: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const CPU_SUBTYPE_MASK: u32 = 0x00ff_ffff;
const CPU_SUBTYPE_ARM64E: u32 = 2;

/// Numeric `detail` values of the errors returned here.
pub mod detail {
    /// `Unsupported`: the sample is not a ZIP archive.
    pub const NOT_ZIP: u64 = 1;
    /// `Unsupported`: a ZIP archive with no `Payload/<App>.app/` bundle.
    pub const NOT_IPA: u64 = 2;
    /// `Unsupported`: more than one `Payload/<App>.app/` bundle.
    pub const MULTIPLE_APPS: u64 = 3;
    /// `Unsupported`: a bundle entry uses ZIP encryption.
    pub const ZIP_ENCRYPTED: u64 = 4;
    /// `Unsupported`: a bundle entry uses a method other than Store or Deflate.
    pub const METHOD: u64 = 5;
    /// `Unsupported`: a multi-disk archive.
    pub const MULTI_DISK: u64 = 6;
    /// `ValidationFailed`: malformed end of central directory record.
    pub const EOCD: u64 = 10;
    /// `ValidationFailed`: malformed ZIP64 record, locator, or extra field.
    pub const ZIP64: u64 = 11;
    /// `ValidationFailed`: malformed central directory.
    pub const CENTRAL_DIRECTORY: u64 = 12;
    /// `ValidationFailed`: a local header that is missing or disagrees with
    /// the central directory.
    pub const LOCAL_HEADER: u64 = 13;
    /// `ValidationFailed`: two entries share file bytes.
    pub const OVERLAP: u64 = 14;
    /// `ValidationFailed`: two entries have the same name.
    pub const DUPLICATE_NAME: u64 = 15;
    /// `ValidationFailed`: corrupt Deflate stream.
    pub const INFLATE: u64 = 16;
    /// `ValidationFailed`: the data length differs from the declared size.
    pub const SIZE_MISMATCH: u64 = 17;
    /// `ValidationFailed`: CRC-32 mismatch.
    pub const CRC: u64 = 18;
    /// `SizeLimitExceeded`: more than `MAX_IPA_ENTRIES` entries.
    pub const ENTRIES: u64 = 20;
    /// `SizeLimitExceeded`: an entry over `MAX_IPA_ENTRY_BYTES`.
    pub const ENTRY_BYTES: u64 = 21;
    /// `SizeLimitExceeded`: inflated bytes over `MAX_IPA_TOTAL_BYTES`.
    pub const TOTAL_BYTES: u64 = 22;
    /// `NotFound`: no entry at `entry_index`.
    pub const NO_ENTRY: u64 = 30;
    /// `NotFound`: the entry is not a native Mach-O inside the app bundle.
    pub const NOT_NATIVE_SLICE: u64 = 31;
    /// `InvalidRequest`: `max_len` outside `1..=MAX_SLICE_CHUNK_BYTES`.
    pub const CHUNK_LEN: u64 = 40;
    /// `SampleHashMismatch`: the sample size differs from `file_size`.
    pub const SAMPLE_SIZE: u64 = 50;
    /// `SampleHashMismatch`: the sample SHA-256 differs from `binary_sha256`.
    pub const SAMPLE_DIGEST: u64 = 51;
    /// `Unsupported`: a request this worker does not serve.
    pub const REQUEST: u64 = 2;
}

/// Bits of [`MobileContainerFacts::badpack_flags`] for an `.ipa`.
pub mod anomaly {
    /// An entry name with `..`, a leading `/`, `\`, or NUL was ignored.
    pub const UNSAFE_NAME: u32 = 1 << 0;
    /// More native Mach-O entries than `MAX_SLICES_PER_BINARY`; the primary
    /// executable and the first others in directory order were kept.
    pub const SLICES_TRUNCATED: u32 = 1 << 1;
    /// More distinct handles than `MAX_MOBILE_FACT_HANDLES`.
    pub const HANDLES_TRUNCATED: u32 = 1 << 2;
    /// An entry with Mach-O magic did not parse; it is neither reported nor
    /// extractable.
    pub const MACHO_MALFORMED: u32 = 1 << 3;
    /// A Mach-O with no arm64, arm64e, or x86_64 image; not reported.
    pub const MACHO_UNSUPPORTED_CPU: u32 = 1 << 4;
    /// `Info.plist` is present but did not parse or is over the size cap.
    pub const INFO_PLIST_UNREADABLE: u32 = 1 << 5;
    /// `CFBundleExecutable` is missing, not a string, or not a plain file name.
    pub const NO_BUNDLE_EXECUTABLE: u32 = 1 << 6;
    /// The main executable named by the bundle is not a native Mach-O entry.
    pub const NO_PRIMARY: u32 = 1 << 7;
}

/// Bits of [`MobileContainerFacts::code_sig_flags`], ORed over every Mach-O
/// image in the bundle.
pub mod code_sig {
    /// Some image has `LC_CODE_SIGNATURE`.
    pub const SIGNED: u32 = 1 << 0;
    /// Some image has no `LC_CODE_SIGNATURE`.
    pub const UNSIGNED_IMAGE: u32 = 1 << 1;
    /// A `CS_SuperBlob` failed to parse.
    pub const SIGNATURE_ERROR: u32 = 1 << 2;
    /// A CodeDirectory was found.
    pub const CODE_DIRECTORY: u32 = 1 << 3;
    /// An XML entitlements blob was found.
    pub const XML_ENTITLEMENTS: u32 = 1 << 4;
    /// A DER entitlements blob was found.
    pub const DER_ENTITLEMENTS: u32 = 1 << 5;
    /// A CMS signature blob was found.
    pub const CMS: u32 = 1 << 6;
    /// An entitlements blob failed to parse.
    pub const ENTITLEMENTS_ERROR: u32 = 1 << 7;
    /// Some image has an encryption command with `cryptid == 0`.
    pub const ENCRYPTION_INFO_CLEAR: u32 = 1 << 8;
}

const fn err(code: ErrorCode, d: u64) -> TypedError {
    TypedError::new(code, d)
}

const fn invalid(d: u64) -> TypedError {
    err(ErrorCode::ValidationFailed, d)
}

// ------------------------------------------------------------------ CRC-32

const CRC_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

/// CRC-32 (IEEE 802.3), as stored in ZIP headers.
pub fn crc32(b: &[u8]) -> u32 {
    let mut c = !0u32;
    for &x in b {
        c = CRC_TABLE[((c ^ u32::from(x)) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

// --------------------------------------------------------------- ZIP reader

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_le_bytes(a))
}

fn to_usize(v: u64, d: u64) -> Result<usize, TypedError> {
    usize::try_from(v).map_err(|_| invalid(d))
}

/// One central directory entry with its validated local data range.
#[derive(Debug, Clone)]
struct Entry<'a> {
    cdh_off: u64,
    name: &'a [u8],
    flags: u16,
    method: u16,
    crc32: u32,
    comp_size: u64,
    uncomp_size: u64,
    /// Start of the compressed bytes, after the local header.
    data_off: usize,
}

impl Entry<'_> {
    fn is_dir(&self) -> bool {
        self.name.ends_with(b"/")
    }
}

struct Archive<'a> {
    data: &'a [u8],
    entries: Vec<Entry<'a>>,
}

/// Offset of the end of central directory record. The comment must end the
/// file exactly, so trailing bytes cannot smuggle a second directory.
fn find_eocd(data: &[u8]) -> Option<usize> {
    let last = data.len().checked_sub(EOCD_LEN)?;
    let first = last.saturating_sub(MAX_COMMENT);
    (first..=last).rev().find(|&p| {
        u32_at(data, p) == Some(SIG_EOCD)
            && u16_at(data, p + 20).is_some_and(|n| p + EOCD_LEN + usize::from(n) == data.len())
    })
}

/// Apply the ZIP64 extended-information extra field to the fields that hold
/// their sentinel value in the central directory header.
fn zip64_extra(
    extra: &[u8],
    uncomp: &mut u64,
    comp: &mut u64,
    lfh: &mut u64,
) -> Result<(), TypedError> {
    let need = [*uncomp, *comp, *lfh].contains(&0xffff_ffff);
    let mut p = 0usize;
    while p + 4 <= extra.len() {
        let id = u16_at(extra, p).ok_or(invalid(detail::ZIP64))?;
        let len = usize::from(u16_at(extra, p + 2).ok_or(invalid(detail::ZIP64))?);
        let body = extra
            .get(p + 4..p + 4 + len)
            .ok_or(invalid(detail::ZIP64))?;
        if id == 0x0001 {
            let mut q = 0usize;
            for v in [uncomp, comp, lfh] {
                if *v == 0xffff_ffff {
                    *v = u64_at(body, q).ok_or(invalid(detail::ZIP64))?;
                    q += 8;
                }
            }
            return Ok(());
        }
        p += 4 + len;
    }
    if need {
        return Err(invalid(detail::ZIP64));
    }
    Ok(())
}

impl<'a> Archive<'a> {
    /// Parse the central directory and validate every local header.
    fn parse(data: &'a [u8]) -> Result<Self, TypedError> {
        let eocd = find_eocd(data).ok_or(err(ErrorCode::Unsupported, detail::NOT_ZIP))?;
        let rd16 = |o| u16_at(data, o).ok_or(invalid(detail::EOCD));
        let rd32 = |o| u32_at(data, o).ok_or(invalid(detail::EOCD));
        let mut disk = u32::from(rd16(eocd + 4)?);
        let mut cd_disk = u32::from(rd16(eocd + 6)?);
        let mut n_disk = u64::from(rd16(eocd + 8)?);
        let mut n_total = u64::from(rd16(eocd + 10)?);
        let mut cd_size = u64::from(rd32(eocd + 12)?);
        let mut cd_off = u64::from(rd32(eocd + 16)?);
        let sentinel = n_total == 0xffff
            || n_disk == 0xffff
            || cd_size == 0xffff_ffff
            || cd_off == 0xffff_ffff;
        // The central directory must end before the record that describes it.
        let mut cd_limit = eocd;
        if eocd >= 20 && u32_at(data, eocd - 20) == Some(SIG_ZIP64_LOCATOR) {
            let loc = eocd - 20;
            let z64 = u64_at(data, loc + 8).ok_or(invalid(detail::ZIP64))?;
            let disks = u32_at(data, loc + 16).ok_or(invalid(detail::ZIP64))?;
            if disks > 1 || u32_at(data, loc + 4) != Some(0) {
                return Err(err(ErrorCode::Unsupported, detail::MULTI_DISK));
            }
            let z = to_usize(z64, detail::ZIP64)?;
            if z.checked_add(56).is_none_or(|e| e > loc) || u32_at(data, z) != Some(SIG_ZIP64_EOCD)
            {
                return Err(invalid(detail::ZIP64));
            }
            let rd = |o: usize| u64_at(data, z + o).ok_or(invalid(detail::ZIP64));
            let rec_size = rd(4)?;
            if rec_size < 44
                || (z as u64 + 12)
                    .checked_add(rec_size)
                    .is_none_or(|e| e > loc as u64)
            {
                return Err(invalid(detail::ZIP64));
            }
            disk = u32_at(data, z + 16).ok_or(invalid(detail::ZIP64))?;
            cd_disk = u32_at(data, z + 20).ok_or(invalid(detail::ZIP64))?;
            n_disk = rd(24)?;
            n_total = rd(32)?;
            cd_size = rd(40)?;
            cd_off = rd(48)?;
            cd_limit = z;
        } else if sentinel {
            return Err(invalid(detail::ZIP64));
        }
        if disk != 0 || cd_disk != 0 || n_disk != n_total {
            return Err(err(ErrorCode::Unsupported, detail::MULTI_DISK));
        }
        if n_total > MAX_IPA_ENTRIES as u64 {
            return Err(err(ErrorCode::SizeLimitExceeded, detail::ENTRIES));
        }
        let cd_start = to_usize(cd_off, detail::CENTRAL_DIRECTORY)?;
        let cd_end = cd_start
            .checked_add(to_usize(cd_size, detail::CENTRAL_DIRECTORY)?)
            .filter(|&e| e <= cd_limit)
            .ok_or(invalid(detail::CENTRAL_DIRECTORY))?;

        let cd = |o: usize| u32_at(data, o).ok_or(invalid(detail::CENTRAL_DIRECTORY));
        let cd16 = |o: usize| u16_at(data, o).ok_or(invalid(detail::CENTRAL_DIRECTORY));
        let mut entries = Vec::with_capacity(n_total as usize);
        let mut names = HashSet::new();
        let mut ranges = Vec::with_capacity(n_total as usize);
        let mut p = cd_start;
        for _ in 0..n_total {
            if p.checked_add(46).is_none_or(|e| e > cd_end) || cd(p)? != SIG_CDH {
                return Err(invalid(detail::CENTRAL_DIRECTORY));
            }
            let flags = cd16(p + 8)?;
            let method = cd16(p + 10)?;
            let crc = cd(p + 16)?;
            let mut comp = u64::from(cd(p + 20)?);
            let mut uncomp = u64::from(cd(p + 24)?);
            let name_len = usize::from(cd16(p + 28)?);
            let extra_len = usize::from(cd16(p + 30)?);
            let comment_len = usize::from(cd16(p + 32)?);
            let start_disk = cd16(p + 34)?;
            let mut lfh = u64::from(cd(p + 42)?);
            let name_end = p + 46 + name_len;
            let next = name_end + extra_len + comment_len;
            if next > cd_end {
                return Err(invalid(detail::CENTRAL_DIRECTORY));
            }
            if start_disk != 0 && start_disk != 0xffff {
                return Err(err(ErrorCode::Unsupported, detail::MULTI_DISK));
            }
            let name = &data[p + 46..name_end];
            zip64_extra(
                &data[name_end..name_end + extra_len],
                &mut uncomp,
                &mut comp,
                &mut lfh,
            )?;
            if !names.insert(name) {
                return Err(invalid(detail::DUPLICATE_NAME));
            }

            // The local header must agree with the central directory, and its
            // data must end before the central directory starts.
            let l = to_usize(lfh, detail::LOCAL_HEADER)?;
            let lh = |o: usize| u16_at(data, l + o).ok_or(invalid(detail::LOCAL_HEADER));
            if l.checked_add(30).is_none_or(|e| e > cd_start) || u32_at(data, l) != Some(SIG_LFH) {
                return Err(invalid(detail::LOCAL_HEADER));
            }
            let l_flags = lh(6)?;
            let l_method = lh(8)?;
            let l_name_len = usize::from(lh(26)?);
            let l_extra_len = usize::from(lh(28)?);
            let l_name = data
                .get(l + 30..l + 30 + l_name_len)
                .ok_or(invalid(detail::LOCAL_HEADER))?;
            if l_method != method || l_name != name || (l_flags ^ flags) & GP_ENCRYPTED != 0 {
                return Err(invalid(detail::LOCAL_HEADER));
            }
            let data_off = l + 30 + l_name_len + l_extra_len;
            let data_end = data_off
                .checked_add(to_usize(comp, detail::LOCAL_HEADER)?)
                .filter(|&e| e <= cd_start)
                .ok_or(invalid(detail::LOCAL_HEADER))?;
            ranges.push((l, data_end));
            entries.push(Entry {
                cdh_off: p as u64,
                name,
                flags,
                method,
                crc32: crc,
                comp_size: comp,
                uncomp_size: uncomp,
                data_off,
            });
            p = next;
        }
        if p != cd_end {
            return Err(invalid(detail::CENTRAL_DIRECTORY));
        }
        // Overlapping entries are how ZIP bombs multiply output; no real
        // archive needs them.
        ranges.sort_unstable();
        if ranges.windows(2).any(|w| w[1].0 < w[0].1) {
            return Err(invalid(detail::OVERLAP));
        }
        Ok(Self { data, entries })
    }

    fn compressed(&self, e: &Entry<'_>) -> &'a [u8] {
        // Bounds were checked in `parse`.
        &self.data[e.data_off..e.data_off + e.comp_size as usize]
    }

    fn check_readable(e: &Entry<'_>) -> Result<(), TypedError> {
        if e.flags & GP_ENCRYPTED != 0 {
            return Err(err(ErrorCode::Unsupported, detail::ZIP_ENCRYPTED));
        }
        if e.method != METHOD_STORE && e.method != METHOD_DEFLATE {
            return Err(err(ErrorCode::Unsupported, detail::METHOD));
        }
        Ok(())
    }

    /// Up to `n` leading uncompressed bytes of `e`.
    fn peek(&self, e: &Entry<'_>, n: usize) -> Result<Vec<u8>, TypedError> {
        Self::check_readable(e)?;
        let c = self.compressed(e);
        if e.method == METHOD_STORE {
            return Ok(c[..c.len().min(n)].to_vec());
        }
        let mut out = Vec::with_capacity(n);
        DeflateDecoder::new(c)
            .take(n as u64)
            .read_to_end(&mut out)
            .map_err(|_| invalid(detail::INFLATE))?;
        Ok(out)
    }

    /// The whole uncompressed entry, with its size and CRC-32 checked.
    /// `budget` is the number of inflated bytes still allowed.
    fn read(&self, e: &Entry<'_>, budget: u64) -> Result<Vec<u8>, TypedError> {
        Self::check_readable(e)?;
        if e.uncomp_size > MAX_IPA_ENTRY_BYTES {
            return Err(err(ErrorCode::SizeLimitExceeded, detail::ENTRY_BYTES));
        }
        if e.uncomp_size > budget {
            return Err(err(ErrorCode::SizeLimitExceeded, detail::TOTAL_BYTES));
        }
        let c = self.compressed(e);
        let out = if e.method == METHOD_STORE {
            if e.comp_size != e.uncomp_size {
                return Err(invalid(detail::SIZE_MISMATCH));
            }
            c.to_vec()
        } else {
            // Never trust the declared size for the allocation.
            let mut out = Vec::with_capacity(e.uncomp_size.min(1 << 20) as usize);
            DeflateDecoder::new(c)
                .take(e.uncomp_size + 1)
                .read_to_end(&mut out)
                .map_err(|_| invalid(detail::INFLATE))?;
            if out.len() as u64 != e.uncomp_size {
                return Err(invalid(detail::SIZE_MISMATCH));
            }
            out
        };
        if crc32(&out) != e.crc32 {
            return Err(invalid(detail::CRC));
        }
        Ok(out)
    }

    /// The single `Payload/<App>.app/` prefix among safe file entries.
    fn app_root(&self) -> Result<&'a [u8], TypedError> {
        let mut root: Option<&'a [u8]> = None;
        for e in &self.entries {
            if !safe_name(e.name) {
                continue;
            }
            if let Some(r) = app_root_of(e.name) {
                match root {
                    None => root = Some(r),
                    Some(prev) if prev != r => {
                        return Err(err(ErrorCode::Unsupported, detail::MULTIPLE_APPS));
                    }
                    Some(_) => {}
                }
            }
        }
        root.ok_or(err(ErrorCode::Unsupported, detail::NOT_IPA))
    }
}

/// `false` for names with a `..` component, a leading `/`, `\`, or NUL.
fn safe_name(name: &[u8]) -> bool {
    !name.is_empty()
        && !name.starts_with(b"/")
        && !name.contains(&b'\\')
        && !name.contains(&0)
        && !name.split(|&c| c == b'/').any(|c| c == b"..")
}

/// `Payload/<X>.app/` when `name` lies inside such a bundle (with a
/// non-empty `<X>`).
fn app_root_of(name: &[u8]) -> Option<&[u8]> {
    let rest = name.strip_prefix(b"Payload/")?;
    let slash = rest.iter().position(|&c| c == b'/')?;
    let dir = &rest[..slash];
    (dir.len() > 4 && dir.ends_with(b".app")).then(|| &name[..8 + slash + 1])
}

/// A file entry (not a directory) inside the bundle at `root`, with a safe
/// name.
/// Bytes of a ZIP entry name after its last `/` (`Kit` for
/// `Payload/Demo.app/Frameworks/Kit.framework/Kit`).
fn entry_basename(name: &[u8]) -> &[u8] {
    name.rsplit(|&b| b == b'/').next().unwrap_or(name)
}

fn in_bundle(e: &Entry<'_>, root: &[u8]) -> bool {
    !e.is_dir() && e.name.len() > root.len() && e.name.starts_with(root) && safe_name(e.name)
}

// --------------------------------------------------------------- Mach-O side

fn has_macho_magic(head: &[u8]) -> bool {
    let Some(s) = head.get(..4) else { return false };
    let be = u32::from_be_bytes([s[0], s[1], s[2], s[3]]);
    let le = be.swap_bytes();
    [macho::FAT_MAGIC, macho::FAT_MAGIC_64].contains(&be)
        || [macho::MH_MAGIC, macho::MH_MAGIC_64].contains(&le)
        || [macho::MH_MAGIC, macho::MH_MAGIC_64].contains(&be)
}

/// Native row of one image, if it is one this worker reports.
fn image_format(img: &macho::Image<'_>) -> Option<TargetFormatIsa> {
    match img.cputype {
        CPU_TYPE_ARM64 if img.cpusubtype & CPU_SUBTYPE_MASK == CPU_SUBTYPE_ARM64E => {
            Some(TargetFormatIsa::MachoArm64e)
        }
        CPU_TYPE_ARM64 => Some(TargetFormatIsa::MachoArm64),
        CPU_TYPE_X86_64 => Some(TargetFormatIsa::MachoX86_64),
        _ => None,
    }
}

/// What an entry's bytes are, from the Mach-O point of view.
enum MachoKind {
    NotMachO,
    Malformed,
    UnsupportedCpu,
    Native(TargetFormatIsa),
}

/// Classify `bytes`. Fails with `FairplayEncrypted` when any image carries a
/// nonzero `cryptid`. A fat file takes the row of its first native image.
fn classify(bytes: &[u8]) -> Result<MachoKind, TypedError> {
    if !has_macho_magic(bytes) {
        return Ok(MachoKind::NotMachO);
    }
    let imgs = match macho::images(bytes) {
        Ok(i) => i,
        // A 0xcafebabe Java class file is not a fat binary.
        Err(macho::MachoError::NotMachO) => return Ok(MachoKind::NotMachO),
        Err(_) => return Ok(MachoKind::Malformed),
    };
    if let Some(e) = imgs
        .iter()
        .filter_map(|i| i.encryption_info)
        .find(macho::EncryptionInfo::is_encrypted)
    {
        return Err(err(ErrorCode::FairplayEncrypted, u64::from(e.cryptid)));
    }
    Ok(imgs
        .iter()
        .find_map(image_format)
        .map_or(MachoKind::UnsupportedCpu, MachoKind::Native))
}

// ---------------------------------------------------------------- facts

/// Distinct handles in first-seen order, capped at `MAX_MOBILE_FACT_HANDLES`.
#[derive(Default)]
struct Handles {
    seen: HashSet<Handle>,
    list: Vec<Handle>,
    truncated: bool,
}

impl Handles {
    fn add(&mut self, h: Handle) {
        if self.seen.contains(&h) {
            return;
        }
        if self.list.len() >= MAX_MOBILE_FACT_HANDLES {
            self.truncated = true;
            return;
        }
        self.seen.insert(h);
        self.list.push(h);
    }

    fn add_opt(&mut self, h: Option<Handle>) {
        if let Some(h) = h {
            self.add(h);
        }
    }

    fn add_plist(&mut self, f: &PlistFacts) {
        for e in &f.entries {
            if let Key::Other(h) = e.key {
                self.add(h);
            }
            match &e.value {
                EntValue::Str(h) => self.add(*h),
                EntValue::Array { strings, .. } => strings.iter().for_each(|&h| self.add(h)),
                _ => {}
            }
        }
    }
}

/// Counts for one Mach-O entry: the largest value over its images, since
/// the images of a fat file are builds of the same program.
#[derive(Default)]
struct EntryCounts {
    objc_classes: u32,
    objc_methods: u32,
    swift_types: u32,
    entitlements: u32,
    sig_flags: u32,
}

fn sat(v: usize) -> u32 {
    u32::try_from(v).unwrap_or(u32::MAX)
}

fn plist_count(f: &Option<Result<PlistFacts, u64>>, flags: &mut u32, bit: u32) -> u32 {
    match f {
        Some(Ok(p)) => {
            *flags |= bit;
            u32::try_from(p.entry_count).unwrap_or(u32::MAX)
        }
        Some(Err(_)) => {
            *flags |= code_sig::ENTITLEMENTS_ERROR;
            0
        }
        None => 0,
    }
}

/// Collect counts and handles from one Mach-O entry.
fn entry_facts(bytes: &[u8], handles: &mut Handles) -> EntryCounts {
    let mut c = EntryCounts::default();
    // `classify` already rejected any nonzero `cryptid`.
    if macho::images(bytes).is_ok_and(|v| v.iter().any(|i| i.encryption_info.is_some())) {
        c.sig_flags |= code_sig::ENCRYPTION_INFO_CLEAR;
    }
    let report = crate::analyze(bytes);
    for img in &report.images {
        if let Some(o) = &img.objc {
            c.objc_classes = c.objc_classes.max(sat(o.classes.len()));
            let methods = o.classes.iter().fold(0u32, |a, k| {
                a.saturating_add(k.method_count)
                    .saturating_add(k.class_method_count)
            });
            c.objc_methods = c.objc_methods.max(methods);
            for k in &o.classes {
                handles.add_opt(k.name);
                for m in &k.methods {
                    handles.add_opt(m.name);
                }
            }
            o.selref_names.iter().for_each(|&h| handles.add(h));
            o.methnames.iter().for_each(|&h| handles.add(h));
        }
        if let Some(s) = &img.swift {
            c.swift_types = c.swift_types.max(sat(s.types.len()));
            for t in &s.types {
                handles.add_opt(t.name);
                handles.add_opt(t.module);
                t.field_names.iter().for_each(|&h| handles.add(h));
            }
            for k in &s.conformances {
                handles.add_opt(k.protocol);
            }
            s.reflstr.iter().for_each(|&h| handles.add(h));
        }
        match &img.signature {
            None => c.sig_flags |= code_sig::UNSIGNED_IMAGE,
            Some(Err(_)) => c.sig_flags |= code_sig::SIGNED | code_sig::SIGNATURE_ERROR,
            Some(Ok(sig)) => {
                c.sig_flags |= code_sig::SIGNED;
                if !sig.code_directories.is_empty() {
                    c.sig_flags |= code_sig::CODE_DIRECTORY;
                }
                if sig.cms_bytes.is_some() {
                    c.sig_flags |= code_sig::CMS;
                }
                for cd in &sig.code_directories {
                    handles.add_opt(cd.ident);
                    handles.add_opt(cd.team);
                }
                let xml = plist_count(
                    &sig.entitlements,
                    &mut c.sig_flags,
                    code_sig::XML_ENTITLEMENTS,
                );
                let der = plist_count(
                    &sig.der_entitlements,
                    &mut c.sig_flags,
                    code_sig::DER_ENTITLEMENTS,
                );
                c.entitlements = c.entitlements.max(xml.max(der));
                for f in [&sig.entitlements, &sig.der_entitlements]
                    .into_iter()
                    .flatten()
                    .flatten()
                {
                    handles.add_plist(f);
                }
            }
        }
    }
    c
}

/// `CFBundleExecutable` from a parsed `Info.plist`, when it is a plain file
/// name. The value stays inside the worker.
fn bundle_executable(doc: &[u8], v: &plist_parse::Value) -> Option<Vec<u8>> {
    let plist_parse::Value::Dict(items) = v else {
        return None;
    };
    items.iter().find_map(|(k, val)| {
        if plist_parse::decode(doc, *k) != b"CFBundleExecutable" {
            return None;
        }
        let plist_parse::Value::Str(s) = val else {
            return None;
        };
        let name = plist_parse::decode(doc, *s);
        (!name.is_empty()
            && name != b"."
            && name != b".."
            && !name.contains(&b'/')
            && !name.contains(&b'\\')
            && !name.contains(&0))
        .then_some(name)
    })
}

/// Inspect an `.ipa` and return closed container facts.
///
/// Fails with `FairplayEncrypted` (detail `cryptid`) if any Mach-O image in
/// the bundle is FairPlay-encrypted, and with `Unsupported`
/// ([`detail::NOT_IPA`]) for a ZIP that is not an `.ipa`.
pub fn inspect_ipa_facts(data: &[u8]) -> Result<MobileContainerFacts, TypedError> {
    let ar = Archive::parse(data)?;
    let root = ar.app_root()?;
    let mut flags = 0u32;
    if ar.entries.iter().any(|e| !safe_name(e.name)) {
        flags |= anomaly::UNSAFE_NAME;
    }
    let mut budget = MAX_IPA_TOTAL_BYTES;
    let mut handles = Handles::default();

    let plist_name = [root, b"Info.plist"].concat();
    let plist = ar.entries.iter().find(|e| e.name == plist_name.as_slice());
    let mut executable = None;
    if let Some(e) = plist {
        if e.uncomp_size > MAX_INFO_PLIST_BYTES {
            flags |= anomaly::INFO_PLIST_UNREADABLE;
        } else {
            let doc = ar.read(e, budget)?;
            budget -= doc.len() as u64;
            match plist_parse::parse(&doc) {
                Ok((fmt, v)) => {
                    executable = bundle_executable(&doc, &v);
                    handles.add_plist(&entitlements::facts(&doc, 0, fmt.as_str(), &v));
                }
                Err(_) => flags |= anomaly::INFO_PLIST_UNREADABLE,
            }
        }
    }
    let executable = executable.unwrap_or_else(|| {
        flags |= anomaly::NO_BUNDLE_EXECUTABLE;
        // `Payload/<X>.app/` -> `<X>`, the default executable name.
        root[8..root.len() - 5].to_vec()
    });
    let primary_name = [root, executable.as_slice()].concat();

    let mut facts = MobileContainerFacts {
        kind: ContainerKind::Ipa,
        entry_count: sat(ar.entries.len()),
        badpack_flags: 0,
        signing_scheme_mask: 0,
        dex_count: 0,
        dex_class_count: 0,
        dex_method_count: 0,
        axml_permission_count: 0,
        axml_component_count: 0,
        arsc_entry_count: 0,
        info_plist_present: plist.is_some(),
        entitlements_count: 0,
        objc_class_count: 0,
        objc_method_count: 0,
        swift_type_count: 0,
        code_sig_flags: 0,
        fact_handles: Vec::new(),
        embedded_slices: Vec::new(),
        package_name_sha256: None,
    };
    let mut slices = Vec::new();
    let mut any_macho = false;
    for (i, e) in ar.entries.iter().enumerate() {
        if !in_bundle(e, root) || e.name == plist_name.as_slice() {
            continue;
        }
        if !has_macho_magic(&ar.peek(e, 4)?) {
            continue;
        }
        let bytes = ar.read(e, budget)?;
        budget -= bytes.len() as u64;
        let format = match classify(&bytes)? {
            MachoKind::NotMachO => continue,
            MachoKind::Malformed => {
                flags |= anomaly::MACHO_MALFORMED;
                continue;
            }
            MachoKind::UnsupportedCpu => {
                flags |= anomaly::MACHO_UNSUPPORTED_CPU;
                None
            }
            MachoKind::Native(f) => Some(f),
        };
        any_macho = true;
        let c = entry_facts(&bytes, &mut handles);
        facts.objc_class_count = facts.objc_class_count.saturating_add(c.objc_classes);
        facts.objc_method_count = facts.objc_method_count.saturating_add(c.objc_methods);
        facts.swift_type_count = facts.swift_type_count.saturating_add(c.swift_types);
        facts.entitlements_count = facts.entitlements_count.saturating_add(c.entitlements);
        facts.code_sig_flags |= c.sig_flags;
        if let Some(format) = format {
            slices.push(EmbeddedSliceMeta {
                entry_index: i as u32,
                name_handle: Handle::from_raw_bytes(
                    HandleKind::Str,
                    HandleLoc::FileOff(e.cdh_off),
                    e.name,
                ),
                format,
                uncompressed_size: bytes.len() as u64,
                sha256: Sha256::digest(&bytes),
                is_primary: e.name == primary_name.as_slice(),
                basename_sha256: Sha256::digest(entry_basename(e.name)),
            });
        }
    }
    if plist.is_none() && !any_macho {
        return Err(err(ErrorCode::Unsupported, detail::NOT_IPA));
    }
    if !slices.iter().any(|s| s.is_primary) {
        flags |= anomaly::NO_PRIMARY;
    }
    if slices.len() > MAX_SLICES_PER_BINARY {
        flags |= anomaly::SLICES_TRUNCATED;
        // Keep the primary executable, then the others in directory order.
        let mut room = MAX_SLICES_PER_BINARY - usize::from(slices.iter().any(|s| s.is_primary));
        slices.retain(|s| {
            let keep = s.is_primary || room > 0;
            if !s.is_primary && keep {
                room -= 1;
            }
            keep
        });
    }
    if handles.truncated {
        flags |= anomaly::HANDLES_TRUNCATED;
    }
    facts.badpack_flags = flags;
    facts.fact_handles = handles.list;
    facts.embedded_slices = slices;
    Ok(facts)
}

/// Read up to `max_len` bytes of native Mach-O entry `entry_index` from
/// `offset`. Returns the chunk and whether it reaches the end of the entry;
/// an empty chunk always reports end of entry.
///
/// The entry must be a non-encrypted arm64, arm64e, or x86_64 Mach-O inside
/// the `Payload/<App>.app/` bundle; an encrypted one fails with
/// `FairplayEncrypted`.
pub fn extract_ipa_slice_chunk(
    data: &[u8],
    entry_index: u32,
    offset: u64,
    max_len: u32,
) -> Result<(Vec<u8>, bool), TypedError> {
    if max_len == 0 || max_len as usize > MAX_SLICE_CHUNK_BYTES {
        return Err(err(ErrorCode::InvalidRequest, detail::CHUNK_LEN));
    }
    let ar = Archive::parse(data)?;
    let root = ar.app_root()?;
    let e = ar
        .entries
        .get(entry_index as usize)
        .ok_or(err(ErrorCode::NotFound, detail::NO_ENTRY))?;
    let not_native = err(ErrorCode::NotFound, detail::NOT_NATIVE_SLICE);
    if !in_bundle(e, root) || !has_macho_magic(&ar.peek(e, 4)?) {
        return Err(not_native);
    }
    let bytes = ar.read(e, MAX_IPA_ENTRY_BYTES)?;
    let MachoKind::Native(_) = classify(&bytes)? else {
        return Err(not_native);
    };
    let start = usize::try_from(offset).map_or(bytes.len(), |o| o.min(bytes.len()));
    let end = start + (bytes.len() - start).min(max_len as usize);
    Ok((bytes[start..end].to_vec(), end == bytes.len()))
}

/// Answer one Zone 2A worker request about the `.ipa` sample `sample`.
pub fn handle_request(req: &WorkerRequest, sample: &[u8]) -> WorkerResponse {
    let res = match req {
        WorkerRequest::InspectIpa {
            binary_sha256,
            file_size,
        } => {
            if sample.len() as u64 != *file_size {
                Err(err(ErrorCode::SampleHashMismatch, detail::SAMPLE_SIZE))
            } else if BinarySha256::digest(sample) != *binary_sha256 {
                Err(err(ErrorCode::SampleHashMismatch, detail::SAMPLE_DIGEST))
            } else {
                inspect_ipa_facts(sample)
                    .map(|f| WorkerResponse::MobileContainerResult(Box::new(f)))
            }
        }
        WorkerRequest::ExtractContainerSlice {
            kind: ContainerKind::Ipa,
            entry_index,
            offset,
            max_len,
        } => extract_ipa_slice_chunk(sample, *entry_index, *offset, *max_len)
            .map(|(bytes, eof)| WorkerResponse::SliceChunk { bytes, eof }),
        _ => Err(err(ErrorCode::Unsupported, detail::REQUEST)),
    };
    res.unwrap_or_else(WorkerResponse::Error)
}

/// `true` for requests answered by [`handle_request`], which read the sample.
pub const fn serves(req: &WorkerRequest) -> bool {
    matches!(
        req,
        WorkerRequest::InspectIpa { .. }
            | WorkerRequest::ExtractContainerSlice {
                kind: ContainerKind::Ipa,
                ..
            }
    )
}

/// Synthetic `.ipa` builders for tests and the wire subprocess test.
#[doc(hidden)]
pub mod fixture {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::DeflateEncoder;

    use super::crc32;
    use crate::entitlements::{CODEDIRECTORY_MAGIC, ENTITLEMENTS_MAGIC};
    use crate::fixture::{code_directory, superblob};
    use crate::macho::testutil::{append_code_signature, encryption_command, push_load_command};

    /// One archive member: name, uncompressed bytes, and whether to deflate.
    pub type Member<'a> = (&'a [u8], &'a [u8], bool);

    fn put16(o: &mut Vec<u8>, v: u16) {
        o.extend_from_slice(&v.to_le_bytes());
    }

    fn put32(o: &mut Vec<u8>, v: u32) {
        o.extend_from_slice(&v.to_le_bytes());
    }

    fn put64(o: &mut Vec<u8>, v: u64) {
        o.extend_from_slice(&v.to_le_bytes());
    }

    pub fn deflate(b: &[u8]) -> Vec<u8> {
        let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
        e.write_all(b).unwrap();
        e.finish().unwrap()
    }

    /// A ZIP archive. With `zip64`, the central directory uses ZIP64 extra
    /// fields and the archive ends with a ZIP64 record and locator.
    pub fn zip(members: &[Member<'_>], zip64: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, data, deflated) in members {
            let body = if deflated {
                deflate(data)
            } else {
                data.to_vec()
            };
            let method = if deflated { 8 } else { 0 };
            let crc = crc32(data);
            let lfh = out.len() as u64;
            put32(&mut out, 0x0403_4b50);
            for v in [20, 0, method, 0, 0x21] {
                put16(&mut out, v);
            }
            put32(&mut out, crc);
            put32(&mut out, body.len() as u32);
            put32(&mut out, data.len() as u32);
            put16(&mut out, name.len() as u16);
            put16(&mut out, 0);
            out.extend_from_slice(name);
            out.extend_from_slice(&body);

            put32(&mut cd, 0x0201_4b50);
            for v in [0x031e, 20, 0, method, 0, 0x21] {
                put16(&mut cd, v);
            }
            put32(&mut cd, crc);
            let wide = if zip64 { 0xffff_ffff } else { 0 };
            put32(&mut cd, wide | body.len() as u32);
            put32(&mut cd, wide | data.len() as u32);
            put16(&mut cd, name.len() as u16);
            put16(&mut cd, if zip64 { 28 } else { 0 });
            // Comment length, start disk, internal attributes.
            for _ in 0..3 {
                put16(&mut cd, 0);
            }
            put32(&mut cd, 0);
            put32(&mut cd, wide | lfh as u32);
            cd.extend_from_slice(name);
            if zip64 {
                put16(&mut cd, 1);
                put16(&mut cd, 24);
                put64(&mut cd, data.len() as u64);
                put64(&mut cd, body.len() as u64);
                put64(&mut cd, lfh);
            }
        }
        let cd_off = out.len() as u64;
        out.extend_from_slice(&cd);
        let n = members.len() as u64;
        if zip64 {
            let z = out.len() as u64;
            put32(&mut out, 0x0606_4b50);
            put64(&mut out, 44);
            put16(&mut out, 0x031e);
            put16(&mut out, 45);
            put32(&mut out, 0);
            put32(&mut out, 0);
            for v in [n, n, cd.len() as u64, cd_off] {
                put64(&mut out, v);
            }
            put32(&mut out, 0x0706_4b50);
            put32(&mut out, 0);
            put64(&mut out, z);
            put32(&mut out, 1);
        }
        put32(&mut out, 0x0605_4b50);
        put32(&mut out, 0);
        let (n16, size, off) = if zip64 {
            (0xffff, 0xffff_ffff, 0xffff_ffff)
        } else {
            (n as u16, cd.len() as u32, cd_off as u32)
        };
        put16(&mut out, n16);
        put16(&mut out, n16);
        put32(&mut out, size);
        put32(&mut out, off);
        put16(&mut out, 0);
        out
    }

    /// An XML `Info.plist` naming the executable and bundle ID.
    pub fn info_plist(executable: &[u8], bundle_id: &[u8]) -> Vec<u8> {
        [
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
              <key>CFBundleExecutable</key><string>"
                .as_slice(),
            executable,
            b"</string><key>CFBundleIdentifier</key><string>",
            bundle_id,
            b"</string></dict></plist>\n",
        ]
        .concat()
    }

    /// An arm64 executable with one ObjC class and selector, an encryption
    /// command with `cryptid`, and a code signature whose XML entitlements
    /// hold `entitlement_key`.
    pub fn app_binary(
        class: &[u8],
        selector: &[u8],
        entitlement_key: &[u8],
        cryptid: u32,
    ) -> Vec<u8> {
        let mut m = crate::objc::fixture(class, &[selector], b"v16@0:8", false);
        push_load_command(&mut m, &encryption_command(true, cryptid));
        let ents = [
            b"<plist><dict><key>".as_slice(),
            entitlement_key,
            b"</key><true/><key>get-task-allow</key><true/></dict></plist>",
        ]
        .concat();
        let sig = superblob(&[
            (
                0,
                CODEDIRECTORY_MAGIC,
                &code_directory(b"com.example.demo", b"TEAM1"),
            ),
            (5, ENTITLEMENTS_MAGIC, &ents),
        ]);
        append_code_signature(&mut m, &sig);
        m
    }

    /// `Payload/Demo.app` with a deflated `Info.plist`, a deflated main
    /// executable (with `cryptid`), a stored Swift framework, a resource, and
    /// directory entries.
    pub fn demo_ipa(cryptid: u32) -> Vec<u8> {
        let plist = info_plist(b"Demo", b"com.example.demo");
        let exe = app_binary(b"DemoView", b"tap", b"com.example.ent", cryptid);
        let kit = crate::swift::fixture(b"Kit", b"Widget", [b"a", b"b"], b"Proto");
        zip(
            &[
                (b"Payload/", b"", false),
                (b"Payload/Demo.app/", b"", false),
                (b"Payload/Demo.app/Info.plist", &plist, true),
                (b"Payload/Demo.app/Demo", &exe, true),
                (b"Payload/Demo.app/Assets.car", &[0x42; 300], true),
                (
                    b"Payload/Demo.app/Frameworks/Kit.framework/Kit",
                    &kit,
                    false,
                ),
                (b"iTunesMetadata.plist", b"<plist><dict/></plist>", false),
            ],
            false,
        )
    }
}

#[cfg(test)]
mod tests {
    use lyse_proto::wire::{MAX_FRAME_LEN, WireCodec};

    use super::fixture::{app_binary, demo_ipa, info_plist, zip};
    use super::*;
    use crate::macho::testutil::{encryption_command, push_load_command};

    const EXE_INDEX: u32 = 3;
    const KIT_INDEX: u32 = 5;

    fn code(r: Result<impl std::fmt::Debug, TypedError>) -> (ErrorCode, u64) {
        let e = r.unwrap_err();
        (e.code, e.detail)
    }

    fn fetch(ipa: &[u8], index: u32, max_len: u32) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let (chunk, eof) =
                extract_ipa_slice_chunk(ipa, index, out.len() as u64, max_len).unwrap();
            assert!(chunk.len() <= max_len as usize);
            assert!(!chunk.is_empty() || eof);
            let resp = WorkerResponse::SliceChunk {
                bytes: chunk.clone(),
                eof,
            };
            let frame = resp.encode_frame().unwrap();
            assert_eq!(
                WorkerResponse::decode_frame(&frame, MAX_FRAME_LEN).unwrap(),
                resp
            );
            out.extend_from_slice(&chunk);
            if eof {
                return out;
            }
        }
    }

    #[test]
    fn crc32_matches_reference() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn inspects_unencrypted_ipa() {
        let ipa = demo_ipa(0);
        let f = inspect_ipa_facts(&ipa).unwrap();
        assert_eq!(f.kind, ContainerKind::Ipa);
        assert_eq!(f.entry_count, 7);
        assert!(f.info_plist_present);
        assert_eq!(f.badpack_flags, 0);
        assert_eq!(f.objc_class_count, 1);
        assert_eq!(f.objc_method_count, 1);
        assert_eq!(f.swift_type_count, 1);
        assert_eq!(f.entitlements_count, 2);
        for bit in [
            code_sig::SIGNED,
            code_sig::UNSIGNED_IMAGE,
            code_sig::CODE_DIRECTORY,
            code_sig::XML_ENTITLEMENTS,
            code_sig::ENCRYPTION_INFO_CLEAR,
        ] {
            assert_ne!(f.code_sig_flags & bit, 0, "{bit:#x}");
        }
        assert!(!f.fact_handles.is_empty());
        assert!(f.fact_handles.len() <= MAX_MOBILE_FACT_HANDLES);

        let [exe, kit] = f.embedded_slices.as_slice() else {
            panic!("expected two slices");
        };
        assert_eq!(
            (exe.entry_index, exe.format, exe.is_primary),
            (EXE_INDEX, TargetFormatIsa::MachoArm64, true)
        );
        assert_eq!(
            (kit.entry_index, kit.format, kit.is_primary),
            (KIT_INDEX, TargetFormatIsa::MachoArm64, false)
        );
        assert_eq!(exe.name_handle.kind, HandleKind::Str);
        assert_eq!(exe.basename_sha256, Sha256::digest(b"Demo"));
        assert_eq!(kit.basename_sha256, Sha256::digest(b"Kit"));
        assert_eq!(f.package_name_sha256, None);

        let resp = WorkerResponse::MobileContainerResult(Box::new(f.clone()));
        let frame = resp.encode_frame().unwrap();
        assert_eq!(
            WorkerResponse::decode_frame(&frame, MAX_FRAME_LEN).unwrap(),
            resp
        );

        for (s, max_len) in [(exe, 1000), (kit, 7), (exe, MAX_SLICE_CHUNK_BYTES as u32)] {
            let bytes = fetch(&ipa, s.entry_index, max_len);
            assert_eq!(bytes.len() as u64, s.uncompressed_size);
            assert_eq!(Sha256::digest(&bytes), s.sha256);
        }
        // Past the end: an empty final chunk.
        assert_eq!(
            extract_ipa_slice_chunk(&ipa, EXE_INDEX, u64::MAX, 16).unwrap(),
            (Vec::new(), true)
        );
        // Non-slices and bad chunk sizes.
        for (index, want) in [
            (2, detail::NOT_NATIVE_SLICE),
            (4, detail::NOT_NATIVE_SLICE),
            (1, detail::NOT_NATIVE_SLICE),
            (6, detail::NOT_NATIVE_SLICE),
            (7, detail::NO_ENTRY),
        ] {
            assert_eq!(
                code(extract_ipa_slice_chunk(&ipa, index, 0, 64)),
                (ErrorCode::NotFound, want)
            );
        }
        for max_len in [0, MAX_SLICE_CHUNK_BYTES as u32 + 1] {
            assert_eq!(
                code(extract_ipa_slice_chunk(&ipa, EXE_INDEX, 0, max_len)),
                (ErrorCode::InvalidRequest, detail::CHUNK_LEN)
            );
        }
    }

    #[test]
    fn zip64_archive_matches_plain() {
        let exe = app_binary(b"C", b"s", b"k", 0);
        let plist = info_plist(b"App", b"id");
        let members: [fixture::Member<'_>; 2] = [
            (b"Payload/App.app/Info.plist", &plist, false),
            (b"Payload/App.app/App", &exe, true),
        ];
        let a = inspect_ipa_facts(&zip(&members, false)).unwrap();
        let b = inspect_ipa_facts(&zip(&members, true)).unwrap();
        assert_eq!(a.embedded_slices.len(), 1);
        assert_eq!(a.embedded_slices[0].sha256, b.embedded_slices[0].sha256);
        assert_eq!(fetch(&zip(&members, true), 1, 333), exe);
    }

    #[test]
    fn fairplay_fails_closed() {
        let ipa = demo_ipa(1);
        let want = (ErrorCode::FairplayEncrypted, 1);
        assert_eq!(code(inspect_ipa_facts(&ipa)), want);
        assert_eq!(
            code(extract_ipa_slice_chunk(&ipa, EXE_INDEX, 0, 4096)),
            want
        );
        assert_eq!(
            code(extract_ipa_slice_chunk(&ipa, EXE_INDEX, 1 << 40, 1)),
            want
        );

        // An encrypted framework, a decoy command, and a fat slice all count.
        let plist = info_plist(b"App", b"id");
        let clear = app_binary(b"C", b"s", b"k", 0);
        let mut decoy = clear.clone();
        push_load_command(&mut decoy, &encryption_command(false, 9));
        let mut fat = macho::FAT_MAGIC.to_be_bytes().to_vec();
        fat.extend_from_slice(&2u32.to_be_bytes());
        for (i, sub) in [(0u32, 0u32), (1, 2)] {
            let off = 0x1000 + i as usize * 0x10000;
            for v in [0x0100_000c, sub, off as u32, 0x8000, 12] {
                fat.extend_from_slice(&v.to_be_bytes());
            }
        }
        let mut enc = crate::objc::fixture(b"C", &[b"s"], b"v", false);
        push_load_command(&mut enc, &encryption_command(true, 5));
        for (i, img) in [&clear, &enc].into_iter().enumerate() {
            fat.resize(0x1000 + i * 0x10000, 0);
            fat.extend_from_slice(img);
            fat.resize(0x1000 + i * 0x10000 + 0x8000, 0);
        }
        for (other, cryptid) in [(&decoy, 9), (&fat, 5)] {
            let ipa = zip(
                &[
                    (b"Payload/App.app/Info.plist", &plist, false),
                    (b"Payload/App.app/App", &clear, true),
                    (b"Payload/App.app/PlugIns/X.appex/X", other, true),
                ],
                false,
            );
            let want = (ErrorCode::FairplayEncrypted, cryptid);
            assert_eq!(code(inspect_ipa_facts(&ipa)), want);
            assert_eq!(code(extract_ipa_slice_chunk(&ipa, 2, 0, 64)), want);
            // The clear main executable stays extractable on its own.
            assert_eq!(fetch(&ipa, 1, 4096), clear);
        }
    }

    #[test]
    fn classifies_arm64e_and_fat() {
        let mut e = crate::objc::fixture(b"C", &[b"s"], b"v", false);
        e[8..12].copy_from_slice(&0x8000_0002u32.to_le_bytes());
        let plist = info_plist(b"App", b"id");
        let ipa = zip(
            &[
                (b"Payload/App.app/Info.plist", &plist, false),
                (b"Payload/App.app/App", &e, true),
            ],
            false,
        );
        let f = inspect_ipa_facts(&ipa).unwrap();
        assert_eq!(f.embedded_slices[0].format, TargetFormatIsa::MachoArm64e);
        assert!(f.embedded_slices[0].is_primary);
    }

    #[test]
    fn rejects_non_ipa() {
        let not_ipa = (ErrorCode::Unsupported, detail::NOT_IPA);
        let apk = zip(
            &[
                (b"AndroidManifest.xml", b"\x03\x00\x08\x00", false),
                (b"classes.dex", b"dex\n035\0", true),
                (b"lib/arm64-v8a/libx.so", b"\x7fELF", false),
            ],
            false,
        );
        assert_eq!(code(inspect_ipa_facts(&apk)), not_ipa);
        assert_eq!(code(extract_ipa_slice_chunk(&apk, 1, 0, 64)), not_ipa);
        let bare = zip(&[(b"Payload/App.app/readme.txt", b"hi", true)], false);
        assert_eq!(code(inspect_ipa_facts(&bare)), not_ipa);
        assert_eq!(
            code(inspect_ipa_facts(b"\x7fELF not a zip at all, nothing here")),
            (ErrorCode::Unsupported, detail::NOT_ZIP)
        );
        assert_eq!(
            code(inspect_ipa_facts(&[])),
            (ErrorCode::Unsupported, detail::NOT_ZIP)
        );
        let exe = app_binary(b"C", b"s", b"k", 0);
        let two = zip(
            &[
                (b"Payload/A.app/A", &exe, false),
                (b"Payload/B.app/B", &exe, false),
            ],
            false,
        );
        assert_eq!(
            code(inspect_ipa_facts(&two)),
            (ErrorCode::Unsupported, detail::MULTIPLE_APPS)
        );
    }

    #[test]
    fn ignores_unsafe_names() {
        let exe = app_binary(b"C", b"s", b"k", 0);
        let plist = info_plist(b"App", b"id");
        let ipa = zip(
            &[
                (b"Payload/../../etc/passwd", &exe, false),
                (b"Payload/App.app/../../evil", &exe, false),
                (b"Payload/App.app/..", &exe, false),
                (b"/Payload/App.app/abs", &exe, false),
                (b"Payload\\App.app\\win", &exe, false),
                (b"Payload/App.app/nul\0x", &exe, false),
                (b"Payload/App.app/Info.plist", &plist, false),
                (b"Payload/App.app/App", &exe, true),
            ],
            false,
        );
        let f = inspect_ipa_facts(&ipa).unwrap();
        assert_eq!(f.badpack_flags & anomaly::UNSAFE_NAME, anomaly::UNSAFE_NAME);
        assert_eq!(f.embedded_slices.len(), 1);
        assert_eq!(f.embedded_slices[0].entry_index, 7);
        for i in 0..6 {
            assert_eq!(
                code(extract_ipa_slice_chunk(&ipa, i, 0, 64)),
                (ErrorCode::NotFound, detail::NOT_NATIVE_SLICE)
            );
        }
        // Traversal names alone do not make an `.ipa`.
        let only = zip(&[(b"Payload/X.app/../../x", &exe, false)], false);
        assert_eq!(
            code(inspect_ipa_facts(&only)),
            (ErrorCode::Unsupported, detail::NOT_IPA)
        );
    }

    #[test]
    fn rejects_hostile_archives() {
        let exe = app_binary(b"C", b"s", b"k", 0);
        let good = zip(&[(b"Payload/App.app/App", &exe, true)], false);
        assert!(inspect_ipa_facts(&good).is_ok());

        let dup = zip(
            &[
                (b"Payload/App.app/App", &exe, false),
                (b"Payload/App.app/App", &exe, false),
            ],
            false,
        );
        assert_eq!(
            code(inspect_ipa_facts(&dup)),
            (ErrorCode::ValidationFailed, detail::DUPLICATE_NAME)
        );

        // Corrupt the stored CRC in both headers.
        let mut bad_crc = zip(&[(b"Payload/App.app/App", &exe, false)], false);
        let cd = bad_crc.len() - 22 - 46 - 19;
        for o in [14, cd + 16] {
            bad_crc[o] ^= 1;
        }
        assert_eq!(
            code(inspect_ipa_facts(&bad_crc)),
            (ErrorCode::ValidationFailed, detail::CRC)
        );

        // Declared size over the cap.
        let mut big = good.clone();
        let cd = big.len() - 22 - 46 - 19;
        big[cd + 24..cd + 28].copy_from_slice(&(MAX_IPA_ENTRY_BYTES as u32 + 1).to_le_bytes());
        assert_eq!(
            code(inspect_ipa_facts(&big)),
            (ErrorCode::SizeLimitExceeded, detail::ENTRY_BYTES)
        );

        // Declared size smaller than the stream: inflation stops at the cap.
        let mut short = good.clone();
        short[cd + 24..cd + 28].copy_from_slice(&100u32.to_le_bytes());
        assert_eq!(
            code(inspect_ipa_facts(&short)),
            (ErrorCode::ValidationFailed, detail::SIZE_MISMATCH)
        );

        // Local header renamed under the central directory.
        let mut renamed = good.clone();
        renamed[30] = b'X';
        assert_eq!(
            code(inspect_ipa_facts(&renamed)),
            (ErrorCode::ValidationFailed, detail::LOCAL_HEADER)
        );

        // Overlapping entries: `A` stores a complete local entry for `B`,
        // and B's central entry points inside A's data.
        let inner = zip(&[(b"Payload/App.app/B", &exe, false)], false);
        let inner_cd =
            u32::from_le_bytes(inner[inner.len() - 6..inner.len() - 2].try_into().unwrap());
        let blob = &inner[..inner_cd as usize];
        let mut overlap = zip(
            &[
                (b"Payload/App.app/A", blob, false),
                (b"Payload/App.app/B", &exe, false),
            ],
            false,
        );
        let eocd = overlap.len() - 22;
        let cd_off = u32::from_le_bytes(overlap[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
        let b_cd = cd_off + 46 + 17;
        let a_data = 30 + 17u32;
        overlap[b_cd + 42..b_cd + 46].copy_from_slice(&a_data.to_le_bytes());
        assert_eq!(
            code(inspect_ipa_facts(&overlap)),
            (ErrorCode::ValidationFailed, detail::OVERLAP)
        );

        // Trailing junk after the comment, and truncation.
        let mut junk = good.clone();
        junk.extend_from_slice(b"junk");
        assert_eq!(
            code(inspect_ipa_facts(&junk)),
            (ErrorCode::Unsupported, detail::NOT_ZIP)
        );
        for n in [10, good.len() / 2, good.len() - 1] {
            assert!(inspect_ipa_facts(&good[..n]).is_err());
        }

        // ZIP-encrypted bundle entries cannot be inspected.
        let mut zc = good.clone();
        zc[6] |= 1;
        zc[cd + 8] |= 1;
        assert_eq!(
            code(inspect_ipa_facts(&zc)),
            (ErrorCode::Unsupported, detail::ZIP_ENCRYPTED)
        );

        // Entry count over the cap.
        let mut many = good.clone();
        let eocd = many.len() - 22;
        let n = (MAX_IPA_ENTRIES as u16).wrapping_add(1);
        many[eocd + 8..eocd + 10].copy_from_slice(&n.to_le_bytes());
        many[eocd + 10..eocd + 12].copy_from_slice(&n.to_le_bytes());
        assert_eq!(
            code(inspect_ipa_facts(&many)),
            (ErrorCode::SizeLimitExceeded, detail::ENTRIES)
        );
    }

    #[test]
    fn canary_never_leaves_the_worker() {
        const C: &[u8] = b"CANARY_IPA_SECRET_774411";
        let cat = |parts: &[&[u8]]| parts.concat();
        let app = cat(&[b"Payload/", C, b".app/"]);
        let plist = info_plist(C, &cat(&[b"com.", C]));
        let exe = app_binary(
            &cat(&[C, b"Cls"]),
            &cat(&[C, b"Sel"]),
            &cat(&[C, b".key"]),
            0,
        );
        let kit = crate::swift::fixture(C, &cat(&[C, b"T"]), [C, b"f"], C);
        let names = [
            cat(&[&app, b"Info.plist"]),
            cat(&[&app, C]),
            cat(&[&app, b"Frameworks/", C, b".framework/", C]),
            cat(&[&app, C, b".txt"]),
        ];
        let ipa = zip(
            &[
                (&names[0], &plist, true),
                (&names[1], &exe, true),
                (&names[2], &kit, false),
                (&names[3], C, false),
            ],
            false,
        );
        let f = inspect_ipa_facts(&ipa).unwrap();
        assert!(f.info_plist_present);
        assert_eq!(f.embedded_slices.len(), 2);
        assert!(f.embedded_slices[0].is_primary);
        assert_eq!(f.badpack_flags & anomaly::NO_BUNDLE_EXECUTABLE, 0);
        assert!(f.fact_handles.len() >= 6);
        let frame = WorkerResponse::MobileContainerResult(Box::new(f))
            .encode_frame()
            .unwrap();
        for needle in [C, &C[..12], &C[12..], b"CANARY", b"774411"] {
            assert!(
                !frame.windows(needle.len()).any(|w| w == needle),
                "canary bytes in facts frame"
            );
        }
        // Errors carry numbers only.
        let enc = zip(&[(&names[1], &app_binary(C, C, C, 0x7744), true)], false);
        let frame = handle_request(
            &WorkerRequest::InspectIpa {
                binary_sha256: BinarySha256::digest(&enc),
                file_size: enc.len() as u64,
            },
            &enc,
        )
        .encode_frame()
        .unwrap();
        assert!(!frame.windows(C.len()).any(|w| w == C));
    }

    #[test]
    fn handles_requests() {
        let ipa = demo_ipa(0);
        let inspect = |sha: BinarySha256, size: u64| {
            handle_request(
                &WorkerRequest::InspectIpa {
                    binary_sha256: sha,
                    file_size: size,
                },
                &ipa,
            )
        };
        let sha = BinarySha256::digest(&ipa);
        assert!(matches!(
            inspect(sha, ipa.len() as u64),
            WorkerResponse::MobileContainerResult(f) if f.embedded_slices.len() == 2
        ));
        assert_eq!(
            inspect(sha, ipa.len() as u64 + 1),
            WorkerResponse::Error(TypedError::new(
                ErrorCode::SampleHashMismatch,
                detail::SAMPLE_SIZE
            ))
        );
        assert_eq!(
            inspect(BinarySha256::digest(b"x"), ipa.len() as u64),
            WorkerResponse::Error(TypedError::new(
                ErrorCode::SampleHashMismatch,
                detail::SAMPLE_DIGEST
            ))
        );
        let extract = |kind| WorkerRequest::ExtractContainerSlice {
            kind,
            entry_index: EXE_INDEX,
            offset: 0,
            max_len: 8,
        };
        let req = extract(ContainerKind::Ipa);
        assert!(serves(&req));
        assert!(matches!(
            handle_request(&req, &ipa),
            WorkerResponse::SliceChunk { bytes, eof: false } if bytes.len() == 8
        ));
        let apk = extract(ContainerKind::Apk);
        assert!(!serves(&apk));
        assert_eq!(
            handle_request(&apk, &ipa),
            WorkerResponse::Error(TypedError::new(ErrorCode::Unsupported, 2))
        );
        let other = WorkerRequest::InspectApk {
            binary_sha256: sha,
            file_size: ipa.len() as u64,
        };
        assert!(!serves(&other));
        assert_eq!(
            handle_request(&other, &ipa),
            WorkerResponse::Error(TypedError::new(ErrorCode::Unsupported, 2))
        );
    }
}
