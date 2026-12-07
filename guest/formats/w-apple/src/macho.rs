#![forbid(unsafe_code)]

//! Minimal clean-room Mach-O reader for the Apple metadata workers.
//!
//! It reads thin and fat headers, `LC_SEGMENT`/`LC_SEGMENT_64` sections,
//! `LC_CODE_SIGNATURE`, and `LC_ENCRYPTION_INFO`/`LC_ENCRYPTION_INFO_64`, and
//! maps virtual addresses to file offsets. Section and segment names are
//! compared inside the worker and never reported.

pub const MH_MAGIC: u32 = 0xfeed_face;
pub const MH_MAGIC_64: u32 = 0xfeed_facf;
pub const FAT_MAGIC: u32 = 0xcafe_babe;
pub const FAT_MAGIC_64: u32 = 0xcafe_babf;
pub const LC_SEGMENT: u32 = 0x1;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_CODE_SIGNATURE: u32 = 0x1d;
pub const LC_ENCRYPTION_INFO: u32 = 0x21;
pub const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
pub const MAX_SLICES: usize = 16;
pub const MAX_COMMANDS: usize = 4096;
pub const MAX_SECTIONS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachoError {
    NotMachO,
    Truncated,
    TooManyCommands,
}

impl MachoError {
    pub const fn code(self) -> u64 {
        match self {
            Self::NotMachO => 1,
            Self::Truncated => 2,
            Self::TooManyCommands => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section {
    pub segname: [u8; 16],
    pub sectname: [u8; 16],
    pub addr: u64,
    pub size: u64,
    /// Offset inside the slice.
    pub offset: u64,
}

impl Section {
    pub fn is(&self, name: &[u8]) -> bool {
        let n = self.sectname.iter().position(|&c| c == 0).unwrap_or(16);
        &self.sectname[..n] == name
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub is_text: bool,
}

/// `LC_ENCRYPTION_INFO` or `LC_ENCRYPTION_INFO_64`. A nonzero `cryptid`
/// means the `cryptoff..cryptoff + cryptsize` range is FairPlay ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptionInfo {
    pub cryptoff: u32,
    pub cryptsize: u32,
    pub cryptid: u32,
    pub is64: bool,
}

impl EncryptionInfo {
    pub const fn is_encrypted(&self) -> bool {
        self.cryptid != 0
    }
}

/// One thin Mach-O image inside a file.
#[derive(Debug, Clone)]
pub struct Image<'a> {
    pub data: &'a [u8],
    /// File offset of `data[0]`.
    pub base: u64,
    pub is64: bool,
    pub big_endian: bool,
    pub cputype: u32,
    pub cpusubtype: u32,
    pub filetype: u32,
    pub sections: Vec<Section>,
    pub segments: Vec<Segment>,
    /// `(dataoff, datasize)` of `LC_CODE_SIGNATURE`, slice-relative.
    pub code_signature: Option<(u32, u32)>,
    /// Encryption command. When several are present, one with a nonzero
    /// `cryptid` wins, so a decoy duplicate cannot hide encryption.
    pub encryption_info: Option<EncryptionInfo>,
}

pub fn u32_at(b: &[u8], off: usize, be: bool) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    let a = [s[0], s[1], s[2], s[3]];
    Some(if be {
        u32::from_be_bytes(a)
    } else {
        u32::from_le_bytes(a)
    })
}

pub fn u64_at(b: &[u8], off: usize, be: bool) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(if be {
        u64::from_be_bytes(a)
    } else {
        u64::from_le_bytes(a)
    })
}

fn name16(b: &[u8], off: usize) -> Option<[u8; 16]> {
    let mut a = [0u8; 16];
    a.copy_from_slice(b.get(off..off + 16)?);
    Some(a)
}

/// Thin images in `file`: one for a thin Mach-O, one per slice for a fat file.
pub fn images(file: &[u8]) -> Result<Vec<Image<'_>>, MachoError> {
    let magic_be = u32_at(file, 0, true).ok_or(MachoError::NotMachO)?;
    if magic_be == FAT_MAGIC || magic_be == FAT_MAGIC_64 {
        let n = u32_at(file, 4, true).ok_or(MachoError::Truncated)? as usize;
        // Java class files share 0xcafebabe; their "count" is a version >= 45.
        if n == 0 || n > MAX_SLICES {
            return Err(MachoError::NotMachO);
        }
        let wide = magic_be == FAT_MAGIC_64;
        let entry = if wide { 32 } else { 20 };
        let mut out = Vec::new();
        for i in 0..n {
            let e = 8 + i * entry;
            let (off, size) = if wide {
                (u64_at(file, e + 8, true), u64_at(file, e + 16, true))
            } else {
                (
                    u32_at(file, e + 8, true).map(u64::from),
                    u32_at(file, e + 12, true).map(u64::from),
                )
            };
            let (Some(off), Some(size)) = (off, size) else {
                return Err(MachoError::Truncated);
            };
            let (Ok(o), Ok(s)) = (usize::try_from(off), usize::try_from(size)) else {
                return Err(MachoError::Truncated);
            };
            let slice = file
                .get(o..o.checked_add(s).ok_or(MachoError::Truncated)?)
                .ok_or(MachoError::Truncated)?;
            out.push(thin(slice, off)?);
        }
        return Ok(out);
    }
    Ok(vec![thin(file, 0)?])
}

/// Parse one thin Mach-O image at file offset `base`.
pub fn thin(data: &[u8], base: u64) -> Result<Image<'_>, MachoError> {
    let le = u32_at(data, 0, false).ok_or(MachoError::NotMachO)?;
    let (is64, be) = match le {
        MH_MAGIC => (false, false),
        MH_MAGIC_64 => (true, false),
        m if m.swap_bytes() == MH_MAGIC => (false, true),
        m if m.swap_bytes() == MH_MAGIC_64 => (true, true),
        _ => return Err(MachoError::NotMachO),
    };
    let rd = |o: usize| u32_at(data, o, be).ok_or(MachoError::Truncated);
    let cputype = rd(4)?;
    let cpusubtype = rd(8)?;
    let filetype = rd(12)?;
    let ncmds = rd(16)? as usize;
    if ncmds > MAX_COMMANDS {
        return Err(MachoError::TooManyCommands);
    }
    let mut img = Image {
        data,
        base,
        is64,
        big_endian: be,
        cputype,
        cpusubtype,
        filetype,
        sections: Vec::new(),
        segments: Vec::new(),
        code_signature: None,
        encryption_info: None,
    };
    let mut off = if is64 { 32 } else { 28 };
    for _ in 0..ncmds {
        let cmd = rd(off)?;
        let size = rd(off + 4)? as usize;
        if size < 8 || off.checked_add(size).is_none_or(|e| e > data.len()) {
            return Err(MachoError::Truncated);
        }
        match cmd {
            LC_SEGMENT_64 | LC_SEGMENT => {
                let w = cmd == LC_SEGMENT_64;
                let segname = name16(data, off + 8).ok_or(MachoError::Truncated)?;
                let word = |o: usize| -> Result<u64, MachoError> {
                    if w {
                        u64_at(data, o, be).ok_or(MachoError::Truncated)
                    } else {
                        rd(o).map(u64::from)
                    }
                };
                let ws = if w { 8 } else { 4 };
                let vmaddr = word(off + 24)?;
                let vmsize = word(off + 24 + ws)?;
                let fileoff = word(off + 24 + 2 * ws)?;
                let filesize = word(off + 24 + 3 * ws)?;
                let nsects = rd(off + 24 + 4 * ws + 8)? as usize;
                let hdr = if w { 72 } else { 56 };
                let sect_size = if w { 80 } else { 68 };
                img.segments.push(Segment {
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                    is_text: segname.starts_with(b"__TEXT\0"),
                });
                for i in 0..nsects {
                    if img.sections.len() >= MAX_SECTIONS {
                        break;
                    }
                    let s = off + hdr + i * sect_size;
                    if s + sect_size > off + size {
                        return Err(MachoError::Truncated);
                    }
                    let (addr, ssize, soff) = if w {
                        (word(s + 32)?, word(s + 40)?, u64::from(rd(s + 48)?))
                    } else {
                        (word(s + 32)?, word(s + 36)?, u64::from(rd(s + 40)?))
                    };
                    img.sections.push(Section {
                        segname: name16(data, s + 16).ok_or(MachoError::Truncated)?,
                        sectname: name16(data, s).ok_or(MachoError::Truncated)?,
                        addr,
                        size: ssize,
                        offset: soff,
                    });
                }
            }
            LC_CODE_SIGNATURE => img.code_signature = Some((rd(off + 8)?, rd(off + 12)?)),
            LC_ENCRYPTION_INFO | LC_ENCRYPTION_INFO_64 => {
                let is64 = cmd == LC_ENCRYPTION_INFO_64;
                // A command too short to hold `cryptid` cannot be shown to be
                // plaintext, so the image is rejected rather than read as clear.
                if size < if is64 { 24 } else { 20 } {
                    return Err(MachoError::Truncated);
                }
                let info = EncryptionInfo {
                    cryptoff: rd(off + 8)?,
                    cryptsize: rd(off + 12)?,
                    cryptid: rd(off + 16)?,
                    is64,
                };
                if img.encryption_info.is_none_or(|e| !e.is_encrypted()) {
                    img.encryption_info = Some(info);
                }
            }
            _ => {}
        }
        off += size;
    }
    Ok(img)
}

impl<'a> Image<'a> {
    pub fn section(&self, name: &[u8]) -> Option<&Section> {
        self.sections.iter().find(|s| s.is(name))
    }

    /// Bytes of a section that has file contents.
    pub fn section_data(&self, s: &Section) -> Option<&'a [u8]> {
        let o = usize::try_from(s.offset).ok()?;
        let n = usize::try_from(s.size).ok()?;
        self.data.get(o..o.checked_add(n)?)
    }

    /// Slice offset of a virtual address.
    pub fn va_to_off(&self, va: u64) -> Option<usize> {
        for s in &self.segments {
            if va >= s.vmaddr && va - s.vmaddr < s.filesize.min(s.vmsize) {
                let o = usize::try_from(s.fileoff.checked_add(va - s.vmaddr)?).ok()?;
                return (o < self.data.len()).then_some(o);
            }
        }
        None
    }

    pub fn text_base(&self) -> u64 {
        self.segments
            .iter()
            .find(|s| s.is_text)
            .map_or(0, |s| s.vmaddr)
    }

    pub fn ptr_size(&self) -> usize {
        if self.is64 { 8 } else { 4 }
    }

    pub fn u32_va(&self, va: u64) -> Option<u32> {
        u32_at(self.data, self.va_to_off(va)?, self.big_endian)
    }

    pub fn i32_va(&self, va: u64) -> Option<i32> {
        self.u32_va(va).map(|v| v as i32)
    }

    pub fn ptr_va(&self, va: u64) -> Option<u64> {
        let o = self.va_to_off(va)?;
        if self.is64 {
            u64_at(self.data, o, self.big_endian)
        } else {
            u32_at(self.data, o, self.big_endian).map(u64::from)
        }
    }

    /// Resolve a stored pointer, including the rebase forms of chained
    /// fixups: a 36-bit target that is either a virtual address or an offset
    /// from the image base. Binds (bit 63 set) resolve to `None`.
    pub fn resolve_ptr(&self, raw: u64) -> Option<u64> {
        if raw == 0 {
            return None;
        }
        if self.va_to_off(raw).is_some() {
            return Some(raw);
        }
        if !self.is64 || raw >> 63 == 1 {
            return None;
        }
        let target = raw & 0xf_ffff_ffff;
        let high8 = (raw >> 36) & 0xff;
        [
            target | (high8 << 56),
            target,
            self.text_base().wrapping_add(target),
        ]
        .into_iter()
        .find(|&va| self.va_to_off(va).is_some())
    }

    /// `(slice offset, length)` of a NUL-terminated string at `va`.
    pub fn cstr_va(&self, va: u64, max: usize) -> Option<(usize, usize)> {
        let o = self.va_to_off(va)?;
        let rest = &self.data[o..];
        let n = rest.iter().take(max).position(|&c| c == 0)?;
        Some((o, n))
    }

    /// Target of a 32-bit relative pointer stored at `va`.
    pub fn rel_va(&self, va: u64) -> Option<u64> {
        let d = self.i32_va(va)?;
        (d != 0).then(|| va.wrapping_add(d as i64 as u64))
    }
}

/// Fixture helpers that edit synthetic images in place (tests only).
#[doc(hidden)]
pub mod testutil {
    /// Append a load command to a little-endian 64-bit image whose command
    /// area has zero padding after it (as [`crate::fixture::macho64`] leaves).
    pub fn push_load_command(m: &mut [u8], cmd: &[u8]) {
        let rd = |m: &[u8], o: usize| u32::from_le_bytes(m[o..o + 4].try_into().unwrap());
        let ncmds = rd(m, 16);
        let sizeofcmds = rd(m, 20) as usize;
        let at = 32 + sizeofcmds;
        assert!(m[at..at + cmd.len()].iter().all(|&b| b == 0));
        m[at..at + cmd.len()].copy_from_slice(cmd);
        m[16..20].copy_from_slice(&(ncmds + 1).to_le_bytes());
        m[20..24].copy_from_slice(&((sizeofcmds + cmd.len()) as u32).to_le_bytes());
    }

    /// An encryption load command with the given `cryptid`.
    pub fn encryption_command(is64: bool, cryptid: u32) -> Vec<u8> {
        let (cmd, size) = if is64 {
            (super::LC_ENCRYPTION_INFO_64, 24u32)
        } else {
            (super::LC_ENCRYPTION_INFO, 20u32)
        };
        let mut c = Vec::new();
        for v in [cmd, size, 0x4000, 0x1000, cryptid] {
            c.extend_from_slice(&v.to_le_bytes());
        }
        if is64 {
            c.extend_from_slice(&0u32.to_le_bytes());
        }
        c
    }

    /// Append `sig` 16-byte aligned and reference it with `LC_CODE_SIGNATURE`.
    pub fn append_code_signature(m: &mut Vec<u8>, sig: &[u8]) {
        let off = m.len().div_ceil(16) * 16;
        m.resize(off, 0);
        m.extend_from_slice(sig);
        let mut c = Vec::new();
        for v in [super::LC_CODE_SIGNATURE, 16, off as u32, sig.len() as u32] {
            c.extend_from_slice(&v.to_le_bytes());
        }
        push_load_command(m, &c);
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::{encryption_command, push_load_command};
    use super::*;
    use crate::fixture::{Sect, macho64};

    fn plain() -> Vec<u8> {
        macho64(
            &[Sect::new(
                b"__TEXT",
                b"__text",
                0x1_0000_1000,
                &[0xc0, 0x03, 0x5f, 0xd6],
            )],
            None,
        )
    }

    #[test]
    fn reads_encryption_info() {
        let img = plain();
        let imgs = images(&img).unwrap();
        assert_eq!(imgs[0].encryption_info, None);
        assert_eq!(imgs[0].cpusubtype, 0);

        for (is64, cryptid) in [(true, 0), (true, 1), (false, 0), (false, 7)] {
            let mut m = plain();
            push_load_command(&mut m, &encryption_command(is64, cryptid));
            let e = thin(&m, 0).unwrap().encryption_info.unwrap();
            assert_eq!(
                e,
                EncryptionInfo {
                    cryptoff: 0x4000,
                    cryptsize: 0x1000,
                    cryptid,
                    is64
                }
            );
            assert_eq!(e.is_encrypted(), cryptid != 0);
        }

        // A plaintext decoy before or after the real command cannot hide it.
        for order in [[0, 1], [1, 0]] {
            let mut m = plain();
            for id in order {
                push_load_command(&mut m, &encryption_command(true, id));
            }
            assert_eq!(thin(&m, 0).unwrap().encryption_info.unwrap().cryptid, 1);
        }

        // A command too short to carry `cryptid` is rejected.
        let mut m = plain();
        let mut short = encryption_command(true, 1);
        short[4..8].copy_from_slice(&16u32.to_le_bytes());
        short.truncate(16);
        push_load_command(&mut m, &short);
        assert_eq!(thin(&m, 0).unwrap_err(), MachoError::Truncated);
    }

    #[test]
    fn reads_thin_and_fat_images() {
        let m = macho64(
            &[Sect::new(
                b"__TEXT",
                b"__objc_methname",
                0x1_0000_1000,
                b"init\0",
            )],
            None,
        );
        let imgs = images(&m).unwrap();
        assert_eq!(imgs.len(), 1);
        let img = &imgs[0];
        assert!(img.is64);
        let s = img.section(b"__objc_methname").unwrap();
        assert_eq!(img.section_data(s).unwrap(), b"init\0");
        assert_eq!(img.cstr_va(0x1_0000_1000, 64), Some((0x1000, 4)));
        assert_eq!(img.resolve_ptr(0x1_0000_1000), Some(0x1_0000_1000));
        // Chained-fixup rebases: a 36-bit VA target, or an offset from the image base.
        assert_eq!(
            img.resolve_ptr((5 << 51) | 0x1_0000_1000),
            Some(0x1_0000_1000)
        );
        assert_eq!(img.resolve_ptr((5 << 51) | 0x1000), Some(0x1_0000_1000));
        assert_eq!(img.resolve_ptr(1 << 63), None);

        let mut fat = FAT_MAGIC.to_be_bytes().to_vec();
        fat.extend_from_slice(&1u32.to_be_bytes());
        fat.extend_from_slice(&0x0100_000cu32.to_be_bytes());
        fat.extend_from_slice(&0u32.to_be_bytes());
        fat.extend_from_slice(&0x1000u32.to_be_bytes());
        fat.extend_from_slice(&(m.len() as u32).to_be_bytes());
        fat.extend_from_slice(&12u32.to_be_bytes());
        fat.resize(0x1000, 0);
        fat.extend_from_slice(&m);
        let imgs = images(&fat).unwrap();
        assert_eq!(imgs[0].base, 0x1000);
        assert!(imgs[0].section(b"__objc_methname").is_some());
        assert_eq!(
            images(b"\xca\xfe\xba\xbe\0\0\0\x34").unwrap_err(),
            MachoError::NotMachO
        );
        assert_eq!(images(b"\x7fELF....").unwrap_err(), MachoError::NotMachO);
    }
}
