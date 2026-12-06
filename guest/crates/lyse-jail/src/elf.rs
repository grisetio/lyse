//! Minimal ELF64 header reader.
//!
//! `strict-rust` forbids `PROT_EXEC` mappings from the moment the filter is
//! installed, which is before the target runs. The kernel maps the target's
//! own segments, but a dynamic loader (`PT_INTERP`) would have to map shared
//! libraries with `mmap(PROT_EXEC)` and fail. The launcher therefore refuses
//! dynamically linked `strict-rust` targets up front with a clear error.
//!
//! Reference: the System V ABI ELF header and program header layouts, as
//! also published in the Linux UAPI header `linux/elf.h`.

use crate::arch::Arch;

/// `PT_INTERP`.
const PT_INTERP: u32 = 3;
/// `PT_DYNAMIC`.
const PT_DYNAMIC: u32 = 2;

/// What the launcher needs to know about a target binary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfInfo {
    /// `e_machine`.
    pub machine: u16,
    /// The binary names a program interpreter (`PT_INTERP`).
    pub has_interp: bool,
    /// The binary has a `PT_DYNAMIC` segment. Static-PIE binaries have one
    /// but no interpreter, and relocate themselves without `PROT_EXEC`.
    pub has_dynamic: bool,
}

impl ElfInfo {
    /// The architecture of the binary, if supported.
    pub fn arch(&self) -> Option<Arch> {
        Arch::ALL
            .into_iter()
            .find(|a| a.elf_machine() == self.machine)
    }
}

/// Why a file was not accepted as an ELF64 little-endian binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElfError {
    /// Not an ELF file.
    NotElf,
    /// ELF, but not 64-bit little-endian.
    Unsupported(&'static str),
    /// The header points outside the bytes that were read.
    Truncated,
}

impl std::fmt::Display for ElfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ElfError::NotElf => f.write_str("not an ELF file"),
            ElfError::Unsupported(why) => write!(f, "unsupported ELF file: {why}"),
            ElfError::Truncated => f.write_str("truncated ELF header or program headers"),
        }
    }
}

impl std::error::Error for ElfError {}

fn u16_at(b: &[u8], o: usize) -> Result<u16, ElfError> {
    o.checked_add(2)
        .and_then(|e| b.get(o..e))
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or(ElfError::Truncated)
}

fn u32_at(b: &[u8], o: usize) -> Result<u32, ElfError> {
    o.checked_add(4)
        .and_then(|e| b.get(o..e))
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(ElfError::Truncated)
}

fn u64_at(b: &[u8], o: usize) -> Result<u64, ElfError> {
    o.checked_add(8)
        .and_then(|e| b.get(o..e))
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
        .ok_or(ElfError::Truncated)
}

/// Number of leading bytes [`inspect`] may need: enough for the header and
/// a generous program header table.
pub const READ_LIMIT: usize = 64 * 1024;

/// Read the ELF header and program headers from the start of a file.
pub fn inspect(b: &[u8]) -> Result<ElfInfo, ElfError> {
    if b.len() < 4 || &b[0..4] != b"\x7fELF" {
        return Err(ElfError::NotElf);
    }
    if b.len() < 64 {
        return Err(ElfError::Truncated);
    }
    if b[4] != 2 {
        return Err(ElfError::Unsupported("not ELFCLASS64"));
    }
    if b[5] != 1 {
        return Err(ElfError::Unsupported("not little-endian"));
    }
    let machine = u16_at(b, 0x12)?;
    let phoff = u64_at(b, 0x20)?;
    let phentsize = u16_at(b, 0x36)? as usize;
    let phnum = u16_at(b, 0x38)? as usize;
    if phnum > 0 && phentsize < 56 {
        return Err(ElfError::Unsupported(
            "program header entries are too small",
        ));
    }
    let phoff = usize::try_from(phoff).map_err(|_| ElfError::Truncated)?;
    let mut info = ElfInfo {
        machine,
        has_interp: false,
        has_dynamic: false,
    };
    for i in 0..phnum {
        let off = phentsize
            .checked_mul(i)
            .and_then(|o| o.checked_add(phoff))
            .ok_or(ElfError::Truncated)?;
        match u32_at(b, off)? {
            PT_INTERP => info.has_interp = true,
            PT_DYNAMIC => info.has_dynamic = true,
            _ => {}
        }
    }
    Ok(info)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Build a minimal ELF64 LE image with the given program header types.
    pub(crate) fn image(machine: u16, phdr_types: &[u32]) -> Vec<u8> {
        let mut b = vec![0u8; 64 + 56 * phdr_types.len()];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        b[0x12..0x14].copy_from_slice(&machine.to_le_bytes());
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3a].copy_from_slice(&(phdr_types.len() as u16).to_le_bytes());
        for (i, t) in phdr_types.iter().enumerate() {
            let o = 64 + 56 * i;
            b[o..o + 4].copy_from_slice(&t.to_le_bytes());
        }
        b
    }

    #[test]
    fn static_dynamic_and_static_pie() {
        let s = inspect(&image(183, &[1, 1, 4])).unwrap();
        assert_eq!(
            s,
            ElfInfo {
                machine: 183,
                has_interp: false,
                has_dynamic: false
            }
        );
        assert_eq!(s.arch(), Some(Arch::Aarch64));
        let d = inspect(&image(62, &[6, 3, 1, 2])).unwrap();
        assert!(d.has_interp && d.has_dynamic);
        assert_eq!(d.arch(), Some(Arch::X86_64));
        let pie = inspect(&image(62, &[1, 2])).unwrap();
        assert!(!pie.has_interp && pie.has_dynamic);
        assert_eq!(inspect(&image(40, &[])).unwrap().arch(), None);
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(inspect(b"#!/bin/sh\n"), Err(ElfError::NotElf));
        assert_eq!(inspect(b"\x7fELF"), Err(ElfError::Truncated));
        let mut b = image(62, &[3]);
        b[4] = 1;
        assert!(matches!(inspect(&b), Err(ElfError::Unsupported(_))));
        let mut b = image(62, &[3]);
        b[5] = 2;
        assert!(matches!(inspect(&b), Err(ElfError::Unsupported(_))));
        let mut b = image(62, &[3, 3]);
        b.truncate(64 + 56);
        assert_eq!(inspect(&b), Err(ElfError::Truncated));
        let mut b = image(62, &[3]);
        b[0x20..0x28].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(inspect(&b), Err(ElfError::Truncated));
    }
}
