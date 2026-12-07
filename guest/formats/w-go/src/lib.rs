#![forbid(unsafe_code)]

//! `w-go`: the lyse Wave 2 Go format worker (§9.4).
//!
//! - [`pclntab`]: function and file tables (Go 1.2 to 1.20+).
//! - [`buildinfo`]: toolchain version and module information.
//! - [`garble`]: obfuscation heuristics, reported as counts and a verdict.
//!
//! Sections are located through `object` (ELF, Mach-O, PE), with a raw
//! scan as fallback for stripped section tables. Reports go through
//! [`out::JsonOut`], which accepts only closed names, numbers, digests, and
//! canonical handles (INV-RED-2..5).

pub mod buildinfo;
#[doc(hidden)]
pub mod fixture;
pub mod garble;
pub mod out;
pub mod pclntab;

use object::{Object, ObjectSection};

use lyse_proto::wire::{ErrorCode, TypedError};

use out::JsonOut;

pub const MAX_INPUT: u64 = 1 << 30;
pub const DEFAULT_MAX_FUNCS: usize = 200_000;

const PCLNTAB_SECTIONS: [&str; 2] = [".gopclntab", "__gopclntab"];
const BUILDINFO_SECTIONS: [&str; 2] = [".go.buildinfo", "__go_buildinfo"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Container {
    Elf,
    MachO,
    MachOFat,
    Pe,
    Other,
    Unknown,
}

impl Container {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Elf => "elf",
            Self::MachO => "macho",
            Self::MachOFat => "macho_fat",
            Self::Pe => "pe",
            Self::Other => "other",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoundBy {
    Section,
    Scan,
}

impl FoundBy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Section => "section",
            Self::Scan => "scan",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Report {
    pub container: Container,
    pub size: u64,
    pub sha256: [u8; 32],
    pub pclntab: Option<(FoundBy, Result<pclntab::Pclntab, u64>)>,
    pub buildinfo: Option<(FoundBy, Result<buildinfo::BuildInfo, u64>)>,
    pub garble: Option<garble::Metrics>,
}

struct Layout {
    container: Container,
    /// `(name match index, file offset, size)` per Go section.
    pcln: Option<(usize, usize)>,
    binfo: Option<(usize, usize)>,
    /// `(address, size, file offset)` of sections with file data.
    map: Vec<(u64, u64, usize)>,
}

fn layout(file: &[u8]) -> Layout {
    let container = match object::FileKind::parse(file) {
        Ok(object::FileKind::Elf32 | object::FileKind::Elf64) => Container::Elf,
        Ok(object::FileKind::MachO32 | object::FileKind::MachO64) => Container::MachO,
        Ok(object::FileKind::MachOFat32 | object::FileKind::MachOFat64) => Container::MachOFat,
        Ok(object::FileKind::Pe32 | object::FileKind::Pe64) => Container::Pe,
        Ok(_) => Container::Other,
        Err(_) => Container::Unknown,
    };
    let mut l = Layout {
        container,
        pcln: None,
        binfo: None,
        map: Vec::new(),
    };
    let Ok(obj) = object::File::parse(file) else {
        return l;
    };
    for s in obj.sections() {
        let Some((off, size)) = s.file_range() else {
            continue;
        };
        let (Ok(off), Ok(size)) = (usize::try_from(off), usize::try_from(size)) else {
            continue;
        };
        if off.checked_add(size).is_none_or(|e| e > file.len()) {
            continue;
        }
        l.map.push((s.address(), size as u64, off));
        let Ok(name) = s.name_bytes() else {
            continue;
        };
        if PCLNTAB_SECTIONS.iter().any(|n| n.as_bytes() == name) && l.pcln.is_none() {
            l.pcln = Some((off, size));
        }
        if BUILDINFO_SECTIONS.iter().any(|n| n.as_bytes() == name) && l.binfo.is_none() {
            l.binfo = Some((off, size));
        }
    }
    l
}

/// Analyze one target file. Malformed content becomes numeric error codes.
pub fn analyze(file: &[u8]) -> Report {
    let l = layout(file);
    let pcln = match l.pcln {
        Some((off, size)) => Some((FoundBy::Section, off, &file[off..off + size])),
        None => pclntab::scan(file).map(|off| (FoundBy::Scan, off, &file[off..])),
    }
    .map(|(by, off, data)| (by, pclntab::parse(data, off as u64).map_err(|e| e.code())));
    let va_to_off = |va: u64| -> Option<usize> {
        l.map
            .iter()
            .find(|(a, s, _)| va >= *a && va - a < *s)
            .and_then(|(a, _, off)| off.checked_add(usize::try_from(va - a).ok()?))
    };
    let binfo = match l.binfo {
        Some((off, _)) => Some((FoundBy::Section, off)),
        None => buildinfo::scan(file).map(|off| (FoundBy::Scan, off)),
    }
    .map(|(by, off)| {
        (
            by,
            buildinfo::parse(file, off, &va_to_off).map_err(|e| e.code()),
        )
    });
    let garble = match &pcln {
        Some((_, Ok(t))) => {
            let base = t.file_offset as usize;
            let names: Vec<&[u8]> = t
                .funcs
                .iter()
                .filter_map(|f| f.name_span)
                .map(|s| &file[base + s.off..base + s.off + s.len])
                .collect();
            let files: Vec<&[u8]> = t
                .file_spans
                .iter()
                .map(|s| &file[base + s.off..base + s.off + s.len])
                .collect();
            let (bi, mi) = match &binfo {
                Some((_, Ok(b))) => (true, b.modinfo.as_ref().is_some_and(|m| m.path.is_some())),
                _ => (false, false),
            };
            Some(garble::analyze(&names, &files, bi, mi))
        }
        _ => None,
    };
    Report {
        container: l.container,
        size: file.len() as u64,
        sha256: lyse_proto::hash::sha256(file),
        pclntab: pcln,
        buildinfo: binfo,
        garble,
    }
}

impl Report {
    pub fn to_json(&self, max_funcs: usize) -> String {
        let mut j = JsonOut::new();
        j.begin_obj();
        j.field_name("worker", "w-go");
        j.field_name("container", self.container.as_str());
        j.field_u64("size", self.size);
        j.field_digest("sha256", &self.sha256);
        j.field_bool(
            "go",
            self.pclntab.as_ref().is_some_and(|p| p.1.is_ok())
                || self.buildinfo.as_ref().is_some_and(|b| b.1.is_ok()),
        );
        match &self.pclntab {
            None => j.field_name("pclntab", "absent"),
            Some((by, r)) => {
                j.key("pclntab");
                match r {
                    Ok(t) => t.write_json(&mut j, max_funcs),
                    Err(code) => {
                        j.begin_obj();
                        j.field_u64("error", *code);
                        j.end_obj();
                    }
                }
                j.field_name("pclntab_found_by", by.as_str());
            }
        }
        match &self.buildinfo {
            None => j.field_name("buildinfo", "absent"),
            Some((by, r)) => {
                j.key("buildinfo");
                match r {
                    Ok(b) => b.write_json(&mut j),
                    Err(code) => {
                        j.begin_obj();
                        j.field_u64("error", *code);
                        j.end_obj();
                    }
                }
                j.field_name("buildinfo_found_by", by.as_str());
            }
        }
        if let Some(g) = &self.garble {
            j.key("garble");
            g.write_json(&mut j);
        }
        j.end_obj();
        j.into_string()
    }
}

/// Read a target file with the [`MAX_INPUT`] cap.
pub fn read_target(path: &std::path::Path) -> Result<Vec<u8>, TypedError> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|_| TypedError::new(ErrorCode::NotFound, 1))?;
    let mut buf = Vec::new();
    f.take(MAX_INPUT + 1)
        .read_to_end(&mut buf)
        .map_err(|_| TypedError::new(ErrorCode::NotFound, 2))?;
    if buf.len() as u64 > MAX_INPUT {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, MAX_INPUT));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pclntab::GoLayout;

    fn go_sections() -> (Vec<u8>, Vec<u8>) {
        let pcln = pclntab::build(
            GoLayout::Go120,
            0x40_1000,
            &[
                (0x40_1000, b"main.main"),
                (0x40_1100, b"runtime.main"),
                (0x40_1200, b"github.com/a/b.F"),
            ],
            &[b"/app/main.go", b"/usr/local/go/src/runtime/proc.go"],
        );
        let bi = buildinfo::build_inline(
            b"go1.22.1",
            b"path\texample.com/app\nmod\texample.com/app\t(devel)\t\nbuild\tGOOS=linux\n",
        );
        (pcln, bi)
    }

    #[test]
    fn synthetic_elf_go_binary() {
        let (pcln, bi) = go_sections();
        let elf = fixture::elf64(
            62,
            &[
                (b".text", 0x40_1000, b"\xc3"),
                (b".gopclntab", 0x50_0000, &pcln),
                (b".go.buildinfo", 0x60_0000, &bi),
            ],
        );
        let r = analyze(&elf);
        assert_eq!(r.container, Container::Elf);
        let (by, t) = r.pclntab.as_ref().unwrap();
        assert_eq!(*by, FoundBy::Section);
        assert_eq!(t.as_ref().unwrap().funcs.len(), 3);
        let (by, b) = r.buildinfo.as_ref().unwrap();
        assert_eq!(*by, FoundBy::Section);
        assert_eq!(b.as_ref().unwrap().go_version, Some((1, 22, 1)));
        assert_eq!(r.garble.as_ref().unwrap().verdict(), garble::Verdict::None);
        let out = r.to_json(10);
        assert!(
            !out.contains("main.main") && !out.contains("example.com") && !out.contains("proc.go")
        );
    }

    #[test]
    fn synthetic_macho_go_binary() {
        let (pcln, bi) = go_sections();
        let m = fixture::macho64(&[
            (
                b"__TEXT",
                0x1_0000_0000,
                vec![
                    (&b"__text"[..], &b"\xc0\x03\x5f\xd6"[..]),
                    (b"__gopclntab", &pcln),
                ],
            ),
            (
                b"__DATA",
                0x1_0010_0000,
                vec![(&b"__go_buildinfo"[..], &bi[..])],
            ),
        ]);
        let r = analyze(&m);
        assert_eq!(r.container, Container::MachO);
        assert_eq!(r.pclntab.as_ref().unwrap().0, FoundBy::Section);
        assert!(r.pclntab.as_ref().unwrap().1.is_ok());
        assert!(r.buildinfo.as_ref().unwrap().1.is_ok());
    }

    #[test]
    fn raw_scan_fallback_and_non_go() {
        let (pcln, bi) = go_sections();
        let mut blob = vec![0u8; 32];
        blob.extend_from_slice(&bi);
        blob.resize(blob.len().div_ceil(16) * 16, 0);
        blob.extend_from_slice(&pcln);
        let r = analyze(&blob);
        assert_eq!(r.container, Container::Unknown);
        assert_eq!(r.pclntab.as_ref().unwrap().0, FoundBy::Scan);
        assert_eq!(r.buildinfo.as_ref().unwrap().0, FoundBy::Scan);
        let r = analyze(&fixture::elf64(62, &[(b".text", 0x1000, b"\x90\xc3")]));
        assert!(r.pclntab.is_none() && r.buildinfo.is_none() && r.garble.is_none());
        assert!(r.to_json(1).contains("\"go\":false"));
    }
}
