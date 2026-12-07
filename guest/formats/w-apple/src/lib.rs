#![forbid(unsafe_code)]

//! `w-apple`: the lyse Wave 2 Apple format worker (§9.4).
//!
//! - [`macho`]: clean-room thin and fat Mach-O reader.
//! - [`objc`]: Objective-C class lists, method lists, selector and class
//!   references.
//! - [`swift`]: Swift 5 type descriptors, field records, and conformances.
//! - [`plist_parse`]: clean-room XML and binary property list reader.
//! - [`entitlements`]: clean-room `CS_SuperBlob`, CodeDirectory, and XML/DER
//!   entitlements reader (§8.3 component 4; no `apple-codesign`).
//! - [`ipsw`]: pinned `ipsw class-dump` subprocess adapter.
//! - [`ipa`]: clean-room `.ipa` ZIP reader, FairPlay fail-closed check, and
//!   bounded native Mach-O extraction for the Zone 2A wire mode.
//!
//! Every class, method, selector, type, field, protocol, key, and string
//! value is a canonical handle. Reports go through [`out::JsonOut`], which
//! accepts only closed names, numbers, digests, and handles (INV-RED-2..5).

pub mod entitlements;
#[doc(hidden)]
pub mod fixture;
pub mod ipa;
pub mod ipsw;
pub mod macho;
pub mod objc;
pub mod out;
pub mod plist_parse;
pub mod swift;

use lyse_proto::wire::{ErrorCode, TypedError};

use out::JsonOut;

pub const MAX_INPUT: u64 = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    MachO,
    Fat,
    Plist,
    SuperBlob,
    Entitlements,
    DerEntitlements,
    Unknown,
}

impl Kind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MachO => "macho",
            Self::Fat => "fat_macho",
            Self::Plist => "plist",
            Self::SuperBlob => "superblob",
            Self::Entitlements => "entitlements_blob",
            Self::DerEntitlements => "der_entitlements_blob",
            Self::Unknown => "unknown",
        }
    }
}

/// Section names reported by name; all others are only counted.
const KNOWN_SECTIONS: &[(&[u8], &[u8], &str)] = &[
    (b"__TEXT", b"__text", "text"),
    (b"__TEXT", b"__stubs", "stubs"),
    (b"__TEXT", b"__cstring", "cstring"),
    (b"__TEXT", b"__const", "text_const"),
    (b"__TEXT", b"__objc_methname", "objc_methname"),
    (b"__TEXT", b"__objc_classname", "objc_classname"),
    (b"__TEXT", b"__objc_methtype", "objc_methtype"),
    (b"__TEXT", b"__swift5_types", "swift5_types"),
    (b"__TEXT", b"__swift5_proto", "swift5_proto"),
    (b"__TEXT", b"__swift5_protos", "swift5_protos"),
    (b"__TEXT", b"__swift5_fieldmd", "swift5_fieldmd"),
    (b"__TEXT", b"__swift5_reflstr", "swift5_reflstr"),
    (b"__TEXT", b"__swift5_typeref", "swift5_typeref"),
    (b"__TEXT", b"__swift5_assocty", "swift5_assocty"),
    (b"__TEXT", b"__swift5_builtin", "swift5_builtin"),
    (b"__TEXT", b"__swift5_capture", "swift5_capture"),
    (b"__TEXT", b"__unwind_info", "unwind_info"),
    (b"__TEXT", b"__eh_frame", "eh_frame"),
    (b"__DATA_CONST", b"__got", "got"),
    (b"__DATA_CONST", b"__const", "data_const"),
    (b"__DATA_CONST", b"__objc_classlist", "objc_classlist"),
    (b"__DATA_CONST", b"__objc_catlist", "objc_catlist"),
    (b"__DATA_CONST", b"__objc_protolist", "objc_protolist"),
    (b"__DATA_CONST", b"__objc_imageinfo", "objc_imageinfo"),
    (b"__DATA", b"__data", "data"),
    (b"__DATA", b"__bss", "bss"),
    (b"__DATA", b"__objc_classlist", "objc_classlist"),
    (b"__DATA", b"__objc_selrefs", "objc_selrefs"),
    (b"__DATA", b"__objc_classrefs", "objc_classrefs"),
    (b"__DATA", b"__objc_superrefs", "objc_superrefs"),
    (b"__DATA", b"__objc_const", "objc_const"),
    (b"__DATA", b"__objc_data", "objc_data"),
    (b"__DATA", b"__objc_imageinfo", "objc_imageinfo"),
    (b"__DATA", b"__la_symbol_ptr", "la_symbol_ptr"),
];

fn known_section(s: &macho::Section) -> Option<&'static str> {
    let seg = trim16(&s.segname);
    let sect = trim16(&s.sectname);
    KNOWN_SECTIONS
        .iter()
        .find(|(g, n, _)| *g == seg && *n == sect)
        .map(|(_, _, name)| *name)
}

fn trim16(n: &[u8; 16]) -> &[u8] {
    &n[..n.iter().position(|&c| c == 0).unwrap_or(16)]
}

const fn cpu_name(cputype: u32) -> &'static str {
    match cputype {
        0x7 => "x86",
        0x0100_0007 => "x86_64",
        0xc => "arm",
        0x0100_000c => "arm64",
        0x0200_000c => "arm64_32",
        0x12 => "ppc",
        0x0100_0012 => "ppc64",
        _ => "unknown",
    }
}

const fn filetype_name(t: u32) -> &'static str {
    match t {
        1 => "object",
        2 => "execute",
        6 => "dylib",
        7 => "dylinker",
        8 => "bundle",
        9 => "dylib_stub",
        0xa => "dsym",
        0xb => "kext_bundle",
        0xc => "fileset",
        _ => "unknown",
    }
}

#[derive(Debug, Clone)]
pub struct ImageReport {
    pub base: u64,
    pub size: u64,
    pub is64: bool,
    pub big_endian: bool,
    pub cputype: u32,
    pub filetype: u32,
    /// `LC_ENCRYPTION_INFO{,_64}` with a nonzero `cryptid`.
    pub fairplay_encrypted: bool,
    /// `cryptid` of the encryption command, or 0 when there is none.
    pub cryptid: u32,
    pub segments: u64,
    pub sections: u64,
    pub known_sections: Vec<&'static str>,
    pub other_sections: u64,
    pub objc: Option<objc::ObjcInfo>,
    pub swift: Option<swift::SwiftInfo>,
    pub signature: Option<Result<entitlements::Signature, u64>>,
}

fn image_report(img: &macho::Image<'_>) -> ImageReport {
    let mut known = Vec::new();
    let mut other = 0;
    for s in &img.sections {
        match known_section(s) {
            Some(n) if !known.contains(&n) => known.push(n),
            Some(_) => {}
            None => other += 1,
        }
    }
    let signature = img.code_signature.map(|(off, size)| {
        let off = off as usize;
        let end = off.checked_add(size as usize);
        match end.and_then(|e| img.data.get(off..e)) {
            Some(b) => {
                entitlements::parse_superblob(b, img.base + off as u64).map_err(|e| e.code())
            }
            None => Err(entitlements::SigError::Truncated.code()),
        }
    });
    ImageReport {
        base: img.base,
        size: img.data.len() as u64,
        is64: img.is64,
        big_endian: img.big_endian,
        cputype: img.cputype,
        filetype: img.filetype,
        fairplay_encrypted: img.encryption_info.is_some_and(|e| e.is_encrypted()),
        cryptid: img.encryption_info.map_or(0, |e| e.cryptid),
        segments: img.segments.len() as u64,
        sections: img.sections.len() as u64,
        known_sections: known,
        other_sections: other,
        objc: objc::analyze(img),
        swift: swift::analyze(img),
        signature,
    }
}

impl ImageReport {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_u64("file_offset", self.base);
        j.field_u64("size", self.size);
        j.field_bool("is64", self.is64);
        j.field_bool("big_endian", self.big_endian);
        j.field_name("cpu", cpu_name(self.cputype));
        j.field_u64("cputype", u64::from(self.cputype));
        j.field_name("filetype", filetype_name(self.filetype));
        j.field_bool("fairplay_encrypted", self.fairplay_encrypted);
        j.field_u64("cryptid", u64::from(self.cryptid));
        j.field_u64("segments", self.segments);
        j.field_u64("sections", self.sections);
        j.key("known_sections");
        j.begin_arr();
        for n in &self.known_sections {
            j.name(n);
        }
        j.end_arr();
        j.field_u64("other_sections", self.other_sections);
        if let Some(o) = &self.objc {
            j.key("objc");
            o.write_json(j);
        }
        if let Some(s) = &self.swift {
            j.key("swift");
            s.write_json(j);
        }
        match &self.signature {
            Some(Ok(s)) => {
                j.key("code_signature");
                s.write_json(j);
            }
            Some(Err(e)) => j.field_u64("code_signature_error", *e),
            None => {}
        }
        j.end_obj();
    }
}

#[derive(Debug, Clone)]
pub struct Report {
    pub kind: Kind,
    pub size: u64,
    pub sha256: [u8; 32],
    pub images: Vec<ImageReport>,
    pub macho_error: Option<u64>,
    pub plist: Option<Result<entitlements::PlistFacts, u64>>,
    pub signature: Option<Result<entitlements::Signature, u64>>,
}

fn be32(b: &[u8]) -> Option<u32> {
    b.get(..4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn looks_like_xml_plist(file: &[u8]) -> bool {
    let head = &file[..file.len().min(1024)];
    let head = head.strip_prefix(b"\xef\xbb\xbf").unwrap_or(head);
    let t = head.trim_ascii_start();
    (t.starts_with(b"<?xml") || t.starts_with(b"<!DOCTYPE") || t.starts_with(b"<plist"))
        && head.windows(6).any(|w| w == b"<plist")
}

/// Analyze one target file. Malformed content becomes numeric error codes.
pub fn analyze(file: &[u8]) -> Report {
    use entitlements::{DER_ENTITLEMENTS_MAGIC, ENTITLEMENTS_MAGIC, SUPERBLOB_MAGIC};
    let mut r = Report {
        kind: Kind::Unknown,
        size: file.len() as u64,
        sha256: lyse_proto::hash::sha256(file),
        images: Vec::new(),
        macho_error: None,
        plist: None,
        signature: None,
    };
    let magic_be = be32(file);
    let magic_le = file
        .get(..4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]));
    let macho_magic = [macho::MH_MAGIC, macho::MH_MAGIC_64];
    if magic_be.is_some_and(|m| m == macho::FAT_MAGIC || m == macho::FAT_MAGIC_64)
        || magic_le.is_some_and(|m| macho_magic.contains(&m))
        || magic_be.is_some_and(|m| macho_magic.contains(&m))
    {
        match macho::images(file) {
            Ok(imgs) => {
                r.kind = if magic_be
                    .is_some_and(|m| m == macho::FAT_MAGIC || m == macho::FAT_MAGIC_64)
                {
                    Kind::Fat
                } else {
                    Kind::MachO
                };
                r.images = imgs.iter().map(image_report).collect();
                return r;
            }
            // A 0xcafebabe Java class file is not a fat binary.
            Err(macho::MachoError::NotMachO) => {}
            Err(e) => {
                r.kind = Kind::MachO;
                r.macho_error = Some(e.code());
                return r;
            }
        }
    }
    let blob =
        |kind, f: fn(&[u8], u64) -> Result<entitlements::PlistFacts, u64>, r: &mut Report| {
            r.kind = kind;
            let len = be32(&file[4..]).unwrap_or(0) as usize;
            r.plist = Some(match file.get(..len).filter(|_| len >= 8) {
                Some(b) => f(b, 0),
                None => Err(entitlements::SigError::Truncated.code()),
            });
        };
    match magic_be {
        Some(SUPERBLOB_MAGIC) => {
            r.kind = Kind::SuperBlob;
            r.signature = Some(entitlements::parse_superblob(file, 0).map_err(|e| e.code()));
        }
        Some(ENTITLEMENTS_MAGIC) => {
            blob(Kind::Entitlements, entitlements::xml_entitlements, &mut r)
        }
        Some(DER_ENTITLEMENTS_MAGIC) => blob(
            Kind::DerEntitlements,
            entitlements::der_entitlements,
            &mut r,
        ),
        _ if file.starts_with(b"bplist0") || looks_like_xml_plist(file) => {
            r.kind = Kind::Plist;
            r.plist = Some(entitlements::plist_facts(file, 0).map_err(|e| e.code()));
        }
        _ => {}
    }
    r
}

impl Report {
    pub fn to_json(&self) -> String {
        let mut j = JsonOut::new();
        j.begin_obj();
        j.field_name("worker", "w-apple");
        j.field_name("kind", self.kind.as_str());
        j.field_u64("size", self.size);
        j.field_digest("sha256", &self.sha256);
        if let Some(e) = self.macho_error {
            j.field_u64("macho_error", e);
        }
        if !self.images.is_empty() {
            j.key("images");
            j.begin_arr();
            for i in &self.images {
                i.write_json(&mut j);
            }
            j.end_arr();
        }
        match &self.plist {
            Some(Ok(p)) => {
                j.key("plist");
                p.write_json(&mut j);
            }
            Some(Err(e)) => j.field_u64("plist_error", *e),
            None => {}
        }
        match &self.signature {
            Some(Ok(s)) => {
                j.key("code_signature");
                s.write_json(&mut j);
            }
            Some(Err(e)) => j.field_u64("code_signature_error", *e),
            None => {}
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
    use fixture::{code_directory, superblob};

    #[test]
    fn detects_kinds() {
        let sig = superblob(&[(
            0,
            entitlements::CODEDIRECTORY_MAGIC,
            &code_directory(b"a", b"b"),
        )]);
        let mut bin = objc::fixture(b"Cls", &[b"run"], b"v16@0:8", false);
        let r = analyze(&bin);
        assert_eq!(r.kind, Kind::MachO);
        assert!(r.images[0].objc.is_some());
        assert!(r.images[0].known_sections.contains(&"objc_classlist"));
        assert_eq!(analyze(&sig).kind, Kind::SuperBlob);
        assert!(matches!(analyze(&sig).signature, Some(Ok(_))));
        assert_eq!(
            analyze(b"<?xml version=\"1.0\"?><plist><dict/></plist>").kind,
            Kind::Plist
        );
        assert_eq!(
            analyze(b"\xca\xfe\xba\xbe\0\0\0\x34java").kind,
            Kind::Unknown
        );
        bin.truncate(40);
        let r = analyze(&bin);
        assert_eq!((r.kind, r.macho_error.is_some()), (Kind::MachO, true));
        let mut ent = entitlements::ENTITLEMENTS_MAGIC.to_be_bytes().to_vec();
        let body = b"<plist><dict><key>get-task-allow</key><true/></dict></plist>";
        ent.extend_from_slice(&((body.len() + 8) as u32).to_be_bytes());
        ent.extend_from_slice(body);
        let r = analyze(&ent);
        assert_eq!(r.kind, Kind::Entitlements);
        assert!(r.to_json().contains("\"get_task_allow\""));
    }

    #[test]
    fn reports_fairplay_state() {
        use macho::testutil::{encryption_command, push_load_command};
        let plain = objc::fixture(b"Cls", &[b"run"], b"v16@0:8", false);
        let r = analyze(&plain);
        assert!(!r.images[0].fairplay_encrypted);
        assert!(
            r.to_json()
                .contains("\"fairplay_encrypted\":false,\"cryptid\":0")
        );
        let mut enc = plain.clone();
        push_load_command(&mut enc, &encryption_command(true, 3));
        let r = analyze(&enc);
        assert!(r.images[0].fairplay_encrypted);
        assert_eq!(r.images[0].cryptid, 3);
        assert!(
            r.to_json()
                .contains("\"fairplay_encrypted\":true,\"cryptid\":3")
        );
    }
}
