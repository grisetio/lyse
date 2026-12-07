#![forbid(unsafe_code)]

//! Swift 5 reflection metadata from Mach-O sections.
//!
//! - `__swift5_types`: 32-bit relative pointers (low two bits: reference
//!   kind) to type context descriptors (`flags`, `parent`, `name`,
//!   `accessFunction`, `fields`).
//! - `__swift5_fieldmd`: field descriptors whose records point at field names
//!   in `__swift5_reflstr`.
//! - `__swift5_proto`: relative pointers to protocol conformance descriptors.
//! - `__swift5_reflstr`: field name strings.
//!
//! Type, module, protocol, and field names become `sym@fo:` handles. Mangled
//! type references are only counted.

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};

use crate::macho::Image;
use crate::out::JsonOut;

pub const MAX_TYPES: usize = 200_000;
pub const MAX_FIELDS: u32 = 4096;
pub const MAX_NAME: usize = 4096;
pub const MAX_PARENT_DEPTH: usize = 32;
pub const MAX_LISTED_STRINGS: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextKind {
    Module,
    Extension,
    Anonymous,
    Protocol,
    OpaqueType,
    Class,
    Struct,
    Enum,
    Other,
}

impl ContextKind {
    pub const fn from_flags(f: u32) -> Self {
        match f & 0x1f {
            0 => Self::Module,
            1 => Self::Extension,
            2 => Self::Anonymous,
            3 => Self::Protocol,
            4 => Self::OpaqueType,
            16 => Self::Class,
            17 => Self::Struct,
            18 => Self::Enum,
            _ => Self::Other,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Module => "module",
            Self::Extension => "extension",
            Self::Anonymous => "anonymous",
            Self::Protocol => "protocol",
            Self::OpaqueType => "opaque_type",
            Self::Class => "class",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::Other => "other",
        }
    }

    const fn has_name(self) -> bool {
        matches!(
            self,
            Self::Module | Self::Protocol | Self::Class | Self::Struct | Self::Enum
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefKind {
    Direct,
    Indirect,
    ObjcName,
    IndirectObjc,
}

impl RefKind {
    pub const fn from_bits(b: u64) -> Self {
        match b & 3 {
            0 => Self::Direct,
            1 => Self::Indirect,
            2 => Self::ObjcName,
            _ => Self::IndirectObjc,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Indirect => "indirect",
            Self::ObjcName => "objc_name",
            Self::IndirectObjc => "indirect_objc",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeDesc {
    pub va: u64,
    pub ref_kind: RefKind,
    pub kind: ContextKind,
    pub flags: u32,
    pub generic: bool,
    pub name: Option<Handle>,
    pub module: Option<Handle>,
    pub parent_kind: Option<ContextKind>,
    pub field_count: u32,
    pub field_names: Vec<Handle>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conformance {
    pub protocol: Option<Handle>,
    pub protocol_indirect: bool,
    /// Index into [`SwiftInfo::types`] when the conforming type is listed there.
    pub type_index: Option<usize>,
    pub flags: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SwiftInfo {
    pub types: Vec<TypeDesc>,
    pub unresolved_types: u32,
    pub conformances: Vec<Conformance>,
    pub reflstr: Vec<Handle>,
    pub reflstr_count: u32,
    pub fieldmd_bytes: u64,
    pub typeref_bytes: u64,
    pub assocty_bytes: u64,
    pub builtin_bytes: u64,
    pub capture_bytes: u64,
    pub protos: u32,
}

fn name_handle(img: &Image<'_>, va: u64) -> Option<Handle> {
    let (o, n) = img.cstr_va(va, MAX_NAME).filter(|s| s.1 > 0)?;
    Some(Handle::from_raw_bytes(
        HandleKind::Sym,
        HandleLoc::FileOff(img.base + o as u64),
        &img.data[o..o + n],
    ))
}

/// Follow a relative pointer whose low bit marks one level of indirection.
fn rel_maybe_indirect(img: &Image<'_>, field: u64) -> Option<(u64, bool)> {
    let d = img.i32_va(field)?;
    if d == 0 {
        return None;
    }
    let target = field.wrapping_add((d & !1) as i64 as u64);
    if d & 1 == 1 {
        let raw = img.ptr_va(target)?;
        Some((img.resolve_ptr(raw)?, true))
    } else {
        Some((target, false))
    }
}

fn type_desc(img: &Image<'_>, entry: u64) -> Option<TypeDesc> {
    let d = img.i32_va(entry)?;
    let ref_kind = RefKind::from_bits(d as u32 as u64);
    let target = entry.wrapping_add((d & !3) as i64 as u64);
    let va = match ref_kind {
        RefKind::Direct => target,
        RefKind::Indirect => img.resolve_ptr(img.ptr_va(target)?)?,
        // Objective-C class references carry no Swift descriptor.
        RefKind::ObjcName | RefKind::IndirectObjc => target,
    };
    let flags = img.u32_va(va)?;
    let kind = if matches!(ref_kind, RefKind::ObjcName | RefKind::IndirectObjc) {
        ContextKind::Class
    } else {
        ContextKind::from_flags(flags)
    };
    let name = if matches!(ref_kind, RefKind::ObjcName) {
        name_handle(img, va)
    } else if kind.has_name() {
        img.rel_va(va + 8).and_then(|n| name_handle(img, n))
    } else {
        None
    };
    // Walk the parent chain to the module.
    let mut parent_kind = None;
    let mut module = None;
    let mut cur = va;
    for depth in 0..MAX_PARENT_DEPTH {
        let Some((p, _)) = rel_maybe_indirect(img, cur + 4) else {
            break;
        };
        let Some(pf) = img.u32_va(p) else {
            break;
        };
        let pk = ContextKind::from_flags(pf);
        if depth == 0 {
            parent_kind = Some(pk);
        }
        if pk == ContextKind::Module {
            module = img.rel_va(p + 8).and_then(|n| name_handle(img, n));
            break;
        }
        cur = p;
    }
    let mut desc = TypeDesc {
        va,
        ref_kind,
        kind,
        flags,
        generic: flags & 0x80 != 0,
        name,
        module,
        parent_kind,
        field_count: 0,
        field_names: Vec::new(),
    };
    if matches!(
        kind,
        ContextKind::Class | ContextKind::Struct | ContextKind::Enum
    ) && matches!(ref_kind, RefKind::Direct | RefKind::Indirect)
        && let Some(fd) = img.rel_va(va + 16)
    {
        let rec_size = img.u32_va(fd + 8).map_or(0, |v| u64::from(v >> 16));
        let n = img.u32_va(fd + 12).unwrap_or(0);
        desc.field_count = n.min(MAX_FIELDS);
        if rec_size >= 12 {
            for i in 0..u64::from(desc.field_count) {
                let rec = fd + 16 + i * rec_size;
                if let Some(h) = img.rel_va(rec + 8).and_then(|v| name_handle(img, v)) {
                    desc.field_names.push(h);
                }
            }
        }
    }
    Some(desc)
}

fn section_bytes(img: &Image<'_>, name: &[u8]) -> u64 {
    img.section(name).map_or(0, |s| s.size)
}

pub fn analyze(img: &Image<'_>) -> Option<SwiftInfo> {
    if !img
        .sections
        .iter()
        .any(|s| s.sectname.starts_with(b"__swift5_"))
    {
        return None;
    }
    let mut info = SwiftInfo::default();
    if let Some(s) = img.section(b"__swift5_types") {
        for i in 0..(s.size / 4).min(MAX_TYPES as u64) {
            match type_desc(img, s.addr + 4 * i) {
                Some(t) => info.types.push(t),
                None => info.unresolved_types += 1,
            }
        }
    }
    if let Some(s) = img.section(b"__swift5_proto") {
        for i in 0..(s.size / 4).min(MAX_TYPES as u64) {
            let Some(cd) = img.rel_va(s.addr + 4 * i) else {
                continue;
            };
            let (protocol, protocol_indirect) = match rel_maybe_indirect(img, cd) {
                Some((p, ind)) => (img.rel_va(p + 8).and_then(|n| name_handle(img, n)), ind),
                None => (None, false),
            };
            let flags = img.u32_va(cd + 12).unwrap_or(0);
            // Type reference kind lives in flags bits 3..5.
            let type_index = if (flags >> 3) & 7 == 0 {
                img.rel_va(cd + 4)
                    .and_then(|t| info.types.iter().position(|d| d.va == t))
            } else {
                None
            };
            info.conformances.push(Conformance {
                protocol,
                protocol_indirect,
                type_index,
                flags,
            });
        }
    }
    if let Some(s) = img.section(b"__swift5_reflstr")
        && let Some(data) = img.section_data(s)
    {
        let mut start = 0;
        for (i, &c) in data.iter().enumerate() {
            if c == 0 {
                if i > start {
                    info.reflstr_count += 1;
                    if info.reflstr.len() < MAX_LISTED_STRINGS {
                        let o = s.offset as usize + start;
                        info.reflstr.push(Handle::from_raw_bytes(
                            HandleKind::Sym,
                            HandleLoc::FileOff(img.base + o as u64),
                            &data[start..i],
                        ));
                    }
                }
                start = i + 1;
            }
        }
    }
    info.fieldmd_bytes = section_bytes(img, b"__swift5_fieldmd");
    info.typeref_bytes = section_bytes(img, b"__swift5_typeref");
    info.assocty_bytes = section_bytes(img, b"__swift5_assocty");
    info.builtin_bytes = section_bytes(img, b"__swift5_builtin");
    info.capture_bytes = section_bytes(img, b"__swift5_capture");
    info.protos = (section_bytes(img, b"__swift5_protos") / 4) as u32;
    Some(info)
}

impl SwiftInfo {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_u64("unresolved_types", u64::from(self.unresolved_types));
        j.key("types");
        j.begin_arr();
        for t in &self.types {
            j.begin_obj();
            j.field_u64("va", t.va);
            j.field_name("ref", t.ref_kind.as_str());
            j.field_name("kind", t.kind.as_str());
            j.field_u64("flags", u64::from(t.flags));
            j.field_bool("generic", t.generic);
            j.field_handle("name", t.name.as_ref());
            j.field_handle("module", t.module.as_ref());
            j.key("parent_kind");
            match t.parent_kind {
                Some(k) => j.name(k.as_str()),
                None => j.null(),
            }
            j.field_u64("fields", u64::from(t.field_count));
            j.key("field_names");
            j.begin_arr();
            for h in &t.field_names {
                j.handle(h);
            }
            j.end_arr();
            j.end_obj();
        }
        j.end_arr();
        j.key("conformances");
        j.begin_arr();
        for c in &self.conformances {
            j.begin_obj();
            j.field_handle("protocol", c.protocol.as_ref());
            j.field_bool("protocol_indirect", c.protocol_indirect);
            j.key("type_index");
            match c.type_index {
                Some(i) => j.u64(i as u64),
                None => j.null(),
            }
            j.field_u64("flags", u64::from(c.flags));
            j.end_obj();
        }
        j.end_arr();
        j.field_u64("reflstr_count", u64::from(self.reflstr_count));
        j.key("reflstr");
        j.begin_arr();
        for h in &self.reflstr {
            j.handle(h);
        }
        j.end_arr();
        for (k, v) in [
            ("fieldmd_bytes", self.fieldmd_bytes),
            ("typeref_bytes", self.typeref_bytes),
            ("assocty_bytes", self.assocty_bytes),
            ("builtin_bytes", self.builtin_bytes),
            ("capture_bytes", self.capture_bytes),
        ] {
            j.field_u64(k, v);
        }
        j.field_u64("protos", u64::from(self.protos));
        j.end_obj();
    }
}

/// Build a Mach-O with one Swift struct, its module, two fields, and one
/// conformance (fixture for tests and the leak suite).
pub fn fixture(module: &[u8], ty: &[u8], fields: [&[u8]; 2], protocol: &[u8]) -> Vec<u8> {
    use crate::fixture::{Sect, macho64};
    const CONST: u64 = 0x1_0000_2000; // descriptors and names
    const TYPES: u64 = 0x1_0000_3000;
    const FIELDMD: u64 = 0x1_0000_3100;
    const REFLSTR: u64 = 0x1_0000_3200;
    const PROTO: u64 = 0x1_0000_3300;
    const GOT: u64 = 0x1_0000_6000;
    let rel = |from: u64, to: u64| ((to as i64 - from as i64) as i32).to_le_bytes();
    // __TEXT,__const layout.
    let module_d = CONST;
    let type_d = CONST + 0x20;
    let proto_d = CONST + 0x40;
    let conf_d = CONST + 0x60;
    let names = CONST + 0x100;
    let mut c = vec![0u8; 0x100];
    let mut strs = Vec::new();
    let mut put_str = |s: &[u8]| {
        let va = names + strs.len() as u64;
        strs.extend_from_slice(s);
        strs.push(0);
        va
    };
    let module_name = put_str(module);
    let type_name = put_str(ty);
    let proto_name = put_str(protocol);
    let mut w = |va: u64, bytes: &[u8]| {
        let o = (va - CONST) as usize;
        c[o..o + bytes.len()].copy_from_slice(bytes);
    };
    // Module: flags 0, parent 0, name.
    w(module_d + 8, &rel(module_d + 8, module_name));
    // Struct (kind 17), parent -> module, name, access fn 0, fields -> fieldmd.
    w(type_d, &(17u32 | 0x40).to_le_bytes());
    w(type_d + 4, &rel(type_d + 4, module_d));
    w(type_d + 8, &rel(type_d + 8, type_name));
    w(type_d + 16, &rel(type_d + 16, FIELDMD));
    // Protocol (kind 3), parent -> module, name.
    w(proto_d, &3u32.to_le_bytes());
    w(proto_d + 4, &rel(proto_d + 4, module_d));
    w(proto_d + 8, &rel(proto_d + 8, proto_name));
    // Conformance: protocol through an indirect GOT slot, type -> struct.
    let ind = i32::from_le_bytes(rel(conf_d, GOT)) | 1;
    w(conf_d, &ind.to_le_bytes());
    w(conf_d + 4, &rel(conf_d + 4, type_d));
    c.extend_from_slice(&strs);
    // Field descriptor: 2 records of 12 bytes.
    let mut fd = vec![0u8; 16];
    fd[8..12].copy_from_slice(&(12u32 << 16).to_le_bytes());
    fd[12..16].copy_from_slice(&2u32.to_le_bytes());
    let mut refl = Vec::new();
    for (i, f) in fields.iter().enumerate() {
        let rec = FIELDMD + 16 + 12 * i as u64;
        let name_va = REFLSTR + refl.len() as u64;
        refl.extend_from_slice(f);
        refl.push(0);
        fd.extend_from_slice(&0u32.to_le_bytes());
        fd.extend_from_slice(&0i32.to_le_bytes());
        fd.extend_from_slice(&rel(rec + 8, name_va));
    }
    macho64(
        &[
            Sect::new(b"__TEXT", b"__const", CONST, &c),
            Sect::new(b"__TEXT", b"__swift5_types", TYPES, &rel(TYPES, type_d)),
            Sect::new(b"__TEXT", b"__swift5_fieldmd", FIELDMD, &fd),
            Sect::new(b"__TEXT", b"__swift5_reflstr", REFLSTR, &refl),
            Sect::new(b"__TEXT", b"__swift5_proto", PROTO, &rel(PROTO, conf_d)),
            Sect::new(b"__DATA_CONST", b"__got", GOT, &proto_d.to_le_bytes()),
        ],
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macho::images;

    #[test]
    fn extracts_types_fields_and_conformances() {
        let m = fixture(
            b"SecretModule",
            b"SecretType",
            [b"secretA", b"secretB"],
            b"SecretProto",
        );
        let img = &images(&m).unwrap()[0];
        let info = analyze(img).unwrap();
        assert_eq!(info.types.len(), 1);
        let t = &info.types[0];
        assert_eq!(t.kind, ContextKind::Struct);
        assert_eq!(t.parent_kind, Some(ContextKind::Module));
        assert!(t.name.is_some() && t.module.is_some());
        assert_eq!(t.field_count, 2);
        assert_eq!(t.field_names.len(), 2);
        let off = m.windows(10).position(|w| w == b"SecretType").unwrap() as u64;
        assert_eq!(t.name.unwrap().loc, HandleLoc::FileOff(off));
        assert_eq!(info.conformances.len(), 1);
        let c = &info.conformances[0];
        assert!(c.protocol.is_some() && c.protocol_indirect);
        assert_eq!(c.type_index, Some(0));
        assert_eq!(info.reflstr_count, 2);
        let mut j = JsonOut::new();
        info.write_json(&mut j);
        assert!(!j.into_string().contains("ecret"));
    }

    #[test]
    fn dangling_relative_pointers_are_counted() {
        use crate::fixture::{Sect, macho64};
        let m = macho64(
            &[Sect::new(
                b"__TEXT",
                b"__swift5_types",
                0x1_0000_1000,
                &0x7fff_fff0i32.to_le_bytes(),
            )],
            None,
        );
        let info = analyze(&images(&m).unwrap()[0]).unwrap();
        assert_eq!((info.types.len(), info.unresolved_types), (0, 1));
    }
}
