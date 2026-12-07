#![forbid(unsafe_code)]

//! Objective-C runtime metadata from Mach-O sections.
//!
//! - `__objc_classlist` -> `class_t` -> `class_ro_t` (name, flags, instance
//!   size, method, ivar, protocol, and property lists);
//! - `__objc_methname` / `__objc_classname` / `__objc_methtype` strings;
//! - `__objc_selrefs` and `__objc_classrefs` pointer tables;
//! - `__objc_catlist`, `__objc_protolist`, `__objc_imageinfo`.
//!
//! Pointers go through [`Image::resolve_ptr`], which also handles the rebase
//! forms of chained fixups. Every class, selector, and method name becomes a
//! `sym@fo:` handle; method type encodings become `str@fo:` handles.

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};

use crate::macho::Image;
use crate::out::JsonOut;

pub const MAX_CLASSES: usize = 200_000;
pub const MAX_METHODS_PER_LIST: u32 = 65_536;
pub const MAX_NAME: usize = 4096;
/// Method handles listed per class; counts stay exact.
pub const MAX_LISTED_METHODS: usize = 1024;
pub const MAX_LISTED_STRINGS: usize = 100_000;

const RO_META: u32 = 1 << 0;
const RO_ROOT: u32 = 1 << 1;
const FAST_IS_SWIFT_LEGACY: u64 = 1 << 0;
const FAST_IS_SWIFT_STABLE: u64 = 1 << 1;
const FAST_DATA_MASK: u64 = 0x0000_7fff_ffff_fff8;
const METHOD_LIST_RELATIVE: u32 = 0x8000_0000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Method {
    pub name: Option<Handle>,
    pub types: Option<Handle>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Class {
    pub va: u64,
    pub name: Option<Handle>,
    pub flags: u32,
    pub meta: bool,
    pub root: bool,
    pub swift: bool,
    pub instance_size: u32,
    /// Index of the superclass in this list, when it is defined here.
    pub superclass: Option<usize>,
    pub superclass_external: bool,
    pub methods: Vec<Method>,
    pub method_count: u32,
    pub class_method_count: u32,
    pub relative_methods: bool,
    pub ivars: u32,
    pub protocols: u32,
    pub properties: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjcInfo {
    pub classes: Vec<Class>,
    pub unresolved_classes: u32,
    pub selrefs: u32,
    pub selref_names: Vec<Handle>,
    pub classrefs: u32,
    pub classrefs_bound: u32,
    pub methnames: Vec<Handle>,
    pub classnames: u32,
    pub methtypes: u32,
    pub categories: u32,
    pub protocols: u32,
    pub imageinfo_flags: Option<u32>,
    pub swift_abi: Option<u8>,
}

fn handle(img: &Image<'_>, kind: HandleKind, (off, len): (usize, usize)) -> Handle {
    Handle::from_raw_bytes(
        kind,
        HandleLoc::FileOff(img.base + off as u64),
        &img.data[off..off + len],
    )
}

fn name_at(img: &Image<'_>, kind: HandleKind, raw: u64) -> Option<Handle> {
    let va = img.resolve_ptr(raw)?;
    img.cstr_va(va, MAX_NAME)
        .filter(|s| s.1 > 0)
        .map(|s| handle(img, kind, s))
}

/// Read a pointer array section and resolve each entry.
fn pointers(img: &Image<'_>, sect: &[u8]) -> Vec<Option<u64>> {
    let Some(s) = img.section(sect) else {
        return Vec::new();
    };
    let p = img.ptr_size() as u64;
    (0..s.size / p)
        .take(MAX_CLASSES)
        .map(|i| {
            img.ptr_va(s.addr + i * p)
                .and_then(|raw| img.resolve_ptr(raw))
        })
        .collect()
}

fn count_list(img: &Image<'_>, raw: u64) -> u32 {
    // method/ivar/property lists: entsize u32, count u32; protocol list: count uintptr.
    img.resolve_ptr(raw)
        .and_then(|va| img.u32_va(va + 4))
        .unwrap_or(0)
        .min(MAX_METHODS_PER_LIST)
}

fn method_list(img: &Image<'_>, raw: u64, keep: usize) -> (Vec<Method>, u32, bool) {
    let Some(list) = img.resolve_ptr(raw) else {
        return (Vec::new(), 0, false);
    };
    let (Some(entsize_flags), Some(count)) = (img.u32_va(list), img.u32_va(list + 4)) else {
        return (Vec::new(), 0, false);
    };
    let count = count.min(MAX_METHODS_PER_LIST);
    let relative = entsize_flags & METHOD_LIST_RELATIVE != 0;
    let entsize = u64::from(entsize_flags & 0xfffc);
    let min = if relative {
        12
    } else {
        3 * img.ptr_size() as u64
    };
    if entsize < min {
        return (Vec::new(), count, relative);
    }
    let mut out = Vec::new();
    for i in 0..u64::from(count).min(keep as u64) {
        let m = list + 8 + i * entsize;
        let (name, types) = if relative {
            // name: offset to a selector reference; types: offset to a C string.
            let name = img
                .rel_va(m)
                .and_then(|selref| img.ptr_va(selref))
                .and_then(|raw| name_at(img, HandleKind::Sym, raw));
            let types = img
                .rel_va(m + 4)
                .and_then(|va| img.cstr_va(va, MAX_NAME))
                .map(|s| handle(img, HandleKind::Str, s));
            (name, types)
        } else {
            let p = img.ptr_size() as u64;
            (
                img.ptr_va(m)
                    .and_then(|raw| name_at(img, HandleKind::Sym, raw)),
                img.ptr_va(m + p)
                    .and_then(|raw| name_at(img, HandleKind::Str, raw)),
            )
        };
        out.push(Method { name, types });
    }
    (out, count, relative)
}

/// `class_ro_t` field offsets (64-bit and 32-bit).
struct RoLayout {
    flags: u64,
    instance_size: u64,
    name: u64,
    methods: u64,
    protocols: u64,
    ivars: u64,
    properties: u64,
}

fn ro_layout(is64: bool) -> RoLayout {
    if is64 {
        RoLayout {
            flags: 0,
            instance_size: 8,
            name: 24,
            methods: 32,
            protocols: 40,
            ivars: 48,
            properties: 64,
        }
    } else {
        RoLayout {
            flags: 0,
            instance_size: 8,
            name: 16,
            methods: 20,
            protocols: 24,
            ivars: 28,
            properties: 36,
        }
    }
}

fn class_at(img: &Image<'_>, va: u64) -> Option<Class> {
    let p = img.ptr_size() as u64;
    let data_raw = img.ptr_va(va + 4 * p)?;
    let swift = data_raw & (FAST_IS_SWIFT_LEGACY | FAST_IS_SWIFT_STABLE) != 0;
    let ro = img.resolve_ptr(data_raw & FAST_DATA_MASK)?;
    let l = ro_layout(img.is64);
    let flags = img.u32_va(ro + l.flags)?;
    let name = img
        .ptr_va(ro + l.name)
        .and_then(|raw| name_at(img, HandleKind::Sym, raw));
    let (methods, method_count, relative) = img
        .ptr_va(ro + l.methods)
        .map_or((Vec::new(), 0, false), |raw| {
            method_list(img, raw, MAX_LISTED_METHODS)
        });
    // Class methods live on the metaclass (`isa`).
    let class_method_count = img
        .ptr_va(va)
        .and_then(|raw| img.resolve_ptr(raw))
        .and_then(|meta| img.ptr_va(meta + 4 * p))
        .and_then(|d| img.resolve_ptr(d & FAST_DATA_MASK))
        .and_then(|mro| img.ptr_va(mro + l.methods))
        .map_or(0, |raw| count_list(img, raw));
    let protocols = img
        .ptr_va(ro + l.protocols)
        .and_then(|raw| img.resolve_ptr(raw))
        .and_then(|v| img.ptr_va(v))
        .map_or(0, |n| n.min(u64::from(MAX_METHODS_PER_LIST)) as u32);
    Some(Class {
        va,
        name,
        flags,
        meta: flags & RO_META != 0,
        root: flags & RO_ROOT != 0,
        swift,
        instance_size: img.u32_va(ro + l.instance_size).unwrap_or(0),
        superclass: None,
        superclass_external: false,
        methods,
        method_count,
        class_method_count,
        relative_methods: relative,
        ivars: img
            .ptr_va(ro + l.ivars)
            .map_or(0, |raw| count_list(img, raw)),
        protocols,
        properties: img
            .ptr_va(ro + l.properties)
            .map_or(0, |raw| count_list(img, raw)),
    })
}

fn strings(img: &Image<'_>, sect: &[u8], keep: Option<&mut Vec<Handle>>) -> u32 {
    let Some(s) = img.section(sect) else {
        return 0;
    };
    let Some(data) = img.section_data(s) else {
        return 0;
    };
    let mut n = 0u32;
    let mut out = keep;
    let mut start = 0usize;
    for (i, &c) in data.iter().enumerate() {
        if c == 0 {
            if i > start {
                n += 1;
                if let Some(v) = out.as_deref_mut()
                    && v.len() < MAX_LISTED_STRINGS
                {
                    v.push(handle(
                        img,
                        HandleKind::Sym,
                        (s.offset as usize + start, i - start),
                    ));
                }
            }
            start = i + 1;
        }
    }
    n
}

pub fn analyze(img: &Image<'_>) -> Option<ObjcInfo> {
    let has_objc = img
        .sections
        .iter()
        .any(|s| s.sectname.starts_with(b"__objc_"));
    if !has_objc {
        return None;
    }
    let mut info = ObjcInfo::default();
    let class_vas = pointers(img, b"__objc_classlist");
    for va in &class_vas {
        match va.and_then(|va| class_at(img, va)) {
            Some(c) => info.classes.push(c),
            None => info.unresolved_classes += 1,
        }
    }
    let p = img.ptr_size() as u64;
    let vas: Vec<u64> = info.classes.iter().map(|c| c.va).collect();
    for c in &mut info.classes {
        if let Some(raw) = img.ptr_va(c.va + p) {
            match img.resolve_ptr(raw) {
                Some(sva) => c.superclass = vas.iter().position(|&v| v == sva),
                None => c.superclass_external = raw != 0,
            }
        }
        if c.superclass.is_none() && !c.root {
            c.superclass_external = true;
        }
    }
    if let Some(s) = img.section(b"__objc_selrefs") {
        for i in 0..s.size / p {
            info.selrefs += 1;
            if let Some(h) = img
                .ptr_va(s.addr + i * p)
                .and_then(|raw| name_at(img, HandleKind::Sym, raw))
                && info.selref_names.len() < MAX_LISTED_STRINGS
            {
                info.selref_names.push(h);
            }
        }
    }
    if let Some(s) = img.section(b"__objc_classrefs") {
        for i in 0..s.size / p {
            info.classrefs += 1;
            if img
                .ptr_va(s.addr + i * p)
                .and_then(|raw| img.resolve_ptr(raw))
                .is_none()
            {
                info.classrefs_bound += 1;
            }
        }
    }
    info.methnames = Vec::new();
    strings(img, b"__objc_methname", Some(&mut info.methnames));
    info.classnames = strings(img, b"__objc_classname", None);
    info.methtypes = strings(img, b"__objc_methtype", None);
    info.categories = img
        .section(b"__objc_catlist")
        .map_or(0, |s| (s.size / p) as u32);
    info.protocols = img
        .section(b"__objc_protolist")
        .map_or(0, |s| (s.size / p) as u32);
    if let Some(s) = img.section(b"__objc_imageinfo") {
        info.imageinfo_flags = img.u32_va(s.addr + 4);
        info.swift_abi = info
            .imageinfo_flags
            .map(|f| ((f >> 8) & 0xff) as u8)
            .filter(|v| *v != 0);
    }
    Some(info)
}

fn handles(j: &mut JsonOut, k: &'static str, hs: &[Handle]) {
    j.key(k);
    j.begin_arr();
    for h in hs {
        j.handle(h);
    }
    j.end_arr();
}

impl ObjcInfo {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_u64("unresolved_classes", u64::from(self.unresolved_classes));
        j.key("classes");
        j.begin_arr();
        for c in &self.classes {
            j.begin_obj();
            j.field_u64("va", c.va);
            j.field_handle("name", c.name.as_ref());
            j.field_u64("flags", u64::from(c.flags));
            j.field_bool("meta", c.meta);
            j.field_bool("root", c.root);
            j.field_bool("swift", c.swift);
            j.field_u64("instance_size", u64::from(c.instance_size));
            j.key("superclass");
            match c.superclass {
                Some(i) => j.u64(i as u64),
                None => j.null(),
            }
            j.field_bool("superclass_external", c.superclass_external);
            j.field_u64("methods", u64::from(c.method_count));
            j.field_u64("class_methods", u64::from(c.class_method_count));
            j.field_bool("relative_methods", c.relative_methods);
            j.field_u64("ivars", u64::from(c.ivars));
            j.field_u64("protocols", u64::from(c.protocols));
            j.field_u64("properties", u64::from(c.properties));
            j.key("method_list");
            j.begin_arr();
            for m in &c.methods {
                j.begin_obj();
                j.field_handle("name", m.name.as_ref());
                j.field_handle("types", m.types.as_ref());
                j.end_obj();
            }
            j.end_arr();
            j.end_obj();
        }
        j.end_arr();
        j.field_u64("selrefs", u64::from(self.selrefs));
        handles(j, "selref_names", &self.selref_names);
        j.field_u64("classrefs", u64::from(self.classrefs));
        j.field_u64("classrefs_bound", u64::from(self.classrefs_bound));
        handles(j, "methnames", &self.methnames);
        j.field_u64("classnames", u64::from(self.classnames));
        j.field_u64("methtypes", u64::from(self.methtypes));
        j.field_u64("categories", u64::from(self.categories));
        j.field_u64("protocols", u64::from(self.protocols));
        j.key("imageinfo_flags");
        match self.imageinfo_flags {
            Some(f) => j.u64(u64::from(f)),
            None => j.null(),
        }
        j.key("swift_abi");
        match self.swift_abi {
            Some(v) => j.u64(u64::from(v)),
            None => j.null(),
        }
        j.end_obj();
    }
}

/// Build a Mach-O with one ObjC class (fixture for tests and the leak suite).
/// `relative` selects the relative method-list format.
pub fn fixture(class_name: &[u8], methods: &[&[u8]], types: &[u8], relative: bool) -> Vec<u8> {
    use crate::fixture::{Sect, macho64};
    const CLASSNAME: u64 = 0x1_0000_1000;
    const METHNAME: u64 = 0x1_0000_1400;
    const METHTYPE: u64 = 0x1_0000_1800;
    const CLASSLIST: u64 = 0x1_0000_4000;
    const CONST: u64 = 0x1_0000_4100;
    const IMAGEINFO: u64 = 0x1_0000_4800;
    const DATA: u64 = 0x1_0000_8000;
    const SELREFS: u64 = 0x1_0000_8100;
    const CLASSREFS: u64 = 0x1_0000_8400;
    let mut classname = class_name.to_vec();
    classname.push(0);
    let mut methname = Vec::new();
    let mut sel_vas = Vec::new();
    for m in methods {
        sel_vas.push(METHNAME + methname.len() as u64);
        methname.extend_from_slice(m);
        methname.push(0);
    }
    let mut methtype = types.to_vec();
    methtype.push(0);
    let mut selrefs = Vec::new();
    for v in &sel_vas {
        selrefs.extend_from_slice(&v.to_le_bytes());
    }
    // __objc_const: class_ro_t at CONST, metaclass ro at CONST+0x48, method list at CONST+0x100.
    let mut cst = vec![0u8; 0x100];
    let ro = |flags: u32, name: u64, methods: u64| {
        let mut r = Vec::new();
        r.extend_from_slice(&flags.to_le_bytes());
        r.extend_from_slice(&8u32.to_le_bytes());
        r.extend_from_slice(&16u32.to_le_bytes());
        r.extend_from_slice(&0u32.to_le_bytes());
        for v in [0u64, name, methods, 0, 0, 0, 0] {
            r.extend_from_slice(&v.to_le_bytes());
        }
        r
    };
    let list = CONST + 0x100;
    let r = ro(0, CLASSNAME, list);
    cst[..r.len()].copy_from_slice(&r);
    let mr = ro(RO_META, CLASSNAME, 0);
    cst[0x48..0x48 + mr.len()].copy_from_slice(&mr);
    if relative {
        cst.extend_from_slice(&(METHOD_LIST_RELATIVE | 12).to_le_bytes());
        cst.extend_from_slice(&(methods.len() as u32).to_le_bytes());
        for i in 0..methods.len() {
            let here = CONST + cst.len() as u64;
            let sel = SELREFS + 8 * i as u64;
            cst.extend_from_slice(&((sel as i64 - here as i64) as i32).to_le_bytes());
            cst.extend_from_slice(&((METHTYPE as i64 - (here + 4) as i64) as i32).to_le_bytes());
            cst.extend_from_slice(&0i32.to_le_bytes());
        }
    } else {
        cst.extend_from_slice(&24u32.to_le_bytes());
        cst.extend_from_slice(&(methods.len() as u32).to_le_bytes());
        for v in &sel_vas {
            cst.extend_from_slice(&v.to_le_bytes());
            cst.extend_from_slice(&METHTYPE.to_le_bytes());
            cst.extend_from_slice(&0u64.to_le_bytes());
        }
    }
    // __objc_data: class at DATA, metaclass at DATA+0x28. The class data
    // pointer carries FAST_IS_SWIFT_STABLE to exercise the flag.
    let mut data = Vec::new();
    for v in [DATA + 0x28, 0, 0, 0, (CONST) | FAST_IS_SWIFT_STABLE] {
        data.extend_from_slice(&v.to_le_bytes());
    }
    for v in [0u64, 0, 0, 0, CONST + 0x48] {
        data.extend_from_slice(&v.to_le_bytes());
    }
    let mut imageinfo = 0u32.to_le_bytes().to_vec();
    imageinfo.extend_from_slice(&((7u32 << 8) | 0x40).to_le_bytes());
    let mut classrefs = DATA.to_le_bytes().to_vec();
    classrefs.extend_from_slice(&(1u64 << 63).to_le_bytes());
    macho64(
        &[
            Sect::new(b"__TEXT", b"__objc_classname", CLASSNAME, &classname),
            Sect::new(b"__TEXT", b"__objc_methname", METHNAME, &methname),
            Sect::new(b"__TEXT", b"__objc_methtype", METHTYPE, &methtype),
            Sect::new(
                b"__DATA_CONST",
                b"__objc_classlist",
                CLASSLIST,
                &DATA.to_le_bytes(),
            ),
            Sect::new(b"__DATA_CONST", b"__objc_const", CONST, &cst),
            Sect::new(b"__DATA_CONST", b"__objc_imageinfo", IMAGEINFO, &imageinfo),
            Sect::new(b"__DATA", b"__objc_data", DATA, &data),
            Sect::new(b"__DATA", b"__objc_selrefs", SELREFS, &selrefs),
            Sect::new(b"__DATA", b"__objc_classrefs", CLASSREFS, &classrefs),
        ],
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macho::images;

    #[test]
    fn extracts_classes_methods_and_refs() {
        for relative in [false, true] {
            let m = fixture(
                b"SecretClass",
                &[b"doSecret:", b"init"],
                b"v24@0:8@16",
                relative,
            );
            let imgs = images(&m).unwrap();
            let info = analyze(&imgs[0]).unwrap();
            assert_eq!(info.classes.len(), 1, "relative={relative}");
            let c = &info.classes[0];
            assert!(c.name.is_some());
            assert!(c.swift);
            assert_eq!(c.instance_size, 16);
            assert_eq!(c.method_count, 2);
            assert_eq!(c.relative_methods, relative);
            assert_eq!(c.methods.len(), 2);
            assert!(
                c.methods
                    .iter()
                    .all(|m| m.name.is_some() && m.types.is_some())
            );
            let off = m.windows(9).position(|w| w == b"doSecret:").unwrap() as u64;
            assert_eq!(c.methods[0].name.unwrap().loc, HandleLoc::FileOff(off));
            assert_eq!(info.selrefs, 2);
            assert_eq!(info.selref_names.len(), 2);
            assert_eq!((info.classrefs, info.classrefs_bound), (2, 1));
            assert_eq!(info.methnames.len(), 2);
            assert_eq!(info.classnames, 1);
            assert_eq!(info.swift_abi, Some(7));
            let mut j = JsonOut::new();
            info.write_json(&mut j);
            let s = j.into_string();
            assert!(!s.contains("Secret") && !s.contains("v24@"));
        }
    }

    #[test]
    fn non_objc_and_corrupt_lists() {
        use crate::fixture::{Sect, macho64};
        let m = macho64(
            &[Sect::new(
                b"__TEXT",
                b"__text",
                0x1_0000_1000,
                b"\xc0\x03\x5f\xd6",
            )],
            None,
        );
        assert!(analyze(&images(&m).unwrap()[0]).is_none());
        // A classlist pointing nowhere.
        let m = macho64(
            &[Sect::new(
                b"__DATA",
                b"__objc_classlist",
                0x1_0000_2000,
                &0xdead_beefu64.to_le_bytes(),
            )],
            None,
        );
        let info = analyze(&images(&m).unwrap()[0]).unwrap();
        assert_eq!((info.classes.len(), info.unresolved_classes), (0, 1));
    }
}
