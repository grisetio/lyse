#![forbid(unsafe_code)]

//! Clean-room PyInstaller CArchive and PYZ reader (§8.3 component 4; see
//! `PROVENANCE.md`).
//!
//! CArchive: the cookie `MEI\x0c\x0b\x0a\x0b\x0e` sits at the end of the
//! package, followed by big-endian `package length`, `TOC offset`, `TOC
//! length`, `Python version`, and (PyInstaller 2.1+) a 64-byte Python library
//! name. Each TOC entry holds `entry length`, `data offset`, `stored length`,
//! `uncompressed length`, a compression flag, a type code, and a NUL-padded
//! name.
//!
//! PYZ: `PYZ\0`, a 4-byte `.pyc` magic, a big-endian TOC offset, then a
//! marshalled table of `(name, (type, offset, length))` entries whose data is
//! zlib-compressed headerless marshal code.
//!
//! Decompression is bounded per member and by a total quota. Every member
//! gets a SHA-256 of its stored slice and, when inflated, of its contents.
//! Names become handles at their file offsets and are never used as paths.

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::sha256;

use crate::out::JsonOut;
use crate::pyc::{self, Obj};

pub const COOKIE_MAGIC: &[u8; 8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
pub const COOKIE_LEN_V20: usize = 24;
pub const COOKIE_LEN_V21: usize = 88;
pub const PYZ_MAGIC: &[u8; 4] = b"PYZ\0";
pub const MAX_TOC_ENTRIES: usize = 100_000;
pub const MAX_PYZ_ENTRIES: usize = 200_000;
/// Largest single inflated member.
pub const MAX_MEMBER: usize = 256 << 20;
/// Total inflated bytes per analysis.
pub const DEFAULT_QUOTA: u64 = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveError {
    NoCookie,
    BadCookie,
    TocOutOfBounds,
    TooManyEntries,
}

impl ArchiveError {
    pub const fn code(self) -> u64 {
        match self {
            Self::NoCookie => 1,
            Self::BadCookie => 2,
            Self::TocOutOfBounds => 3,
            Self::TooManyEntries => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryType {
    Binary,
    Dependency,
    Data,
    ZipFile,
    Pyz,
    Module,
    Package,
    Script,
    RuntimeOption,
    Splash,
    Symlink,
    Unknown,
}

impl EntryType {
    pub const fn from_code(c: u8) -> Self {
        match c {
            b'b' => Self::Binary,
            b'd' => Self::Dependency,
            b'x' => Self::Data,
            b'Z' => Self::ZipFile,
            b'z' => Self::Pyz,
            b'm' => Self::Module,
            b'M' => Self::Package,
            b's' => Self::Script,
            b'o' => Self::RuntimeOption,
            b'l' => Self::Splash,
            b'n' => Self::Symlink,
            _ => Self::Unknown,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Binary => "binary",
            Self::Dependency => "dependency",
            Self::Data => "data",
            Self::ZipFile => "zipfile",
            Self::Pyz => "pyz",
            Self::Module => "module",
            Self::Package => "package",
            Self::Script => "script",
            Self::RuntimeOption => "runtime_option",
            Self::Splash => "splash",
            Self::Symlink => "symlink",
            Self::Unknown => "unknown",
        }
    }

    const fn is_code(self) -> bool {
        matches!(self, Self::Module | Self::Package | Self::Script)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberStatus {
    Ok,
    OutOfBounds,
    InflateError,
    QuotaExceeded,
    SizeMismatch,
}

impl MemberStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::OutOfBounds => "out_of_bounds",
            Self::InflateError => "inflate_error",
            Self::QuotaExceeded => "quota_exceeded",
            Self::SizeMismatch => "size_mismatch",
        }
    }
}

/// A member slice plus its inflated contents, when available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub offset: u64,
    pub stored_len: u64,
    pub declared_len: u64,
    pub compressed: bool,
    pub stored_sha256: Option<[u8; 32]>,
    pub inflated_len: Option<u64>,
    pub inflated_sha256: Option<[u8; 32]>,
    pub status: MemberStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TocEntry {
    pub ty: EntryType,
    pub type_code: u8,
    pub name: Handle,
    pub member: Member,
    pub code: Option<pyc::Module>,
    pub pyz: Option<Result<Pyz, u64>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CArchive {
    pub cookie_offset: u64,
    pub cookie_len: u8,
    pub package_offset: u64,
    pub package_len: u64,
    pub python: (u8, u8),
    pub pylib: Option<Handle>,
    pub entries: Vec<TocEntry>,
    pub malformed_entries: u32,
    pub inflated_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PyzEntry {
    pub name: Option<Handle>,
    pub type_code: i64,
    pub member: Member,
    pub code: Option<pyc::Module>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pyz {
    pub python: Option<(u8, u8)>,
    pub toc_offset: u64,
    pub entries: Vec<PyzEntry>,
    pub malformed_entries: u32,
}

fn be32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if hay.len() < needle.len() {
        return None;
    }
    (0..=hay.len() - needle.len())
        .rev()
        .find(|&i| &hay[i..i + needle.len()] == needle)
}

/// Inflation budget shared by every member of one analysis.
pub struct Quota {
    pub left: u64,
    pub used: u64,
}

impl Quota {
    pub fn new(total: u64) -> Self {
        Self {
            left: total,
            used: 0,
        }
    }
}

/// Read a member and inflate it under the caps. `declared` is the
/// uncompressed size from the table of contents, when the format has one.
fn member(
    file: &[u8],
    start: usize,
    stored: usize,
    declared: Option<usize>,
    compressed: bool,
    quota: &mut Quota,
) -> (Member, Option<Vec<u8>>) {
    let mut m = Member {
        offset: start as u64,
        stored_len: stored as u64,
        declared_len: declared.unwrap_or(0) as u64,
        compressed,
        stored_sha256: None,
        inflated_len: None,
        inflated_sha256: None,
        status: MemberStatus::Ok,
    };
    let Some(slice) = start.checked_add(stored).and_then(|e| file.get(start..e)) else {
        m.status = MemberStatus::OutOfBounds;
        return (m, None);
    };
    m.stored_sha256 = Some(sha256(slice));
    if !compressed {
        return (m, Some(slice.to_vec()));
    }
    let budget = MAX_MEMBER.min(usize::try_from(quota.left).unwrap_or(usize::MAX));
    if declared.is_some_and(|d| d > budget) {
        m.status = MemberStatus::QuotaExceeded;
        return (m, None);
    }
    let limit = declared.unwrap_or(budget);
    match miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(slice, limit) {
        Ok(out) => {
            quota.left -= out.len() as u64;
            quota.used += out.len() as u64;
            m.inflated_len = Some(out.len() as u64);
            m.inflated_sha256 = Some(sha256(&out));
            if declared.is_some_and(|d| d != out.len()) {
                m.status = MemberStatus::SizeMismatch;
            }
            (m, Some(out))
        }
        Err(e) if e.status == miniz_oxide::inflate::TINFLStatus::HasMoreOutput => {
            m.status = if declared.is_some() {
                MemberStatus::SizeMismatch
            } else {
                MemberStatus::QuotaExceeded
            };
            (m, None)
        }
        Err(_) => {
            m.status = MemberStatus::InflateError;
            (m, None)
        }
    }
}

fn pyvers(v: u32) -> (u8, u8) {
    if v >= 100 {
        ((v / 100) as u8, (v % 100) as u8)
    } else {
        ((v / 10) as u8, (v % 10) as u8)
    }
}

/// Analyze code in a member. Handles are produced only when the bytes are
/// stored uncompressed, so their file offsets are real.
fn member_code(data: &[u8], version: (u8, u8), file_base: Option<u64>) -> pyc::Module {
    if let Ok(h) = pyc::parse_header(data) {
        let body = &data[pyc::HEADER_LEN..];
        let mut m = pyc::analyze_code(
            body,
            h.version,
            file_base.map(|b| b + pyc::HEADER_LEN as u64),
        );
        m.header = Some(h);
        return m;
    }
    pyc::analyze_code(data, version, file_base)
}

/// Find and parse the last CArchive cookie in `file`.
pub fn parse_carchive(file: &[u8], quota: &mut Quota) -> Result<CArchive, ArchiveError> {
    let cookie = rfind(file, COOKIE_MAGIC).ok_or(ArchiveError::NoCookie)?;
    let pkg_len = be32(file, cookie + 8).ok_or(ArchiveError::BadCookie)? as usize;
    let toc_off = be32(file, cookie + 12).ok_or(ArchiveError::BadCookie)? as usize;
    let toc_len = be32(file, cookie + 16).ok_or(ArchiveError::BadCookie)? as usize;
    let pyver = be32(file, cookie + 20).ok_or(ArchiveError::BadCookie)?;
    // A 2.1+ cookie carries a NUL-terminated library name.
    let lib = file.get(cookie + 24..cookie + COOKIE_LEN_V21);
    let (cookie_len, pylib) = match lib {
        Some(l) if l.contains(&0) && l[0] != 0 => {
            let n = l.iter().position(|&c| c == 0).unwrap_or(l.len());
            let h = Handle::from_raw_bytes(
                HandleKind::Str,
                HandleLoc::FileOff((cookie + 24) as u64),
                &l[..n],
            );
            (COOKIE_LEN_V21, Some(h))
        }
        _ => (COOKIE_LEN_V20, None),
    };
    let end = cookie + cookie_len;
    let pkg = end.checked_sub(pkg_len).ok_or(ArchiveError::BadCookie)?;
    let toc_start = pkg
        .checked_add(toc_off)
        .ok_or(ArchiveError::TocOutOfBounds)?;
    let toc_end = toc_start
        .checked_add(toc_len)
        .ok_or(ArchiveError::TocOutOfBounds)?;
    if toc_end > cookie {
        return Err(ArchiveError::TocOutOfBounds);
    }
    let python = pyvers(pyver);
    let mut ar = CArchive {
        cookie_offset: cookie as u64,
        cookie_len: cookie_len as u8,
        package_offset: pkg as u64,
        package_len: pkg_len as u64,
        python,
        pylib,
        entries: Vec::new(),
        malformed_entries: 0,
        inflated_total: 0,
    };
    let mut p = toc_start;
    while p < toc_end {
        if ar.entries.len() >= MAX_TOC_ENTRIES {
            return Err(ArchiveError::TooManyEntries);
        }
        let Some(elen) = be32(file, p).map(|v| v as usize) else {
            break;
        };
        if elen < 18 || p + elen > toc_end {
            ar.malformed_entries += 1;
            break;
        }
        let data_off = be32(file, p + 4).unwrap_or(0) as usize;
        let stored = be32(file, p + 8).unwrap_or(0) as usize;
        let declared = be32(file, p + 12).unwrap_or(0) as usize;
        let compressed = file[p + 16] != 0;
        let type_code = file[p + 17];
        let raw_name = &file[p + 18..p + elen];
        let name_len = raw_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(raw_name.len());
        let ty = EntryType::from_code(type_code);
        let kind = if ty.is_code() {
            HandleKind::Sym
        } else {
            HandleKind::Str
        };
        let name = Handle::from_raw_bytes(
            kind,
            HandleLoc::FileOff((p + 18) as u64),
            &raw_name[..name_len],
        );
        let start = pkg.saturating_add(data_off);
        let (m, data) = member(file, start, stored, Some(declared), compressed, quota);
        let file_base = (!compressed).then_some(start as u64);
        let code = match (&data, ty.is_code()) {
            (Some(d), true) => Some(member_code(d, python, file_base)),
            _ => None,
        };
        let pyz = match (&data, ty) {
            (Some(d), EntryType::Pyz) => Some(parse_pyz(d, file_base, quota).map_err(|e| e.code())),
            _ => None,
        };
        ar.entries.push(TocEntry {
            ty,
            type_code,
            name,
            member: m,
            code,
            pyz,
        });
        p += elen;
    }
    ar.inflated_total = quota.used;
    Ok(ar)
}

/// Parse a PYZ archive held in `data`. `file_base` is the file offset of
/// `data[0]` when the PYZ is stored uncompressed.
pub fn parse_pyz(
    data: &[u8],
    file_base: Option<u64>,
    quota: &mut Quota,
) -> Result<Pyz, ArchiveError> {
    if data.get(..4) != Some(PYZ_MAGIC) {
        return Err(ArchiveError::BadCookie);
    }
    let python = data
        .get(4..8)
        .filter(|m| &m[2..4] == b"\r\n")
        .and_then(|m| pyc::version_for_magic(u16::from_le_bytes([m[0], m[1]])));
    let toc = be32(data, 8).ok_or(ArchiveError::BadCookie)? as usize;
    let toc_bytes = data.get(toc..).ok_or(ArchiveError::TocOutOfBounds)?;
    let table = pyc::read_value(toc_bytes).map_err(|_| ArchiveError::TocOutOfBounds)?;
    let items: Vec<(Obj, Obj)> = match table {
        Obj::Seq(items) => items
            .into_iter()
            .filter_map(|it| match it {
                Obj::Seq(mut kv) if kv.len() == 2 => {
                    let v = kv.pop()?;
                    let k = kv.pop()?;
                    Some((k, v))
                }
                _ => None,
            })
            .collect(),
        Obj::Dict(pairs) => pairs,
        _ => return Err(ArchiveError::TocOutOfBounds),
    };
    if items.len() > MAX_PYZ_ENTRIES {
        return Err(ArchiveError::TooManyEntries);
    }
    let mut pyz = Pyz {
        python,
        toc_offset: toc as u64,
        entries: Vec::new(),
        malformed_entries: 0,
    };
    for (k, v) in items {
        let name = match (&k, file_base) {
            (Obj::Str(s) | Obj::Bytes(s), Some(base)) => Some(Handle::from_raw_bytes(
                HandleKind::Sym,
                HandleLoc::FileOff(base + (toc + s.off) as u64),
                &toc_bytes[s.off..s.off + s.len],
            )),
            _ => None,
        };
        let fields: Vec<i64> = match &v {
            Obj::Seq(f) => f
                .iter()
                .filter_map(|o| if let Obj::Int(i) = o { Some(*i) } else { None })
                .collect(),
            _ => Vec::new(),
        };
        let [type_code, pos, len] = fields[..] else {
            pyz.malformed_entries += 1;
            continue;
        };
        let (Ok(pos), Ok(len)) = (usize::try_from(pos), usize::try_from(len)) else {
            pyz.malformed_entries += 1;
            continue;
        };
        // Members are zlib streams with no declared size.
        let (mut m, inflated) = member(data, pos, len, None, true, quota);
        m.offset += file_base.unwrap_or(0);
        let code = inflated
            .as_deref()
            .filter(|_| type_code != 3)
            .map(|d| pyc::analyze_code(d, python.unwrap_or((3, 12)), None));
        pyz.entries.push(PyzEntry {
            name,
            type_code,
            member: m,
            code,
        });
    }
    Ok(pyz)
}

fn write_member(j: &mut JsonOut, m: &Member) {
    j.field_u64("offset", m.offset);
    j.field_u64("stored_len", m.stored_len);
    j.field_u64("declared_len", m.declared_len);
    j.field_bool("compressed", m.compressed);
    j.field_name("status", m.status.as_str());
    if let Some(d) = &m.stored_sha256 {
        j.field_digest("stored_sha256", d);
    }
    if let (Some(n), Some(d)) = (m.inflated_len, &m.inflated_sha256) {
        j.field_u64("inflated_len", n);
        j.field_digest("inflated_sha256", d);
    }
}

impl Pyz {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.key("python");
        match self.python {
            Some((a, b)) => {
                j.begin_arr();
                j.u64(u64::from(a));
                j.u64(u64::from(b));
                j.end_arr();
            }
            None => j.null(),
        }
        j.field_u64("toc_offset", self.toc_offset);
        j.field_u64("malformed_entries", u64::from(self.malformed_entries));
        j.key("entries");
        j.begin_arr();
        for e in &self.entries {
            j.begin_obj();
            j.field_handle("name", e.name.as_ref());
            j.key("type_code");
            j.i64(e.type_code);
            write_member(j, &e.member);
            if let Some(c) = &e.code {
                j.key("code");
                c.write_json(j, false);
            }
            j.end_obj();
        }
        j.end_arr();
        j.end_obj();
    }
}

impl CArchive {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_u64("cookie_offset", self.cookie_offset);
        j.field_u64("cookie_len", u64::from(self.cookie_len));
        j.field_u64("package_offset", self.package_offset);
        j.field_u64("package_len", self.package_len);
        j.key("python");
        j.begin_arr();
        j.u64(u64::from(self.python.0));
        j.u64(u64::from(self.python.1));
        j.end_arr();
        j.field_handle("pylib", self.pylib.as_ref());
        j.field_u64("malformed_entries", u64::from(self.malformed_entries));
        j.field_u64("inflated_total", self.inflated_total);
        j.key("entries");
        j.begin_arr();
        for e in &self.entries {
            j.begin_obj();
            j.field_name("type", e.ty.as_str());
            j.field_u64("type_code", u64::from(e.type_code));
            j.field_handle("name", Some(&e.name));
            write_member(j, &e.member);
            if let Some(c) = &e.code {
                j.key("code");
                c.write_json(j, true);
            }
            match &e.pyz {
                Some(Ok(p)) => {
                    j.key("pyz");
                    p.write_json(j);
                }
                Some(Err(code)) => j.field_u64("pyz_error", *code),
                None => {}
            }
            j.end_obj();
        }
        j.end_arr();
        j.end_obj();
    }
}

/// Fixture builders for tests and the leak suite.
pub mod build {
    use super::*;

    pub fn zlib(data: &[u8]) -> Vec<u8> {
        miniz_oxide::deflate::compress_to_vec_zlib(data, 6)
    }

    /// `entries`: `(type code, name, data, compress)`.
    pub fn carchive(entries: &[(u8, &[u8], &[u8], bool)], pyvers: u32, pylib: &[u8]) -> Vec<u8> {
        let mut pkg = Vec::new();
        let mut toc = Vec::new();
        for (ty, name, data, compress) in entries {
            let stored = if *compress { zlib(data) } else { data.to_vec() };
            let off = pkg.len() as u32;
            pkg.extend_from_slice(&stored);
            let elen = (18 + name.len() + 1).div_ceil(16) * 16;
            let mut e = Vec::new();
            e.extend_from_slice(&(elen as u32).to_be_bytes());
            e.extend_from_slice(&off.to_be_bytes());
            e.extend_from_slice(&(stored.len() as u32).to_be_bytes());
            e.extend_from_slice(&(data.len() as u32).to_be_bytes());
            e.push(u8::from(*compress));
            e.push(*ty);
            e.extend_from_slice(name);
            e.resize(elen, 0);
            toc.extend_from_slice(&e);
        }
        let toc_off = pkg.len() as u32;
        pkg.extend_from_slice(&toc);
        let total = pkg.len() + COOKIE_LEN_V21;
        pkg.extend_from_slice(COOKIE_MAGIC);
        pkg.extend_from_slice(&(total as u32).to_be_bytes());
        pkg.extend_from_slice(&toc_off.to_be_bytes());
        pkg.extend_from_slice(&(toc.len() as u32).to_be_bytes());
        pkg.extend_from_slice(&pyvers.to_be_bytes());
        let mut lib = pylib.to_vec();
        lib.resize(64, 0);
        pkg.extend_from_slice(&lib);
        pkg
    }

    /// `entries`: `(name, type code, marshalled code)`.
    pub fn pyz(magic: u16, entries: &[(&[u8], i32, &[u8])]) -> Vec<u8> {
        let mut out = PYZ_MAGIC.to_vec();
        out.extend_from_slice(&magic.to_le_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&[0; 4]);
        let mut toc_items = Vec::new();
        for (name, ty, code) in entries {
            let z = zlib(code);
            let pos = out.len() as i32;
            out.extend_from_slice(&z);
            let mut k = Vec::new();
            pyc::build::unicode(&mut k, name);
            let mut ints = Vec::new();
            for v in [*ty, pos, z.len() as i32] {
                let mut i = Vec::new();
                pyc::build::int(&mut i, v);
                ints.push(i);
            }
            let mut v = Vec::new();
            pyc::build::tuple(&mut v, &ints);
            let mut item = Vec::new();
            pyc::build::tuple(&mut item, &[k, v]);
            toc_items.push(item);
        }
        let toc = out.len() as u32;
        out[8..12].copy_from_slice(&toc.to_be_bytes());
        out.push(b'[');
        out.extend_from_slice(&(toc_items.len() as u32).to_le_bytes());
        for i in toc_items {
            out.extend_from_slice(&i);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;
    use crate::pyc::build::{code, pyc as pyc_file};

    fn sample() -> Vec<u8> {
        let main = code(
            12,
            b"<module>",
            b"main.py",
            b"\x97\x00\x64\x00\x53\x00",
            &[],
            &[],
            None,
        );
        let helper = code(
            12,
            b"<module>",
            b"helper.py",
            b"\x97\x00\x53\x00",
            &[],
            &[],
            None,
        );
        let pyz_bytes = pyz(3531, &[(b"helper", 0, &helper), (b"pkg", 1, &helper)]);
        let mut exe = b"\x7fELF bootloader".to_vec();
        exe.extend_from_slice(&carchive(
            &[
                (b's', b"main", &main, true),
                (b'm', b"mod_raw", &pyc_file(3531, &helper), false),
                (b'z', b"PYZ-00.pyz", &pyz_bytes, false),
                (b'b', b"libpython3.12.so", b"\x7fELF lib", true),
                (b'o', b"pyi-python-flag Py_GIL_DISABLED", b"", false),
                (b'?', b"odd", b"zz", false),
            ],
            312,
            b"libpython3.12.so.1.0",
        ));
        exe
    }

    #[test]
    fn parses_carchive_and_pyz() {
        let exe = sample();
        let mut q = Quota::new(DEFAULT_QUOTA);
        let ar = parse_carchive(&exe, &mut q).unwrap();
        assert_eq!(ar.python, (3, 12));
        assert_eq!(ar.cookie_len, COOKIE_LEN_V21 as u8);
        assert!(ar.pylib.is_some());
        assert_eq!(ar.entries.len(), 6);
        let script = &ar.entries[0];
        assert_eq!(script.ty, EntryType::Script);
        assert_eq!(script.member.status, MemberStatus::Ok);
        let codes = script.code.as_ref().unwrap().result.as_ref().unwrap();
        assert_eq!(codes.codes.len(), 1);
        assert!(
            codes.codes[0].name.is_none(),
            "compressed members carry no handles"
        );
        let raw = ar.entries[1].code.as_ref().unwrap();
        assert!(raw.header.is_some());
        assert!(raw.result.as_ref().unwrap().codes[0].name.is_some());
        let pyz = ar.entries[2].pyz.as_ref().unwrap().as_ref().unwrap();
        assert_eq!(pyz.python, Some((3, 12)));
        assert_eq!(pyz.entries.len(), 2);
        assert!(pyz.entries[0].name.is_some());
        assert_eq!(
            pyz.entries[0]
                .code
                .as_ref()
                .unwrap()
                .result
                .as_ref()
                .unwrap()
                .codes
                .len(),
            1
        );
        assert_eq!(
            ar.entries[3].member.inflated_sha256,
            Some(sha256(b"\x7fELF lib"))
        );
        assert_eq!(ar.entries[4].ty, EntryType::RuntimeOption);
        assert_eq!(ar.entries[5].ty, EntryType::Unknown);
        let mut j = JsonOut::new();
        ar.write_json(&mut j);
        let s = j.into_string();
        for bad in ["main.py", "helper", "libpython", "GIL", "PYZ-00"] {
            assert!(!s.contains(bad), "{bad}");
        }
    }

    #[test]
    fn quota_and_bounds_are_enforced() {
        let big = vec![b'A'; 1 << 20];
        let exe = carchive(
            &[(b'x', b"big", &big, true), (b'x', b"big2", &big, true)],
            311,
            b"libpython3.11.so",
        );
        let mut q = Quota::new(1 << 20);
        let ar = parse_carchive(&exe, &mut q).unwrap();
        assert_eq!(ar.entries[0].member.status, MemberStatus::Ok);
        assert_eq!(ar.entries[1].member.status, MemberStatus::QuotaExceeded);
        assert_eq!(ar.inflated_total, 1 << 20);

        let mut bad = carchive(&[(b'x', b"a", b"hello", true)], 310, b"x");
        // Corrupt the zlib header of the first member.
        bad[0] ^= 0xff;
        let ar = parse_carchive(&bad, &mut Quota::new(DEFAULT_QUOTA)).unwrap();
        assert_eq!(ar.entries[0].member.status, MemberStatus::InflateError);

        assert_eq!(
            parse_carchive(b"no cookie", &mut Quota::new(1)),
            Err(ArchiveError::NoCookie)
        );
        let mut trunc = COOKIE_MAGIC.to_vec();
        trunc.extend_from_slice(&[0, 0, 0, 1]);
        assert_eq!(
            parse_carchive(&trunc, &mut Quota::new(1)),
            Err(ArchiveError::BadCookie)
        );
        assert_eq!(
            parse_pyz(b"PYZ\0\0\0\r\n\xff\xff\xff\xff", None, &mut Quota::new(1)),
            Err(ArchiveError::TocOutOfBounds)
        );
    }
}
