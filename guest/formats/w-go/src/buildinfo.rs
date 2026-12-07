#![forbid(unsafe_code)]

//! Go `.go.buildinfo` reader.
//!
//! The 32-byte header is the magic `"\xff Go buildinf:"`, a pointer size, and
//! a flags byte (bit 0: big-endian, bit 1: strings inline). Go 1.18+ stores
//! two varint-prefixed strings after the header: the toolchain version and
//! the module info. Older binaries store two pointers to Go string headers,
//! resolved here through a caller-supplied address map.
//!
//! Module info is line-oriented (`path`, `mod`, `dep`, `=>`, `build`). Every
//! path, version, checksum, and build setting value becomes a handle at its
//! file offset. Only the toolchain version is also parsed into numbers, and
//! only when it matches `go<major>.<minor>[.<patch>]` exactly.

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};

use crate::out::JsonOut;

pub const MAGIC: &[u8; 14] = b"\xff Go buildinf:";
pub const HEADER_LEN: usize = 32;
pub const MAX_STRING: usize = 1 << 20;
pub const MAX_LINES: usize = 100_000;
const SENTINEL_LEN: usize = 16;
/// Sentinels the Go linker wraps around module info.
pub const MODINFO_START: &[u8; 16] = b"0w\xaf\x0c\x92t\x08\x02A\xe1\xc1\x07\xe6\xd6\x18\xe6";
pub const MODINFO_END: &[u8; 16] = b"\xf92C1\x86\x18 r\x00\x82B\x10A\x16\xd8\xf2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfoError {
    BadMagic,
    Truncated,
    Unmapped,
}

impl InfoError {
    pub const fn code(self) -> u64 {
        match self {
            Self::BadMagic => 1,
            Self::Truncated => 2,
            Self::Unmapped => 3,
        }
    }
}

/// A string located in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Located {
    pub off: usize,
    pub len: usize,
}

/// Closed set of `build` setting keys that `go version -m` documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingKey {
    Buildmode,
    Compiler,
    CgoEnabled,
    CgoCflags,
    CgoCppflags,
    CgoCxxflags,
    CgoLdflags,
    Goarch,
    Goos,
    Goamd64,
    Goarm64,
    Goexperiment,
    Asmflags,
    Gcflags,
    Ldflags,
    Tags,
    Trimpath,
    Race,
    Msan,
    Asan,
    Pgo,
    VcsName,
    VcsRevision,
    VcsTime,
    VcsModified,
    Other,
}

impl SettingKey {
    const TABLE: &'static [(&'static [u8], SettingKey, &'static str)] = &[
        (b"-buildmode", Self::Buildmode, "buildmode"),
        (b"-compiler", Self::Compiler, "compiler"),
        (b"CGO_ENABLED", Self::CgoEnabled, "cgo_enabled"),
        (b"CGO_CFLAGS", Self::CgoCflags, "cgo_cflags"),
        (b"CGO_CPPFLAGS", Self::CgoCppflags, "cgo_cppflags"),
        (b"CGO_CXXFLAGS", Self::CgoCxxflags, "cgo_cxxflags"),
        (b"CGO_LDFLAGS", Self::CgoLdflags, "cgo_ldflags"),
        (b"GOARCH", Self::Goarch, "goarch"),
        (b"GOOS", Self::Goos, "goos"),
        (b"GOAMD64", Self::Goamd64, "goamd64"),
        (b"GOARM64", Self::Goarm64, "goarm64"),
        (b"GOEXPERIMENT", Self::Goexperiment, "goexperiment"),
        (b"-asmflags", Self::Asmflags, "asmflags"),
        (b"-gcflags", Self::Gcflags, "gcflags"),
        (b"-ldflags", Self::Ldflags, "ldflags"),
        (b"-tags", Self::Tags, "tags"),
        (b"-trimpath", Self::Trimpath, "trimpath"),
        (b"-race", Self::Race, "race"),
        (b"-msan", Self::Msan, "msan"),
        (b"-asan", Self::Asan, "asan"),
        (b"-pgo", Self::Pgo, "pgo"),
        (b"vcs", Self::VcsName, "vcs"),
        (b"vcs.revision", Self::VcsRevision, "vcs_revision"),
        (b"vcs.time", Self::VcsTime, "vcs_time"),
        (b"vcs.modified", Self::VcsModified, "vcs_modified"),
    ];

    pub fn from_bytes(b: &[u8]) -> Self {
        Self::TABLE
            .iter()
            .find(|(k, _, _)| *k == b)
            .map_or(Self::Other, |e| e.1)
    }

    pub fn as_str(self) -> &'static str {
        Self::TABLE
            .iter()
            .find(|e| e.1 == self)
            .map_or("other", |e| e.2)
    }
}

/// Closed GOOS / GOARCH values, so common targets need no dereference.
const PLATFORM_VALUES: &[&str] = &[
    "linux", "darwin", "windows", "freebsd", "netbsd", "openbsd", "android", "ios", "js", "wasip1",
    "amd64", "arm64", "386", "arm", "riscv64", "ppc64le", "s390x", "mips64le", "loong64", "wasm",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub key: SettingKey,
    /// Handle of the key when it is not in the closed table.
    pub key_handle: Option<Handle>,
    pub value: Option<Handle>,
    /// Boolean settings (`CGO_ENABLED`, `-trimpath`, `-race`, `vcs.modified`, ...).
    pub flag: Option<bool>,
    /// Closed GOOS / GOARCH value.
    pub platform: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    pub path: Option<Handle>,
    pub version: Option<Handle>,
    pub sum: Option<Handle>,
    /// `=>` replacement directly after this module.
    pub replaced: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModInfo {
    pub path: Option<Handle>,
    pub main: Option<Module>,
    pub deps: Vec<Module>,
    pub settings: Vec<Setting>,
    pub unknown_lines: u32,
    pub sentinels: bool,
    pub len: u64,
    /// Raw span of the `path` value, for in-worker heuristics.
    pub path_span: Option<Located>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildInfo {
    pub offset: u64,
    pub ptr_size: u8,
    pub big_endian: bool,
    pub inline: bool,
    pub version: Option<Handle>,
    pub go_version: Option<(u32, u32, u32)>,
    pub modinfo: Option<ModInfo>,
    /// Raw span of the module path, for in-worker heuristics.
    pub path_span: Option<Located>,
}

fn uvarint(b: &[u8], pos: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let c = *b.get(*pos)?;
        *pos += 1;
        v |= u64::from(c & 0x7f) << shift;
        if c & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// Strict `go1.21` / `go1.21.5` (optionally followed by a space or a
/// pre-release suffix such as `rc1` or `-X:...`) into numbers.
pub fn parse_go_version(b: &[u8]) -> Option<(u32, u32, u32)> {
    let rest = b.strip_prefix(b"go")?;
    let end = rest
        .iter()
        .position(|c| !(c.is_ascii_digit() || *c == b'.'))
        .unwrap_or(rest.len());
    let mut parts = rest[..end].split(|&c| c == b'.');
    let num = |p: Option<&[u8]>| -> Option<u32> {
        let p = p?;
        if p.is_empty() || p.len() > 6 {
            return None;
        }
        std::str::from_utf8(p).ok()?.parse().ok()
    };
    let major = num(parts.next())?;
    let minor = num(parts.next())?;
    let patch = match parts.next() {
        Some(p) => num(Some(p))?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn parse_modinfo(file: &[u8], loc: Located) -> ModInfo {
    let mut off = loc.off;
    let mut len = loc.len;
    let mut mi = ModInfo {
        len: len as u64,
        ..ModInfo::default()
    };
    if len >= 2 * SENTINEL_LEN
        && &file[off..off + SENTINEL_LEN] == MODINFO_START
        && &file[off + len - SENTINEL_LEN..off + len] == MODINFO_END
    {
        off += SENTINEL_LEN;
        len -= 2 * SENTINEL_LEN;
        mi.sentinels = true;
    }
    let text = &file[off..off + len];
    let h = |kind, s: &[u8]| {
        let start = s.as_ptr() as usize - file.as_ptr() as usize;
        Handle::from_raw_bytes(kind, HandleLoc::FileOff(start as u64), s)
    };
    let module = |fields: &[&[u8]]| Module {
        path: fields
            .get(1)
            .filter(|f| !f.is_empty())
            .map(|f| h(HandleKind::Sym, f)),
        version: fields
            .get(2)
            .filter(|f| !f.is_empty())
            .map(|f| h(HandleKind::Str, f)),
        sum: fields
            .get(3)
            .filter(|f| !f.is_empty())
            .map(|f| h(HandleKind::Str, f)),
        replaced: false,
    };
    for line in text.split(|&c| c == b'\n').take(MAX_LINES) {
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&[u8]> = line.split(|&c| c == b'\t').collect();
        match fields[0] {
            b"path" => {
                if let Some(f) = fields.get(1) {
                    mi.path = Some(h(HandleKind::Sym, f));
                    mi.path_span = Some(Located {
                        off: f.as_ptr() as usize - file.as_ptr() as usize,
                        len: f.len(),
                    });
                }
            }
            b"mod" => mi.main = Some(module(&fields)),
            b"dep" => mi.deps.push(module(&fields)),
            b"=>" => {
                if let Some(d) = mi.deps.last_mut() {
                    d.replaced = true;
                } else if let Some(m) = &mut mi.main {
                    m.replaced = true;
                }
            }
            b"build" => {
                let Some(kv) = fields.get(1) else {
                    mi.unknown_lines += 1;
                    continue;
                };
                let (k, v) = match kv.iter().position(|&c| c == b'=') {
                    Some(p) => (&kv[..p], Some(&kv[p + 1..])),
                    None => (&kv[..], None),
                };
                let key = SettingKey::from_bytes(k);
                let flag = v.and_then(|v| match v {
                    b"true" | b"1" => Some(true),
                    b"false" | b"0" => Some(false),
                    _ => None,
                });
                let platform = match key {
                    SettingKey::Goos | SettingKey::Goarch => {
                        v.and_then(|v| PLATFORM_VALUES.iter().copied().find(|p| p.as_bytes() == v))
                    }
                    _ => None,
                };
                mi.settings.push(Setting {
                    key,
                    key_handle: (key == SettingKey::Other).then(|| h(HandleKind::Sym, k)),
                    value: v.filter(|v| !v.is_empty()).map(|v| h(HandleKind::Str, v)),
                    flag,
                    platform,
                });
            }
            _ => mi.unknown_lines += 1,
        }
    }
    mi
}

/// Parse a buildinfo blob at file offset `at`. `va_to_off` maps a virtual
/// address to a file offset (needed only for the pre-1.18 pointer format).
pub fn parse(
    file: &[u8],
    at: usize,
    va_to_off: &dyn Fn(u64) -> Option<usize>,
) -> Result<BuildInfo, InfoError> {
    let hdr = file.get(at..at + HEADER_LEN).ok_or(InfoError::Truncated)?;
    if &hdr[..14] != MAGIC {
        return Err(InfoError::BadMagic);
    }
    let ptr_size = hdr[14];
    let flags = hdr[15];
    let big_endian = flags & 1 != 0;
    let inline = flags & 2 != 0;
    let (version, modinfo) = if inline {
        let mut pos = at + HEADER_LEN;
        let take = |pos: &mut usize| -> Result<Located, InfoError> {
            let n = uvarint(file, pos).ok_or(InfoError::Truncated)? as usize;
            if n > MAX_STRING || pos.checked_add(n).is_none_or(|e| e > file.len()) {
                return Err(InfoError::Truncated);
            }
            let l = Located { off: *pos, len: n };
            *pos += n;
            Ok(l)
        };
        (take(&mut pos)?, take(&mut pos)?)
    } else {
        if !matches!(ptr_size, 4 | 8) {
            return Err(InfoError::Truncated);
        }
        let p = ptr_size as usize;
        let read_ptr = |off: usize| -> Option<u64> {
            let s = file.get(off..off + p)?;
            let mut a = [0u8; 8];
            if big_endian {
                a[8 - p..].copy_from_slice(s);
                Some(u64::from_be_bytes(a))
            } else {
                a[..p].copy_from_slice(s);
                Some(u64::from_le_bytes(a))
            }
        };
        let string_at = |va: u64| -> Result<Located, InfoError> {
            let hdr = va_to_off(va).ok_or(InfoError::Unmapped)?;
            let data = read_ptr(hdr).ok_or(InfoError::Truncated)?;
            let len = read_ptr(hdr + p).ok_or(InfoError::Truncated)? as usize;
            if len > MAX_STRING {
                return Err(InfoError::Truncated);
            }
            let off = if len == 0 {
                0
            } else {
                va_to_off(data).ok_or(InfoError::Unmapped)?
            };
            if off.checked_add(len).is_none_or(|e| e > file.len()) {
                return Err(InfoError::Truncated);
            }
            Ok(Located { off, len })
        };
        let v = read_ptr(at + 16).ok_or(InfoError::Truncated)?;
        let m = read_ptr(at + 16 + p).ok_or(InfoError::Truncated)?;
        (string_at(v)?, string_at(m)?)
    };
    let vbytes = &file[version.off..version.off + version.len];
    let mi = (modinfo.len > 0).then(|| parse_modinfo(file, modinfo));
    let path_span = mi.as_ref().and_then(|m| m.path_span);
    Ok(BuildInfo {
        offset: at as u64,
        ptr_size,
        big_endian,
        inline,
        version: (version.len > 0).then(|| {
            Handle::from_raw_bytes(
                HandleKind::Str,
                HandleLoc::FileOff(version.off as u64),
                vbytes,
            )
        }),
        go_version: parse_go_version(vbytes),
        modinfo: mi,
        path_span,
    })
}

/// Find the buildinfo header by scanning 16-byte aligned offsets.
pub fn scan(file: &[u8]) -> Option<usize> {
    (0..file.len().saturating_sub(HEADER_LEN))
        .step_by(16)
        .find(|&i| &file[i..i + 14] == MAGIC)
}

fn write_module(j: &mut JsonOut, m: &Module) {
    j.begin_obj();
    j.field_handle("path", m.path.as_ref());
    j.field_handle("version", m.version.as_ref());
    j.field_handle("sum", m.sum.as_ref());
    j.field_bool("replaced", m.replaced);
    j.end_obj();
}

impl BuildInfo {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_u64("offset", self.offset);
        j.field_u64("ptr_size", u64::from(self.ptr_size));
        j.field_bool("big_endian", self.big_endian);
        j.field_bool("inline", self.inline);
        j.field_handle("version", self.version.as_ref());
        j.key("go_version");
        match self.go_version {
            Some((a, b, c)) => {
                j.begin_arr();
                j.u64(u64::from(a));
                j.u64(u64::from(b));
                j.u64(u64::from(c));
                j.end_arr();
            }
            None => j.null(),
        }
        j.key("modinfo");
        match &self.modinfo {
            None => j.null(),
            Some(m) => {
                j.begin_obj();
                j.field_u64("len", m.len);
                j.field_bool("sentinels", m.sentinels);
                j.field_handle("path", m.path.as_ref());
                j.key("main");
                match &m.main {
                    Some(md) => write_module(j, md),
                    None => j.null(),
                }
                j.key("deps");
                j.begin_arr();
                for d in &m.deps {
                    write_module(j, d);
                }
                j.end_arr();
                j.key("settings");
                j.begin_arr();
                for s in &m.settings {
                    j.begin_obj();
                    j.field_name("key", s.key.as_str());
                    if s.key_handle.is_some() {
                        j.field_handle("key_handle", s.key_handle.as_ref());
                    }
                    j.field_handle("value", s.value.as_ref());
                    if let Some(f) = s.flag {
                        j.field_bool("flag", f);
                    }
                    if let Some(p) = s.platform {
                        j.field_name("platform", p);
                    }
                    j.end_obj();
                }
                j.end_arr();
                j.field_u64("unknown_lines", u64::from(m.unknown_lines));
                j.end_obj();
            }
        }
        j.end_obj();
    }
}

/// Encode an inline (Go 1.18+) buildinfo blob (fixture builder).
pub fn build_inline(version: &[u8], modinfo: &[u8]) -> Vec<u8> {
    let mut b = MAGIC.to_vec();
    b.push(8);
    b.push(2);
    b.resize(HEADER_LEN, 0);
    let mut put = |s: &[u8]| {
        let mut n = s.len() as u64;
        loop {
            let c = (n & 0x7f) as u8;
            n >>= 7;
            b.push(if n > 0 { c | 0x80 } else { c });
            if n == 0 {
                break;
            }
        }
        b.extend_from_slice(s);
    };
    put(version);
    let mut wrapped = MODINFO_START.to_vec();
    wrapped.extend_from_slice(modinfo);
    wrapped.extend_from_slice(MODINFO_END);
    put(&wrapped);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODINFO: &[u8] = b"path\texample.com/app\nmod\texample.com/app\t(devel)\t\ndep\tgolang.org/x/sys\tv0.20.0\th1:abc=\n=>\t../sys\t\t\nbuild\t-compiler=gc\nbuild\tCGO_ENABLED=0\nbuild\tGOOS=linux\nbuild\tGOARCH=arm64\nbuild\tCUSTOM_KEY=x\nweird\tline\n";

    #[test]
    fn parses_inline_buildinfo() {
        let mut file = vec![0u8; 48];
        file.extend_from_slice(&build_inline(b"go1.22.3", MODINFO));
        let at = scan(&file).unwrap();
        assert_eq!(at, 48);
        let bi = parse(&file, at, &|_| None).unwrap();
        assert!(bi.inline);
        assert_eq!(bi.go_version, Some((1, 22, 3)));
        let m = bi.modinfo.as_ref().unwrap();
        assert!(m.sentinels);
        assert!(m.path.is_some());
        assert_eq!(m.deps.len(), 1);
        assert!(m.deps[0].replaced);
        assert_eq!(m.settings.len(), 5);
        assert_eq!(m.settings[1].flag, Some(false));
        assert_eq!(m.settings[2].platform, Some("linux"));
        assert_eq!(m.settings[3].platform, Some("arm64"));
        assert_eq!(m.settings[4].key, SettingKey::Other);
        assert!(m.settings[4].key_handle.is_some());
        assert_eq!(m.unknown_lines, 1);
        let s = bi.path_span.unwrap();
        assert_eq!(&file[s.off..s.off + s.len], b"example.com/app");
        let mut j = JsonOut::new();
        bi.write_json(&mut j);
        let out = j.into_string();
        assert!(!out.contains("example.com") && !out.contains("CUSTOM") && !out.contains("go1.22"));
        assert!(out.contains("\"platform\":\"linux\""));
    }

    #[test]
    fn parses_pointer_buildinfo() {
        // Layout: header at 0, string headers at 0x40, bytes at 0x80.
        let mut file = MAGIC.to_vec();
        file.push(8);
        file.push(0);
        file.resize(0x100, 0);
        let va = |off: u64| 0x1000_0000 + off;
        file[16..24].copy_from_slice(&va(0x40).to_le_bytes());
        file[24..32].copy_from_slice(&va(0x50).to_le_bytes());
        file[0x40..0x48].copy_from_slice(&va(0x80).to_le_bytes());
        file[0x48..0x50].copy_from_slice(&6u64.to_le_bytes());
        file[0x50..0x58].copy_from_slice(&va(0x90).to_le_bytes());
        file[0x58..0x60].copy_from_slice(&0u64.to_le_bytes());
        file[0x80..0x86].copy_from_slice(b"go1.17");
        let map = |v: u64| {
            v.checked_sub(0x1000_0000)
                .map(|o| o as usize)
                .filter(|&o| o < 0x100)
        };
        let bi = parse(&file, 0, &map).unwrap();
        assert!(!bi.inline);
        assert_eq!(bi.go_version, Some((1, 17, 0)));
        assert!(bi.modinfo.is_none());
        assert_eq!(parse(&file, 0, &|_| None).unwrap_err(), InfoError::Unmapped);
    }

    #[test]
    fn version_parser_is_strict() {
        assert_eq!(parse_go_version(b"go1.21"), Some((1, 21, 0)));
        assert_eq!(parse_go_version(b"go1.23rc1"), Some((1, 23, 0)));
        assert_eq!(
            parse_go_version(b"go1.24.1 X:nocoverageredesign"),
            Some((1, 24, 1))
        );
        assert_eq!(parse_go_version(b"devel go1.22"), None);
        assert_eq!(parse_go_version(b"go1"), None);
        assert_eq!(parse_go_version(b"go1.2.3.4"), None);
        assert_eq!(
            parse(b"short", 0, &|_| None).unwrap_err(),
            InfoError::Truncated
        );
        assert_eq!(
            parse(&[0u8; 40], 0, &|_| None).unwrap_err(),
            InfoError::BadMagic
        );
    }
}
