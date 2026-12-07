#![forbid(unsafe_code)]

//! Clean-room Node.js single executable application (SEA) reader (§8.3
//! component 4; see `PROVENANCE.md`).
//!
//! A SEA binary carries the fuse string `NODE_SEA_FUSE_<hash>` followed by
//! `:0` or `:1`, and a resource or section named `NODE_SEA_BLOB` (ELF note,
//! Mach-O `__NODE_SEA,__NODE_SEA_BLOB`, or PE resource). The blob starts with
//! the magic `0x0143da20`, a flags word, and length-prefixed (`u64`) string
//! views: code path, main script or snapshot, optional code cache, optional
//! assets, optional exec arguments. Every string view becomes a handle or a
//! length plus SHA-256.

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::sha256;

use crate::fuses::find_all;
use crate::out::JsonOut;

pub const FUSE: &[u8] = b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2";
pub const RESOURCE: &[u8] = b"NODE_SEA_BLOB";
pub const MAGIC: u32 = 0x0143_da20;

pub const FLAG_DISABLE_WARNING: u32 = 1 << 0;
pub const FLAG_USE_SNAPSHOT: u32 = 1 << 1;
pub const FLAG_USE_CODE_CACHE: u32 = 1 << 2;
pub const FLAG_INCLUDE_ASSETS: u32 = 1 << 3;
pub const FLAG_INCLUDE_EXEC_ARGV: u32 = 1 << 4;
const KNOWN_FLAGS: u32 = 0x1f;

/// Upper bound on assets and exec arguments.
pub const MAX_ITEMS: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuseArm {
    Absent,
    Unarmed,
    Armed,
    Unknown,
}

impl FuseArm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Unarmed => "unarmed",
            Self::Armed => "armed",
            Self::Unknown => "unknown",
        }
    }
}

/// One length-prefixed string view inside the blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct View {
    pub offset: u64,
    pub len: u64,
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    pub offset: u64,
    pub flags: u32,
    pub unknown_flags: u32,
    pub code_path: Handle,
    pub main: View,
    pub code_cache: Option<View>,
    /// `(key handle, value view)` per asset.
    pub assets: Vec<(Handle, View)>,
    pub exec_argv: Vec<Handle>,
    pub len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sea {
    pub fuse: FuseArm,
    pub resource_names: u32,
    pub blob: Option<Blob>,
}

struct Cur<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Cur<'a> {
    fn u32(&mut self) -> Option<u32> {
        let s = self.b.get(self.pos..self.pos.checked_add(4)?)?;
        self.pos += 4;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u64(&mut self) -> Option<u64> {
        let s = self.b.get(self.pos..self.pos.checked_add(8)?)?;
        self.pos += 8;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Some(u64::from_le_bytes(a))
    }

    fn view(&mut self) -> Option<(usize, &'a [u8])> {
        let len = usize::try_from(self.u64()?).ok()?;
        let start = self.pos;
        let s = self.b.get(start..start.checked_add(len)?)?;
        self.pos += len;
        Some((start, s))
    }
}

fn to_view(base: usize, (off, s): (usize, &[u8])) -> View {
    View {
        offset: (base + off) as u64,
        len: s.len() as u64,
        sha256: sha256(s),
    }
}

/// Parse a SEA blob that starts at `at` in `file`.
pub fn parse_blob(file: &[u8], at: usize) -> Option<Blob> {
    let mut c = Cur { b: file, pos: at };
    if c.u32()? != MAGIC {
        return None;
    }
    let flags = c.u32()?;
    let (path_off, path) = c.view()?;
    if path.is_empty() || path.len() > 4096 {
        return None;
    }
    let code_path =
        Handle::from_raw_bytes(HandleKind::Str, HandleLoc::FileOff(path_off as u64), path);
    let main = to_view(0, c.view()?);
    let code_cache = if flags & FLAG_USE_CODE_CACHE != 0 {
        Some(to_view(0, c.view()?))
    } else {
        None
    };
    let mut assets = Vec::new();
    if flags & FLAG_INCLUDE_ASSETS != 0 {
        let n = c.u64()?;
        if n > MAX_ITEMS {
            return None;
        }
        for _ in 0..n {
            let (ko, k) = c.view()?;
            let key = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::FileOff(ko as u64), k);
            assets.push((key, to_view(0, c.view()?)));
        }
    }
    let mut exec_argv = Vec::new();
    if flags & FLAG_INCLUDE_EXEC_ARGV != 0 {
        let n = c.u64()?;
        if n > MAX_ITEMS {
            return None;
        }
        for _ in 0..n {
            let (ao, a) = c.view()?;
            exec_argv.push(Handle::from_raw_bytes(
                HandleKind::Str,
                HandleLoc::FileOff(ao as u64),
                a,
            ));
        }
    }
    Some(Blob {
        offset: at as u64,
        flags,
        unknown_flags: flags & !KNOWN_FLAGS,
        code_path,
        main,
        code_cache,
        assets,
        exec_argv,
        len: (c.pos - at) as u64,
    })
}

/// Detect the SEA fuse, resource name, and blob in an executable.
pub fn scan(file: &[u8]) -> Option<Sea> {
    let fuse_hits = find_all(file, FUSE, 4);
    let fuse = match fuse_hits.first() {
        None => FuseArm::Absent,
        Some(&at) => match file.get(at + FUSE.len()..at + FUSE.len() + 2) {
            Some(b":0") => FuseArm::Unarmed,
            Some(b":1") => FuseArm::Armed,
            _ => FuseArm::Unknown,
        },
    };
    let resource_names = find_all(file, RESOURCE, 64).len() as u32;
    let magic = MAGIC.to_le_bytes();
    let blob = find_all(file, &magic, 256)
        .into_iter()
        .find_map(|at| parse_blob(file, at));
    if fuse == FuseArm::Absent && resource_names == 0 && blob.is_none() {
        return None;
    }
    Some(Sea {
        fuse,
        resource_names,
        blob,
    })
}

fn write_view(j: &mut JsonOut, v: &View) {
    j.begin_obj();
    j.field_u64("offset", v.offset);
    j.field_u64("len", v.len);
    j.field_digest("sha256", &v.sha256);
    j.end_obj();
}

impl Sea {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_name("fuse", self.fuse.as_str());
        j.field_u64("resource_names", u64::from(self.resource_names));
        j.key("blob");
        match &self.blob {
            None => j.null(),
            Some(b) => {
                j.begin_obj();
                j.field_u64("offset", b.offset);
                j.field_u64("len", b.len);
                j.field_u64("flags", u64::from(b.flags));
                j.field_u64("unknown_flags", u64::from(b.unknown_flags));
                j.field_bool("snapshot", b.flags & FLAG_USE_SNAPSHOT != 0);
                j.field_bool("warning_disabled", b.flags & FLAG_DISABLE_WARNING != 0);
                j.field_handle("code_path", Some(&b.code_path));
                j.key("main");
                write_view(j, &b.main);
                j.key("code_cache");
                match &b.code_cache {
                    Some(v) => write_view(j, v),
                    None => j.null(),
                }
                j.key("assets");
                j.begin_arr();
                for (k, v) in &b.assets {
                    j.begin_obj();
                    j.field_handle("key", Some(k));
                    j.key("value");
                    write_view(j, v);
                    j.end_obj();
                }
                j.end_arr();
                j.key("exec_argv");
                j.begin_arr();
                for a in &b.exec_argv {
                    j.handle(a);
                }
                j.end_arr();
                j.end_obj();
            }
        }
        j.end_obj();
    }
}

/// Encode a SEA blob (fixture builder for tests).
pub fn build_blob(
    flags: u32,
    path: &[u8],
    main: &[u8],
    assets: &[(&[u8], &[u8])],
    argv: &[&[u8]],
) -> Vec<u8> {
    let mut b = Vec::new();
    let view = |b: &mut Vec<u8>, s: &[u8]| {
        b.extend_from_slice(&(s.len() as u64).to_le_bytes());
        b.extend_from_slice(s);
    };
    b.extend_from_slice(&MAGIC.to_le_bytes());
    b.extend_from_slice(&flags.to_le_bytes());
    view(&mut b, path);
    view(&mut b, main);
    if flags & FLAG_USE_CODE_CACHE != 0 {
        view(&mut b, b"\xc0\xde");
    }
    if flags & FLAG_INCLUDE_ASSETS != 0 {
        b.extend_from_slice(&(assets.len() as u64).to_le_bytes());
        for (k, v) in assets {
            view(&mut b, k);
            view(&mut b, v);
        }
    }
    if flags & FLAG_INCLUDE_EXEC_ARGV != 0 {
        b.extend_from_slice(&(argv.len() as u64).to_le_bytes());
        for a in argv {
            view(&mut b, a);
        }
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_blob_with_assets_and_argv() {
        let flags = FLAG_DISABLE_WARNING
            | FLAG_USE_CODE_CACHE
            | FLAG_INCLUDE_ASSETS
            | FLAG_INCLUDE_EXEC_ARGV;
        let blob = build_blob(
            flags,
            b"/app/main.js",
            b"require('x')",
            &[(b"a.txt", b"AAA")],
            &[b"--max-old-space-size=8"],
        );
        let mut file = b"\x7fELF....".to_vec();
        file.extend_from_slice(FUSE);
        file.extend_from_slice(b":1");
        file.extend_from_slice(b"..NODE_SEA_BLOB..");
        let at = file.len();
        file.extend_from_slice(&blob);
        let sea = scan(&file).unwrap();
        assert_eq!(sea.fuse, FuseArm::Armed);
        assert_eq!(sea.resource_names, 1);
        let b = sea.blob.unwrap();
        assert_eq!(b.offset, at as u64);
        assert_eq!(b.len, blob.len() as u64);
        assert_eq!(b.main.len, 12);
        assert_eq!(b.main.sha256, sha256(b"require('x')"));
        assert!(b.code_cache.is_some());
        assert_eq!(b.assets.len(), 1);
        assert_eq!(b.exec_argv.len(), 1);
        assert_eq!(b.unknown_flags, 0);
    }

    #[test]
    fn unarmed_fuse_and_truncated_blob() {
        let mut file = FUSE.to_vec();
        file.extend_from_slice(b":0");
        let mut blob = build_blob(0, b"m.js", b"1+1", &[], &[]);
        blob.truncate(blob.len() - 1);
        file.extend_from_slice(&blob);
        let sea = scan(&file).unwrap();
        assert_eq!(sea.fuse, FuseArm::Unarmed);
        assert!(sea.blob.is_none());
        assert!(scan(b"plain file").is_none());
    }
}
