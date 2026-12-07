#![forbid(unsafe_code)]

//! Clean-room Bun and Deno standalone-executable readers (§8.3 component 4;
//! see `PROVENANCE.md`).
//!
//! Bun appends its module graph, an `Offsets` record, and the trailer
//! `"\n---- Bun! ----\n"`. The module list holds fixed-size records whose
//! `StringPointer {offset: u32, length: u32}` fields point into the graph.
//! Because the record sizes changed between Bun releases, the reader tries
//! each known size and keeps the first one whose every pointer is in bounds.
//!
//! Deno (before its `libsui` section format) appends the magic `d3n0l4nd`
//! followed by big-endian `u64` positions of its payload segments. Newer Deno
//! stores the payload in a section named `d3n0l4nd`; the reader reports that
//! marker without parsing the section.

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::sha256;

use crate::fuses::find_all;
use crate::out::JsonOut;

pub const BUN_TRAILER: &[u8; 16] = b"\n---- Bun! ----\n";
pub const DENO_MAGIC: &[u8; 8] = b"d3n0l4nd";
/// Bun module record sizes seen across releases, oldest first.
pub const BUN_RECORD_SIZES: [usize; 4] = [36, 44, 52, 60];
pub const MAX_MODULES: usize = 100_000;

fn u32le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64le(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_le_bytes(a))
}

fn u64be(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_be_bytes(a))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slice {
    pub offset: u64,
    pub len: u64,
    pub sha256: [u8; 32],
}

impl Slice {
    fn of(file: &[u8], start: usize, len: usize) -> Self {
        Self {
            offset: start as u64,
            len: len as u64,
            sha256: sha256(&file[start..start + len]),
        }
    }

    fn write(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_u64("offset", self.offset);
        j.field_u64("len", self.len);
        j.field_digest("sha256", &self.sha256);
        j.end_obj();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BunModule {
    pub name: Handle,
    pub contents: Slice,
    pub sourcemap_len: u64,
    pub bytecode_len: u64,
    pub encoding: u8,
    pub loader: u8,
    pub module_format: u8,
    pub side: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bun {
    pub trailer_offset: u64,
    pub offsets_size: u8,
    pub graph_offset: u64,
    pub graph_len: u64,
    pub record_size: u8,
    pub entry_point: u32,
    pub modules: Vec<BunModule>,
    /// The trailer was found but no layout decoded.
    pub undecoded: bool,
}

struct Graph<'a> {
    file: &'a [u8],
    base: usize,
    len: usize,
}

impl Graph<'_> {
    /// Absolute range of a `StringPointer` at `rec + at`.
    fn ptr(&self, rec: usize, at: usize) -> Option<(usize, usize)> {
        let off = u32le(self.file, rec + at)? as usize;
        let len = u32le(self.file, rec + at + 4)? as usize;
        if off.checked_add(len)? > self.len {
            return None;
        }
        Some((self.base + off, len))
    }

    fn modules(&self, list: (usize, usize), size: usize) -> Option<Vec<BunModule>> {
        let (start, len) = list;
        if len == 0 || len % size != 0 || len / size > MAX_MODULES {
            return None;
        }
        let mut out = Vec::with_capacity(len / size);
        for i in 0..len / size {
            let rec = start + i * size;
            let (no, nl) = self.ptr(rec, 0)?;
            let (co, cl) = self.ptr(rec, 8)?;
            let (_, sl) = self.ptr(rec, 16)?;
            let (_, bl) = self.ptr(rec, 24)?;
            if nl == 0 {
                return None;
            }
            let tail = self.file.get(rec + 32..rec + 36)?;
            out.push(BunModule {
                name: Handle::from_raw_bytes(
                    HandleKind::Str,
                    HandleLoc::FileOff(no as u64),
                    &self.file[no..no + nl],
                ),
                contents: Slice::of(self.file, co, cl),
                sourcemap_len: sl as u64,
                bytecode_len: bl as u64,
                encoding: tail[0],
                loader: tail[1],
                module_format: tail[2],
                side: tail[3],
            });
        }
        Some(out)
    }
}

/// Decode a Bun standalone graph whose trailer is the last occurrence in `file`.
pub fn scan_bun(file: &[u8]) -> Option<Bun> {
    let t = *find_all(file, BUN_TRAILER, 64).last()?;
    let mut bun = Bun {
        trailer_offset: t as u64,
        offsets_size: 0,
        graph_offset: 0,
        graph_len: 0,
        record_size: 0,
        entry_point: 0,
        modules: Vec::new(),
        undecoded: true,
    };
    for offsets_size in [32usize, 24] {
        let Some(o) = t.checked_sub(offsets_size) else {
            continue;
        };
        let Some(byte_count) = u64le(file, o).and_then(|n| usize::try_from(n).ok()) else {
            continue;
        };
        let Some(base) = o.checked_sub(byte_count) else {
            continue;
        };
        let g = Graph {
            file,
            base,
            len: byte_count,
        };
        let Some(list) = g.ptr(o, 8) else {
            continue;
        };
        let entry = u32le(file, o + 16).unwrap_or(u32::MAX);
        for size in BUN_RECORD_SIZES {
            if let Some(mods) = g.modules(list, size)
                && (entry as usize) < mods.len()
            {
                bun.offsets_size = offsets_size as u8;
                bun.graph_offset = base as u64;
                bun.graph_len = byte_count as u64;
                bun.record_size = size as u8;
                bun.entry_point = entry;
                bun.modules = mods;
                bun.undecoded = false;
                return Some(bun);
            }
        }
    }
    Some(bun)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenoLayout {
    /// `magic` + 4 positions (Deno 1.3x to 1.4x).
    Trailer40,
    /// `magic` + 2 positions (older Deno).
    Trailer24,
    /// Only a `d3n0l4nd` section name or marker (libsui).
    SectionMarker,
}

impl DenoLayout {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trailer40 => "trailer40",
            Self::Trailer24 => "trailer24",
            Self::SectionMarker => "section_marker",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Eszip {
    V2,
    Legacy,
    Unknown,
}

impl Eszip {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V2 => "eszip_v2",
            Self::Legacy => "eszip_legacy",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deno {
    pub layout: DenoLayout,
    pub markers: u32,
    pub trailer_offset: Option<u64>,
    /// Payload segments in file order: eszip, metadata, then (40-byte layout)
    /// the two npm segments.
    pub segments: Vec<Slice>,
    pub eszip: Eszip,
}

const DENO_ROLES: [&str; 4] = ["eszip", "metadata", "npm_vfs", "npm_files"];

pub fn scan_deno(file: &[u8]) -> Option<Deno> {
    let markers = find_all(file, DENO_MAGIC, 64).len() as u32;
    if markers == 0 {
        return None;
    }
    for (layout, n) in [(DenoLayout::Trailer40, 4usize), (DenoLayout::Trailer24, 2)] {
        let size = 8 + 8 * n;
        let Some(t) = file.len().checked_sub(size) else {
            continue;
        };
        if &file[t..t + 8] != DENO_MAGIC {
            continue;
        }
        let mut pos = Vec::with_capacity(n + 1);
        for i in 0..n {
            match u64be(file, t + 8 + 8 * i).and_then(|v| usize::try_from(v).ok()) {
                Some(v) => pos.push(v),
                None => break,
            }
        }
        pos.push(t);
        if pos.len() != n + 1 || pos.windows(2).any(|w| w[0] > w[1]) {
            continue;
        }
        let segments: Vec<Slice> = pos
            .windows(2)
            .map(|w| Slice::of(file, w[0], w[1] - w[0]))
            .collect();
        let head = &file[pos[0]..pos[1]];
        let eszip = if head.starts_with(b"ESZIP") {
            Eszip::V2
        } else if head.first() == Some(&b'{') {
            Eszip::Legacy
        } else {
            Eszip::Unknown
        };
        return Some(Deno {
            layout,
            markers,
            trailer_offset: Some(t as u64),
            segments,
            eszip,
        });
    }
    Some(Deno {
        layout: DenoLayout::SectionMarker,
        markers,
        trailer_offset: None,
        segments: Vec::new(),
        eszip: Eszip::Unknown,
    })
}

impl Bun {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_u64("trailer_offset", self.trailer_offset);
        j.field_bool("decoded", !self.undecoded);
        j.field_u64("offsets_size", u64::from(self.offsets_size));
        j.field_u64("graph_offset", self.graph_offset);
        j.field_u64("graph_len", self.graph_len);
        j.field_u64("record_size", u64::from(self.record_size));
        j.field_u64("entry_point", u64::from(self.entry_point));
        j.key("modules");
        j.begin_arr();
        for m in &self.modules {
            j.begin_obj();
            j.field_handle("name", Some(&m.name));
            j.key("contents");
            m.contents.write(j);
            j.field_u64("sourcemap_len", m.sourcemap_len);
            j.field_u64("bytecode_len", m.bytecode_len);
            j.field_u64("encoding", u64::from(m.encoding));
            j.field_u64("loader", u64::from(m.loader));
            j.field_u64("module_format", u64::from(m.module_format));
            j.field_u64("side", u64::from(m.side));
            j.end_obj();
        }
        j.end_arr();
        j.end_obj();
    }
}

impl Deno {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_name("layout", self.layout.as_str());
        j.field_u64("markers", u64::from(self.markers));
        j.key("trailer_offset");
        match self.trailer_offset {
            Some(t) => j.u64(t),
            None => j.null(),
        }
        j.field_name("payload", self.eszip.as_str());
        j.key("segments");
        j.begin_arr();
        for (i, s) in self.segments.iter().enumerate() {
            j.begin_obj();
            j.field_name("role", DENO_ROLES[i.min(3)]);
            j.key("slice");
            s.write(j);
            j.end_obj();
        }
        j.end_arr();
        j.end_obj();
    }
}

/// Build a Bun standalone payload (fixture builder for tests).
pub fn build_bun(modules: &[(&[u8], &[u8])], record_size: usize, offsets_size: usize) -> Vec<u8> {
    let mut data = Vec::new();
    let mut ptrs = Vec::new();
    for (name, contents) in modules {
        let n = (data.len() as u32, name.len() as u32);
        data.extend_from_slice(name);
        let c = (data.len() as u32, contents.len() as u32);
        data.extend_from_slice(contents);
        ptrs.push((n, c));
    }
    let list_off = data.len() as u32;
    for (n, c) in &ptrs {
        let mut rec = Vec::new();
        for (o, l) in [*n, *c, (0, 0), (0, 0)] {
            rec.extend_from_slice(&o.to_le_bytes());
            rec.extend_from_slice(&l.to_le_bytes());
        }
        rec.extend_from_slice(&[0, 1, 2, 0]);
        rec.resize(record_size, 0);
        data.extend_from_slice(&rec);
    }
    let list_len = (data.len() as u32) - list_off;
    let mut out = data.clone();
    let mut offs = Vec::new();
    offs.extend_from_slice(&(data.len() as u64).to_le_bytes());
    offs.extend_from_slice(&list_off.to_le_bytes());
    offs.extend_from_slice(&list_len.to_le_bytes());
    offs.extend_from_slice(&0u32.to_le_bytes());
    offs.resize(offsets_size, 0);
    out.extend_from_slice(&offs);
    out.extend_from_slice(BUN_TRAILER);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_bun_graph_for_each_layout() {
        for (rec, offs) in [(36, 24), (44, 32), (52, 32)] {
            let mut file = b"\x7fELF-host-binary".to_vec();
            let graph_at = file.len();
            file.extend_from_slice(&build_bun(
                &[(b"/$bunfs/root/a.js", b"console.log(1)"), (b"b.js", b"2")],
                rec,
                offs,
            ));
            let bun = scan_bun(&file).unwrap();
            assert!(!bun.undecoded, "rec {rec} offs {offs}");
            assert_eq!(bun.graph_offset, graph_at as u64);
            assert_eq!(bun.modules.len(), 2);
            assert_eq!(bun.modules[0].contents.sha256, sha256(b"console.log(1)"));
            assert_eq!(bun.modules[1].contents.len, 1);
        }
    }

    #[test]
    fn bun_trailer_without_valid_graph() {
        let mut file = vec![0xffu8; 64];
        file.extend_from_slice(BUN_TRAILER);
        let bun = scan_bun(&file).unwrap();
        assert!(bun.undecoded);
        assert!(scan_bun(b"nothing").is_none());
    }

    #[test]
    fn decodes_deno_trailers() {
        let mut file = b"host".to_vec();
        let eszip = file.len() as u64;
        file.extend_from_slice(b"ESZIP2.3 payload");
        let meta = file.len() as u64;
        file.extend_from_slice(b"{\"argv\":[]}");
        let vfs = file.len() as u64;
        file.extend_from_slice(b"vfs");
        let files = file.len() as u64;
        file.extend_from_slice(b"npm");
        file.extend_from_slice(DENO_MAGIC);
        for p in [eszip, meta, vfs, files] {
            file.extend_from_slice(&p.to_be_bytes());
        }
        let d = scan_deno(&file).unwrap();
        assert_eq!(d.layout, DenoLayout::Trailer40);
        assert_eq!(d.eszip, Eszip::V2);
        assert_eq!(d.segments.len(), 4);
        assert_eq!(d.segments[1].len, 11);

        let mut old = b"{\"modules\":1}".to_vec();
        old.extend_from_slice(b"meta");
        old.extend_from_slice(DENO_MAGIC);
        old.extend_from_slice(&0u64.to_be_bytes());
        old.extend_from_slice(&13u64.to_be_bytes());
        let d = scan_deno(&old).unwrap();
        assert_eq!(d.layout, DenoLayout::Trailer24);
        assert_eq!(d.eszip, Eszip::Legacy);

        let d = scan_deno(b".section d3n0l4nd ...").unwrap();
        assert_eq!(d.layout, DenoLayout::SectionMarker);
        assert!(scan_deno(b"no deno").is_none());
    }
}
