#![forbid(unsafe_code)]

//! Clean-room ASAR archive reader (§8.3 component 4; see `PROVENANCE.md`).
//!
//! Layout: a Chromium `Pickle` holding the header size, then a `Pickle` holding
//! one JSON string, then the file data. Every entry name and link target
//! becomes a canonical handle at its file offset in the JSON header. Member
//! data is returned as a bounded slice of the archive with its SHA-256; the
//! reader never joins target-controlled names into host paths.

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::sha256;

use crate::json::{self, JsonError, Span, Value};
use crate::out::JsonOut;

/// Maximum JSON header size.
pub const MAX_HEADER: usize = 64 << 20;
/// Maximum number of entries (files, directories, links).
pub const MAX_ENTRIES: usize = 200_000;
/// Maximum directory depth.
pub const MAX_DEPTH: usize = 48;

/// Closed ASAR error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsarError {
    NotAsar,
    HeaderTooLarge,
    HeaderOutOfBounds,
    Json(JsonError),
    MissingFiles,
    TooManyEntries,
}

impl AsarError {
    pub const fn code(self) -> u64 {
        match self {
            Self::NotAsar => 1,
            Self::HeaderTooLarge => 2,
            Self::HeaderOutOfBounds => 3,
            Self::Json(e) => 100 + e.code(),
            Self::MissingFiles => 4,
            Self::TooManyEntries => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Dir,
    File,
    Link,
}

impl EntryKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dir => "dir",
            Self::File => "file",
            Self::Link => "link",
        }
    }
}

/// Result of checking the optional per-file `integrity` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Integrity {
    Absent,
    Match,
    Mismatch,
    UnsupportedAlgorithm,
    NotChecked,
}

impl Integrity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Match => "match",
            Self::Mismatch => "mismatch",
            Self::UnsupportedAlgorithm => "unsupported_algorithm",
            Self::NotChecked => "not_checked",
        }
    }
}

/// Where a file's bytes are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Data {
    /// Inside the archive at this absolute range, with its SHA-256.
    Packed {
        offset: u64,
        size: u64,
        sha256: [u8; 32],
    },
    /// Stored next to the archive in `app.asar.unpacked`.
    Unpacked { size: u64 },
    /// The declared range falls outside the archive.
    OutOfBounds { size: u64 },
    /// Size or offset missing or malformed.
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub kind: EntryKind,
    /// Index of the parent directory entry; `None` at the root.
    pub parent: Option<u32>,
    pub depth: u32,
    /// Handle of the raw entry name (JSON key bytes) at its file offset.
    pub name: Handle,
    /// Raw name span relative to the JSON header (for in-worker use only).
    pub name_span: Span,
    pub executable: bool,
    pub data: Option<Data>,
    pub integrity: Integrity,
    /// Handle of a link target, for `Link` entries.
    pub link: Option<Handle>,
    /// A link target that is absolute or climbs out of the archive.
    pub link_escapes: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Archive {
    pub header_offset: u64,
    pub header_len: u64,
    pub data_base: u64,
    pub entries: Vec<Entry>,
    /// Names rejected by the traversal check (`""`, `.`, `..`, `/`, `\`, NUL).
    pub unsafe_names: u32,
    pub duplicate_names: u32,
    pub malformed_entries: u32,
    pub depth_exceeded: u32,
}

impl Archive {
    pub fn count(&self, kind: EntryKind) -> usize {
        self.entries.iter().filter(|e| e.kind == kind).count()
    }

    /// Bytes of a packed member, already bounds-checked at parse time.
    pub fn member<'a>(&self, file: &'a [u8], idx: usize) -> Option<&'a [u8]> {
        match self.entries.get(idx)?.data? {
            Data::Packed { offset, size, .. } => {
                let start = usize::try_from(offset).ok()?;
                let end = start.checked_add(usize::try_from(size).ok()?)?;
                file.get(start..end)
            }
            _ => None,
        }
    }

    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_u64("header_offset", self.header_offset);
        j.field_u64("header_len", self.header_len);
        j.field_u64("data_base", self.data_base);
        j.field_u64("dirs", self.count(EntryKind::Dir) as u64);
        j.field_u64("files", self.count(EntryKind::File) as u64);
        j.field_u64("links", self.count(EntryKind::Link) as u64);
        j.field_u64("unsafe_names", u64::from(self.unsafe_names));
        j.field_u64("duplicate_names", u64::from(self.duplicate_names));
        j.field_u64("malformed_entries", u64::from(self.malformed_entries));
        j.field_u64("depth_exceeded", u64::from(self.depth_exceeded));
        j.key("entries");
        j.begin_arr();
        for e in &self.entries {
            j.begin_obj();
            j.field_name("kind", e.kind.as_str());
            j.key("parent");
            match e.parent {
                Some(p) => j.u64(u64::from(p)),
                None => j.null(),
            }
            j.field_u64("depth", u64::from(e.depth));
            j.field_handle("name", Some(&e.name));
            if e.kind == EntryKind::File {
                j.field_bool("executable", e.executable);
                j.field_name("integrity", e.integrity.as_str());
                match e.data {
                    Some(Data::Packed {
                        offset,
                        size,
                        sha256,
                    }) => {
                        j.field_name("storage", "packed");
                        j.field_u64("offset", offset);
                        j.field_u64("size", size);
                        j.field_digest("sha256", &sha256);
                    }
                    Some(Data::Unpacked { size }) => {
                        j.field_name("storage", "unpacked");
                        j.field_u64("size", size);
                    }
                    Some(Data::OutOfBounds { size }) => {
                        j.field_name("storage", "out_of_bounds");
                        j.field_u64("size", size);
                    }
                    Some(Data::Malformed) | None => j.field_name("storage", "malformed"),
                }
            }
            if e.kind == EntryKind::Link {
                j.field_handle("target", e.link.as_ref());
                j.field_bool("escapes", e.link_escapes);
            }
            j.end_obj();
        }
        j.end_arr();
        j.end_obj();
    }
}

fn u32le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Cheap check for the ASAR pickle prefix.
pub fn looks_like_asar(file: &[u8]) -> bool {
    u32le(file, 0) == Some(4)
        && u32le(file, 4).is_some_and(|n| n >= 8)
        && u32le(file, 12).is_some_and(|n| n > 0)
        && file.get(16) == Some(&b'{')
}

/// Parse an ASAR archive that starts at offset 0 of `file`.
pub fn parse(file: &[u8]) -> Result<Archive, AsarError> {
    if u32le(file, 0) != Some(4) {
        return Err(AsarError::NotAsar);
    }
    let pickle_size = u32le(file, 4).ok_or(AsarError::NotAsar)? as usize;
    let _payload = u32le(file, 8).ok_or(AsarError::NotAsar)?;
    let json_len = u32le(file, 12).ok_or(AsarError::NotAsar)? as usize;
    if json_len > MAX_HEADER {
        return Err(AsarError::HeaderTooLarge);
    }
    let json_end = 16usize
        .checked_add(json_len)
        .ok_or(AsarError::HeaderOutOfBounds)?;
    let data_base = 8usize
        .checked_add(pickle_size)
        .ok_or(AsarError::HeaderOutOfBounds)?;
    if json_end > data_base || data_base > file.len() {
        return Err(AsarError::HeaderOutOfBounds);
    }
    let header = &file[16..json_end];
    let root = json::parse(header).map_err(AsarError::Json)?;
    let files = root.get(header, b"files").ok_or(AsarError::MissingFiles)?;
    let mut w = Walker {
        file,
        header,
        header_base: 16,
        data_base: data_base as u64,
        ar: Archive {
            header_offset: 16,
            header_len: json_len as u64,
            data_base: data_base as u64,
            ..Archive::default()
        },
    };
    w.dir(files, None, 0)?;
    Ok(w.ar)
}

struct Walker<'a> {
    file: &'a [u8],
    header: &'a [u8],
    header_base: u64,
    data_base: u64,
    ar: Archive,
}

/// Rejects names that could escape a directory when joined into a path.
fn name_is_safe(decoded: &[u8]) -> bool {
    !(decoded.is_empty()
        || decoded == b"."
        || decoded == b".."
        || decoded.iter().any(|&c| c == b'/' || c == b'\\' || c == 0))
}

/// A link target is absolute or contains a `..` component.
fn link_escapes(decoded: &[u8]) -> bool {
    decoded.first() == Some(&b'/')
        || decoded.first() == Some(&b'\\')
        || decoded
            .split(|&c| c == b'/' || c == b'\\')
            .any(|c| c == b"..")
        || decoded.contains(&0)
}

impl Walker<'_> {
    fn handle(&self, kind: HandleKind, span: Span) -> Handle {
        Handle::from_raw_bytes(
            kind,
            HandleLoc::FileOff(self.header_base + span.start as u64),
            span.bytes(self.header),
        )
    }

    fn dir(&mut self, files: &Value, parent: Option<u32>, depth: u32) -> Result<(), AsarError> {
        let Some(members) = files.as_obj() else {
            self.ar.malformed_entries += 1;
            return Ok(());
        };
        let mut seen: Vec<Vec<u8>> = Vec::new();
        for (key, node) in members {
            if self.ar.entries.len() >= MAX_ENTRIES {
                return Err(AsarError::TooManyEntries);
            }
            let Some(decoded) = json::decode_string(key.bytes(self.header)) else {
                self.ar.malformed_entries += 1;
                continue;
            };
            if !name_is_safe(&decoded) {
                self.ar.unsafe_names += 1;
                continue;
            }
            if seen.contains(&decoded) {
                self.ar.duplicate_names += 1;
                continue;
            }
            seen.push(decoded);
            let name = self.handle(HandleKind::Sym, *key);
            let idx =
                u32::try_from(self.ar.entries.len()).map_err(|_| AsarError::TooManyEntries)?;
            if let Some(sub) = node.get(self.header, b"files") {
                self.ar.entries.push(Entry {
                    kind: EntryKind::Dir,
                    parent,
                    depth,
                    name,
                    name_span: *key,
                    executable: false,
                    data: None,
                    integrity: Integrity::Absent,
                    link: None,
                    link_escapes: false,
                });
                if depth as usize + 1 >= MAX_DEPTH {
                    self.ar.depth_exceeded += 1;
                } else {
                    self.dir(sub, Some(idx), depth + 1)?;
                }
            } else if let Some(link) = node.get(self.header, b"link") {
                let (target, escapes) = match link.as_str_span() {
                    Some(s) => (
                        Some(self.handle(HandleKind::Str, s)),
                        json::decode_string(s.bytes(self.header)).is_none_or(|d| link_escapes(&d)),
                    ),
                    None => (None, true),
                };
                self.ar.entries.push(Entry {
                    kind: EntryKind::Link,
                    parent,
                    depth,
                    name,
                    name_span: *key,
                    executable: false,
                    data: None,
                    integrity: Integrity::Absent,
                    link: target,
                    link_escapes: escapes,
                });
            } else if node.as_obj().is_some() {
                let (data, integrity) = self.file_data(node);
                let executable = node
                    .get(self.header, b"executable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.ar.entries.push(Entry {
                    kind: EntryKind::File,
                    parent,
                    depth,
                    name,
                    name_span: *key,
                    executable,
                    data: Some(data),
                    integrity,
                    link: None,
                    link_escapes: false,
                });
            } else {
                self.ar.malformed_entries += 1;
            }
        }
        Ok(())
    }

    fn file_data(&self, node: &Value) -> (Data, Integrity) {
        let h = self.header;
        let Some(size) = node.get(h, b"size").and_then(|v| v.as_u64(h)) else {
            return (Data::Malformed, Integrity::NotChecked);
        };
        if node.get(h, b"unpacked").and_then(Value::as_bool) == Some(true) {
            return (Data::Unpacked { size }, Integrity::NotChecked);
        }
        let Some(rel) = node.get(h, b"offset").and_then(|v| v.as_u64(h)) else {
            return (Data::Malformed, Integrity::NotChecked);
        };
        let range = self
            .data_base
            .checked_add(rel)
            .and_then(|start| Some((start, start.checked_add(size)?)))
            .filter(|&(_, end)| end <= self.file.len() as u64);
        let Some((start, end)) = range else {
            return (Data::OutOfBounds { size }, Integrity::NotChecked);
        };
        let bytes = &self.file[start as usize..end as usize];
        let digest = sha256(bytes);
        let integrity = match node.get(h, b"integrity") {
            None => Integrity::Absent,
            Some(rec) => {
                let algo = rec.get(h, b"algorithm").and_then(Value::as_str_span);
                let want = rec.get(h, b"hash").and_then(Value::as_str_span);
                match (algo, want) {
                    (Some(a), Some(w)) if a.bytes(h).eq_ignore_ascii_case(b"SHA256") => {
                        let hex = lyse_proto::hash::hex_encode(&digest);
                        if w.bytes(h).eq_ignore_ascii_case(hex.as_bytes()) {
                            Integrity::Match
                        } else {
                            Integrity::Mismatch
                        }
                    }
                    _ => Integrity::UnsupportedAlgorithm,
                }
            }
        };
        (
            Data::Packed {
                offset: start,
                size,
                sha256: digest,
            },
            integrity,
        )
    }
}

/// Build an ASAR archive from a JSON header and a data blob (test helper and
/// fixture builder; it does not validate the header).
pub fn build(header_json: &[u8], data: &[u8]) -> Vec<u8> {
    let json_len = header_json.len();
    let padded = json_len.div_ceil(4) * 4;
    let payload = 4 + padded;
    let pickle = 4 + payload;
    let mut out = Vec::with_capacity(8 + pickle + data.len());
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&(pickle as u32).to_le_bytes());
    out.extend_from_slice(&(payload as u32).to_le_bytes());
    out.extend_from_slice(&(json_len as u32).to_le_bytes());
    out.extend_from_slice(header_json);
    out.resize(8 + pickle, 0);
    out.extend_from_slice(data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use lyse_proto::hash::hex_encode;

    fn sample() -> Vec<u8> {
        let data = b"console.log(1);\nhello";
        let hash = hex_encode(&sha256(&data[..16]));
        let header = format!(
            r#"{{"files":{{"lib":{{"files":{{"main.js":{{"size":16,"offset":"0","integrity":{{"algorithm":"SHA256","hash":"{hash}","blockSize":4194304,"blocks":[]}}}},"bin":{{"size":5,"offset":"16","executable":true}}}}}},"native.node":{{"size":99,"unpacked":true}},"ln":{{"link":"lib/main.js"}},"bad":{{"link":"../../etc/passwd"}},"..":{{"size":1,"offset":"0"}},"a/b":{{"size":1,"offset":"0"}},"huge":{{"size":4096,"offset":"0"}}}}}}"#
        );
        build(header.as_bytes(), data)
    }

    #[test]
    fn parses_entries_and_hashes_members() {
        let file = sample();
        assert!(looks_like_asar(&file));
        let ar = parse(&file).unwrap();
        assert_eq!(ar.count(EntryKind::Dir), 1);
        assert_eq!(ar.count(EntryKind::File), 4);
        assert_eq!(ar.count(EntryKind::Link), 2);
        assert_eq!(ar.unsafe_names, 2);
        let main = &ar.entries[1];
        assert_eq!(main.parent, Some(0));
        assert_eq!(main.integrity, Integrity::Match);
        assert_eq!(ar.member(&file, 1).unwrap(), b"console.log(1);\n");
        let bin = &ar.entries[2];
        assert!(bin.executable);
        assert_eq!(ar.member(&file, 2).unwrap(), b"hello");
        assert!(matches!(
            ar.entries[3].data,
            Some(Data::Unpacked { size: 99 })
        ));
        assert!(!ar.entries[4].link_escapes);
        assert!(ar.entries[5].link_escapes);
        assert!(matches!(
            ar.entries[6].data,
            Some(Data::OutOfBounds { size: 4096 })
        ));
    }

    #[test]
    fn rejects_bad_headers() {
        assert_eq!(parse(b"nope"), Err(AsarError::NotAsar));
        let mut f = build(br#"{"files":{}}"#, b"");
        f[12] = 0xff;
        assert!(matches!(
            parse(&f),
            Err(AsarError::HeaderOutOfBounds | AsarError::HeaderTooLarge)
        ));
        assert_eq!(
            parse(&build(br#"{"x":1}"#, b"")),
            Err(AsarError::MissingFiles)
        );
        assert!(matches!(
            parse(&build(br#"{"files":"#, b"")),
            Err(AsarError::Json(_))
        ));
    }

    #[test]
    fn handles_never_contain_names() {
        let ar = parse(&sample()).unwrap();
        let mut j = JsonOut::new();
        ar.write_json(&mut j);
        let s = j.into_string();
        assert!(!s.contains("main.js"));
        assert!(!s.contains("passwd"));
        assert!(s.contains("\"name\":\"sym@fo:0x"));
    }
}
