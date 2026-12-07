#![forbid(unsafe_code)]

//! Source map v3 reader with a clean-room Base64 VLQ decoder.
//!
//! Every `file`, `sourceRoot`, `sources[]`, `names[]`, and `sourcesContent[]`
//! string becomes a canonical `ro:` handle at its byte offset. Mappings are
//! decoded into numeric segments and checked against the source and name
//! tables. Embedded `sourcesContent` scripts are lexed with the JS lexer and
//! summarized as counts only.

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};

use crate::js_ast;
use crate::json::{self, JsonError, Span, Value};
use crate::out::JsonOut;

/// Maximum decoded mapping segments.
pub const MAX_SEGMENTS: usize = 8_000_000;
/// Maximum `sections` in an index map.
pub const MAX_SECTIONS: usize = 4096;
/// Maximum size of an inline `data:` source map after Base64 decoding.
pub const MAX_INLINE: usize = 32 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError {
    Json(JsonError),
    NotObject,
    BadVersion,
    MissingMappings,
    Vlq,
    TooManySegments,
    TooManySections,
}

impl MapError {
    pub const fn code(self) -> u64 {
        match self {
            Self::Json(e) => 100 + e.code(),
            Self::NotObject => 1,
            Self::BadVersion => 2,
            Self::MissingMappings => 3,
            Self::Vlq => 4,
            Self::TooManySegments => 5,
            Self::TooManySections => 6,
        }
    }
}

/// One decoded mapping segment (absolute values, 0-based).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub gen_line: u32,
    pub gen_col: u32,
    /// `(source index, original line, original column)`.
    pub orig: Option<(u32, u32, u32)>,
    pub name: Option<u32>,
}

fn b64(c: u8) -> Option<u32> {
    Some(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    } as u32)
}

/// Decode one Base64 VLQ value starting at `*pos`.
pub fn vlq(s: &[u8], pos: &mut usize) -> Option<i64> {
    let mut result: i64 = 0;
    let mut shift = 0u32;
    loop {
        let d = b64(*s.get(*pos)?)?;
        *pos += 1;
        if shift > 60 {
            return None;
        }
        result |= i64::from(d & 31) << shift;
        if d & 32 == 0 {
            break;
        }
        shift += 5;
    }
    let neg = result & 1 == 1;
    let mag = result >> 1;
    Some(if neg { -mag } else { mag })
}

/// Encode one value as Base64 VLQ (fixture builder for tests).
pub fn vlq_encode(v: i64, out: &mut String) {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut n: u64 = if v < 0 {
        ((-v as u64) << 1) | 1
    } else {
        (v as u64) << 1
    };
    loop {
        let mut d = (n & 31) as usize;
        n >>= 5;
        if n > 0 {
            d |= 32;
        }
        out.push(ALPHA[d] as char);
        if n == 0 {
            break;
        }
    }
}

/// Decode a `mappings` string into absolute segments.
pub fn decode_mappings(m: &[u8]) -> Result<Vec<Segment>, MapError> {
    let mut out = Vec::new();
    let (mut src, mut ol, mut oc, mut name) = (0i64, 0i64, 0i64, 0i64);
    let mut line = 0u32;
    let mut pos = 0usize;
    while pos < m.len() {
        match m[pos] {
            b';' => {
                line = line.checked_add(1).ok_or(MapError::Vlq)?;
                pos += 1;
                continue;
            }
            b',' => {
                pos += 1;
                continue;
            }
            _ => {}
        }
        let mut col = 0i64;
        let mut fields = [0i64; 5];
        let mut n = 0;
        while pos < m.len() && m[pos] != b',' && m[pos] != b';' {
            if n == 5 {
                return Err(MapError::Vlq);
            }
            fields[n] = vlq(m, &mut pos).ok_or(MapError::Vlq)?;
            n += 1;
        }
        if out.len() >= MAX_SEGMENTS {
            return Err(MapError::TooManySegments);
        }
        // The generated column is relative within a line.
        if out.last().is_some_and(|s: &Segment| s.gen_line == line) {
            col = i64::from(out.last().map_or(0, |s: &Segment| s.gen_col));
        }
        col += fields[0];
        let to_u32 = |v: i64| u32::try_from(v).map_err(|_| MapError::Vlq);
        let gen_col = to_u32(col)?;
        let orig = match n {
            1 => None,
            4 | 5 => {
                src += fields[1];
                ol += fields[2];
                oc += fields[3];
                Some((to_u32(src)?, to_u32(ol)?, to_u32(oc)?))
            }
            _ => return Err(MapError::Vlq),
        };
        let nm = if n == 5 {
            name += fields[4];
            Some(to_u32(name)?)
        } else {
            None
        };
        out.push(Segment {
            gen_line: line,
            gen_col,
            orig,
            name: nm,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MapReport {
    pub version: u64,
    pub file: Option<Handle>,
    pub source_root: Option<Handle>,
    pub sources: Vec<Option<Handle>>,
    pub names: Vec<Handle>,
    pub contents: Vec<Option<(Handle, js_ast::Summary)>>,
    pub ignore_list: u64,
    pub lines: u64,
    pub segments: u64,
    pub segments_with_source: u64,
    pub segments_with_name: u64,
    pub bad_source_refs: u64,
    pub bad_name_refs: u64,
    pub max_gen_col: u64,
    pub sections: Vec<MapReport>,
    pub section_errors: u64,
}

struct Ctx<'a> {
    src: &'a [u8],
    base: u64,
}

impl Ctx<'_> {
    fn handle(&self, kind: HandleKind, s: Span) -> Handle {
        Handle::from_raw_bytes(
            kind,
            HandleLoc::RoData(self.base + s.start as u64),
            s.bytes(self.src),
        )
    }

    fn str_field(&self, v: &Value, key: &[u8]) -> Option<Handle> {
        v.get(self.src, key)
            .and_then(Value::as_str_span)
            .map(|s| self.handle(HandleKind::Str, s))
    }

    fn map(&self, v: &Value, depth: u32) -> Result<MapReport, MapError> {
        if v.as_obj().is_none() {
            return Err(MapError::NotObject);
        }
        let version = v
            .get(self.src, b"version")
            .and_then(|n| n.as_u64(self.src))
            .ok_or(MapError::BadVersion)?;
        if version != 3 {
            return Err(MapError::BadVersion);
        }
        let mut r = MapReport {
            version,
            file: self.str_field(v, b"file"),
            ..MapReport::default()
        };
        if let Some(sections) = v.get(self.src, b"sections").and_then(Value::as_arr) {
            if sections.len() > MAX_SECTIONS || depth > 0 {
                return Err(MapError::TooManySections);
            }
            for sec in sections {
                match sec.get(self.src, b"map") {
                    Some(m) => match self.map(m, depth + 1) {
                        Ok(sub) => r.sections.push(sub),
                        Err(_) => r.section_errors += 1,
                    },
                    None => r.section_errors += 1,
                }
            }
            return Ok(r);
        }
        r.source_root = self.str_field(v, b"sourceRoot");
        if let Some(arr) = v.get(self.src, b"sources").and_then(Value::as_arr) {
            r.sources = arr
                .iter()
                .map(|s| s.as_str_span().map(|s| self.handle(HandleKind::Str, s)))
                .collect();
        }
        if let Some(arr) = v.get(self.src, b"names").and_then(Value::as_arr) {
            r.names = arr
                .iter()
                .filter_map(Value::as_str_span)
                .map(|s| self.handle(HandleKind::Sym, s))
                .collect();
        }
        if let Some(arr) = v.get(self.src, b"sourcesContent").and_then(Value::as_arr) {
            r.contents = arr
                .iter()
                .map(|c| {
                    let s = c.as_str_span()?;
                    let text = json::decode_string(s.bytes(self.src))?;
                    let (lx, d) = js_ast::lex(&text);
                    Some((
                        self.handle(HandleKind::Str, s),
                        js_ast::summarize(&text, &lx, d),
                    ))
                })
                .collect();
        }
        for key in [&b"ignoreList"[..], b"x_google_ignoreList"] {
            if let Some(arr) = v.get(self.src, key).and_then(Value::as_arr) {
                r.ignore_list = arr.len() as u64;
            }
        }
        let m = v
            .get(self.src, b"mappings")
            .and_then(Value::as_str_span)
            .ok_or(MapError::MissingMappings)?;
        let segs = decode_mappings(m.bytes(self.src))?;
        r.lines = segs.last().map_or(0, |s| u64::from(s.gen_line) + 1);
        r.segments = segs.len() as u64;
        for s in &segs {
            r.max_gen_col = r.max_gen_col.max(u64::from(s.gen_col));
            if let Some((si, _, _)) = s.orig {
                r.segments_with_source += 1;
                if si as usize >= r.sources.len() {
                    r.bad_source_refs += 1;
                }
            }
            if let Some(n) = s.name {
                r.segments_with_name += 1;
                if n as usize >= r.names.len() {
                    r.bad_name_refs += 1;
                }
            }
        }
        Ok(r)
    }
}

/// Parse a source map document. `base` is the `ro:` offset of `src[0]`.
pub fn parse(src: &[u8], base: u64) -> Result<MapReport, MapError> {
    // Strip the XSSI guard `)]}'` some servers prepend.
    let (src, base) = match src.strip_prefix(b")]}'") {
        Some(rest) => {
            let skip = rest
                .iter()
                .position(|&c| c == b'\n')
                .map_or(rest.len(), |n| n + 1);
            (&rest[skip..], base + 4 + skip as u64)
        }
        None => (src, base),
    };
    let v = json::parse(src).map_err(MapError::Json)?;
    Ctx { src, base }.map(&v, 0)
}

/// Decode standard Base64 (padding optional). Returns `None` on bad input.
pub fn base64_decode(s: &[u8], cap: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &c in s {
        if c == b'=' {
            break;
        }
        acc = (acc << 6) | b64(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            if out.len() > cap {
                return None;
            }
        }
    }
    Some(out)
}

/// Decode an inline `data:...;base64,<payload>` source map URL.
pub fn inline_payload(url: &[u8]) -> Option<Vec<u8>> {
    let comma = url.iter().position(|&c| c == b',')?;
    if !url[..comma].ends_with(b";base64") {
        return None;
    }
    base64_decode(&url[comma + 1..], MAX_INLINE)
}

impl MapReport {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_u64("version", self.version);
        j.field_handle("file", self.file.as_ref());
        j.field_handle("source_root", self.source_root.as_ref());
        j.key("sources");
        j.begin_arr();
        for s in &self.sources {
            match s {
                Some(h) => j.handle(h),
                None => j.null(),
            }
        }
        j.end_arr();
        j.key("names");
        j.begin_arr();
        for n in &self.names {
            j.handle(n);
        }
        j.end_arr();
        j.key("sources_content");
        j.begin_arr();
        for c in &self.contents {
            match c {
                Some((h, summary)) => {
                    j.begin_obj();
                    j.field_handle("content", Some(h));
                    j.key("summary");
                    summary.write_json(j);
                    j.end_obj();
                }
                None => j.null(),
            }
        }
        j.end_arr();
        for (k, v) in [
            ("ignore_list", self.ignore_list),
            ("lines", self.lines),
            ("segments", self.segments),
            ("segments_with_source", self.segments_with_source),
            ("segments_with_name", self.segments_with_name),
            ("bad_source_refs", self.bad_source_refs),
            ("bad_name_refs", self.bad_name_refs),
            ("max_gen_col", self.max_gen_col),
            ("section_errors", self.section_errors),
        ] {
            j.field_u64(k, v);
        }
        j.key("sections");
        j.begin_arr();
        for s in &self.sections {
            s.write_json(j);
        }
        j.end_arr();
        j.end_obj();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vlq_roundtrip() {
        for v in [0i64, 1, -1, 15, 16, -16, 1023, -98765, 1 << 40] {
            let mut s = String::new();
            vlq_encode(v, &mut s);
            let mut pos = 0;
            assert_eq!(vlq(s.as_bytes(), &mut pos), Some(v), "{v}");
            assert_eq!(pos, s.len());
        }
        // Known encodings from the source map v3 proposal examples.
        let mut pos = 0;
        assert_eq!(vlq(b"D", &mut pos), Some(-1));
        pos = 0;
        assert_eq!(vlq(b"gB", &mut pos), Some(16));
    }

    #[test]
    fn decodes_mappings_with_relative_state() {
        let segs = decode_mappings(b"AAAA,SAAS,CAAC;;AACAA").unwrap();
        assert_eq!(segs.len(), 4);
        assert_eq!(segs[1].gen_col, 9);
        assert_eq!(segs[1].orig, Some((0, 0, 9)));
        assert_eq!(segs[2].gen_col, 10);
        assert_eq!(segs[3].gen_line, 2);
        assert_eq!(segs[3].gen_col, 0);
        assert_eq!(segs[3].orig, Some((0, 1, 10)));
        assert_eq!(segs[3].name, Some(0));
        assert_eq!(decode_mappings(b"AA"), Err(MapError::Vlq));
        assert_eq!(decode_mappings(b"A!"), Err(MapError::Vlq));
    }

    #[test]
    fn parses_map_and_checks_refs() {
        let src = br#")]}'
{"version":3,"file":"out.js","sourceRoot":"/src","sources":["a.ts",null],"sourcesContent":["export const hidden = 1;",null],"names":["hidden"],"mappings":"AAAAA,EAAE,EAAEC;AAEA","x_google_ignoreList":[1]}"#;
        let r = parse(src, 0).unwrap();
        assert_eq!(r.sources.len(), 2);
        assert_eq!(r.names.len(), 1);
        assert_eq!(r.segments, 4);
        assert_eq!(r.segments_with_name, 2);
        assert_eq!(r.bad_name_refs, 1);
        assert_eq!(r.ignore_list, 1);
        assert_eq!(r.contents[0].as_ref().unwrap().1.exports, 1);
        let mut j = JsonOut::new();
        r.write_json(&mut j);
        let out = j.into_string();
        assert!(!out.contains("hidden") && !out.contains("a.ts") && !out.contains("out.js"));
    }

    #[test]
    fn index_maps_and_errors() {
        let src = br#"{"version":3,"sections":[{"offset":{"line":0,"column":0},"map":{"version":3,"sources":[],"names":[],"mappings":"A"}},{"offset":{"line":1,"column":0},"url":"x.map"}]}"#;
        let r = parse(src, 0).unwrap();
        assert_eq!(r.sections.len(), 1);
        assert_eq!(r.section_errors, 1);
        assert_eq!(
            parse(br#"{"version":2,"mappings":""}"#, 0),
            Err(MapError::BadVersion)
        );
        assert_eq!(
            parse(br#"{"version":3}"#, 0),
            Err(MapError::MissingMappings)
        );
        assert_eq!(parse(b"[]", 0), Err(MapError::NotObject));
    }

    #[test]
    fn inline_base64_payloads() {
        assert_eq!(base64_decode(b"aGVsbG8=", 64).unwrap(), b"hello");
        assert_eq!(
            inline_payload(b"data:application/json;charset=utf-8;base64,e30=").unwrap(),
            b"{}"
        );
        assert!(inline_payload(b"data:application/json,{}").is_none());
    }
}
