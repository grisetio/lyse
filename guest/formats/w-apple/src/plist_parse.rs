#![forbid(unsafe_code)]

//! Clean-room property list reader: XML (`<plist>`) and binary (`bplist00`).
//!
//! Strings, keys, and data keep their raw byte span in the document, so the
//! caller can hash them into handles. Decoded text exists only inside the
//! worker, for comparisons against closed allowlists. Depth, node count, and
//! integer sizes are capped; binary object references are bounds-checked and
//! cannot loop past the depth cap.

use crate::out::JsonOut;

pub const MAX_DEPTH: usize = 64;
pub const MAX_NODES: usize = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlistError {
    NotPlist,
    Truncated,
    Malformed,
    TooDeep,
    TooManyNodes,
    BadRef,
}

impl PlistError {
    pub const fn code(self) -> u64 {
        match self {
            Self::NotPlist => 1,
            Self::Truncated => 2,
            Self::Malformed => 3,
            Self::TooDeep => 4,
            Self::TooManyNodes => 5,
            Self::BadRef => 6,
        }
    }
}

/// How the raw bytes of a string are encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enc {
    /// XML text with entities.
    Xml,
    Ascii,
    Utf16Be,
    Utf8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub off: usize,
    pub len: usize,
    pub enc: Enc,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Bool(bool),
    Int(i128),
    Real,
    Date,
    Data(Span),
    Str(Span),
    Uid(u64),
    Array(Vec<Value>),
    Dict(Vec<(Span, Value)>),
}

impl Value {
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Bool(_) => "bool",
            Self::Int(_) => "integer",
            Self::Real => "real",
            Self::Date => "date",
            Self::Data(_) => "data",
            Self::Str(_) => "string",
            Self::Uid(_) => "uid",
            Self::Array(_) => "array",
            Self::Dict(_) => "dict",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Xml,
    Binary,
}

impl Format {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xml => "xml",
            Self::Binary => "binary",
        }
    }
}

/// Decode a span to UTF-8 (in-worker comparisons only).
pub fn decode(doc: &[u8], s: Span) -> Vec<u8> {
    let raw = &doc[s.off..s.off + s.len];
    match s.enc {
        Enc::Ascii | Enc::Utf8 => raw.to_vec(),
        Enc::Utf16Be => {
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units).into_bytes()
        }
        Enc::Xml => decode_entities(raw),
    }
}

fn decode_entities(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'&'
            && let Some(end) = raw[i..].iter().take(12).position(|&c| c == b';')
        {
            let ent = &raw[i + 1..i + end];
            let ch = match ent {
                b"lt" => Some('<'),
                b"gt" => Some('>'),
                b"amp" => Some('&'),
                b"quot" => Some('"'),
                b"apos" => Some('\''),
                e if e.first() == Some(&b'#') => {
                    let (digits, radix) = match e.get(1) {
                        Some(b'x' | b'X') => (&e[2..], 16),
                        _ => (&e[1..], 10),
                    };
                    std::str::from_utf8(digits)
                        .ok()
                        .and_then(|d| u32::from_str_radix(d, radix).ok())
                        .and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(c) = ch {
                let mut b = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
                i += end + 1;
                continue;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

/// Parse an XML or binary property list.
pub fn parse(doc: &[u8]) -> Result<(Format, Value), PlistError> {
    if doc.starts_with(b"bplist0") {
        return parse_binary(doc).map(|v| (Format::Binary, v));
    }
    parse_xml(doc).map(|v| (Format::Xml, v))
}

// ---------------------------------------------------------------- XML

struct Xml<'a> {
    b: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl Xml<'_> {
    fn skip_ws(&mut self) {
        while self.b.get(self.pos).is_some_and(u8::is_ascii_whitespace) {
            self.pos += 1;
        }
    }

    fn starts(&self, s: &[u8]) -> bool {
        self.b[self.pos..].starts_with(s)
    }

    fn skip_until(&mut self, end: &[u8]) -> Result<(), PlistError> {
        let p = self.b[self.pos..]
            .windows(end.len())
            .position(|w| w == end)
            .ok_or(PlistError::Truncated)?;
        self.pos += p + end.len();
        Ok(())
    }

    /// Skip prolog items: declarations, comments, doctype, whitespace.
    fn misc(&mut self) -> Result<(), PlistError> {
        loop {
            self.skip_ws();
            if self.starts(b"<?") {
                self.skip_until(b"?>")?;
            } else if self.starts(b"<!--") {
                self.skip_until(b"-->")?;
            } else if self.starts(b"<!") {
                self.skip_until(b">")?;
            } else {
                return Ok(());
            }
        }
    }

    /// Read `<name ...>` or `<name/>`. Returns (name, self-closing).
    fn open(&mut self) -> Result<(&[u8], bool), PlistError> {
        self.misc()?;
        match self.b.get(self.pos) {
            None => return Err(PlistError::Truncated),
            Some(b'<') => {}
            Some(_) => return Err(PlistError::Malformed),
        }
        let start = self.pos + 1;
        let end = self.b[start..]
            .iter()
            .position(|&c| c == b'>')
            .ok_or(PlistError::Truncated)?
            + start;
        self.pos = end + 1;
        let inner = &self.b[start..end];
        let self_closing = inner.last() == Some(&b'/');
        let name_end = inner
            .iter()
            .position(|c| c.is_ascii_whitespace() || *c == b'/')
            .unwrap_or(inner.len());
        Ok((&inner[..name_end], self_closing))
    }

    /// Text up to `</name>`, returning its raw span.
    fn text(&mut self, name: &[u8]) -> Result<Span, PlistError> {
        let start = self.pos;
        let mut close = b"</".to_vec();
        close.extend_from_slice(name);
        let p = self.b[start..]
            .windows(close.len())
            .position(|w| w == close.as_slice())
            .ok_or(PlistError::Truncated)?;
        self.pos = start + p;
        self.close(name)?;
        Ok(Span {
            off: start,
            len: p,
            enc: Enc::Xml,
        })
    }

    fn close(&mut self, name: &[u8]) -> Result<(), PlistError> {
        self.skip_ws();
        let mut close = b"</".to_vec();
        close.extend_from_slice(name);
        if !self.starts(&close) {
            return Err(PlistError::Malformed);
        }
        self.pos += close.len();
        self.skip_ws();
        if self.b.get(self.pos) != Some(&b'>') {
            return Err(PlistError::Malformed);
        }
        self.pos += 1;
        Ok(())
    }

    fn peek_close(&mut self) -> Result<bool, PlistError> {
        self.misc()?;
        Ok(self.starts(b"</"))
    }

    fn value(&mut self, depth: usize) -> Result<Value, PlistError> {
        if depth > MAX_DEPTH {
            return Err(PlistError::TooDeep);
        }
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(PlistError::TooManyNodes);
        }
        let (name, sc) = self.open()?;
        let name = name.to_vec();
        let empty = Span {
            off: self.pos,
            len: 0,
            enc: Enc::Xml,
        };
        Ok(match name.as_slice() {
            b"true" | b"false" => {
                if !sc {
                    self.close(&name)?;
                }
                Value::Bool(name == b"true")
            }
            b"string" => Value::Str(if sc { empty } else { self.text(&name)? }),
            b"data" => Value::Data(if sc { empty } else { self.text(&name)? }),
            b"date" | b"real" => {
                if !sc {
                    self.text(&name)?;
                }
                if name == b"date" {
                    Value::Date
                } else {
                    Value::Real
                }
            }
            b"integer" => {
                let s = if sc { empty } else { self.text(&name)? };
                let t = decode(self.b, s);
                let t = String::from_utf8_lossy(&t);
                let t = t.trim();
                let v = if let Some(h) = t.strip_prefix("0x") {
                    i128::from_str_radix(h, 16)
                } else {
                    t.parse::<i128>()
                };
                Value::Int(v.map_err(|_| PlistError::Malformed)?)
            }
            b"array" => {
                let mut items = Vec::new();
                if !sc {
                    while !self.peek_close()? {
                        items.push(self.value(depth + 1)?);
                    }
                    self.close(&name)?;
                }
                Value::Array(items)
            }
            b"dict" => {
                let mut items = Vec::new();
                if !sc {
                    while !self.peek_close()? {
                        let (k, ksc) = self.open()?;
                        if k != b"key" {
                            return Err(PlistError::Malformed);
                        }
                        let key = if ksc { empty } else { self.text(b"key")? };
                        items.push((key, self.value(depth + 1)?));
                    }
                    self.close(&name)?;
                }
                Value::Dict(items)
            }
            _ => return Err(PlistError::Malformed),
        })
    }
}

fn parse_xml(doc: &[u8]) -> Result<Value, PlistError> {
    let start = if doc.starts_with(b"\xef\xbb\xbf") {
        3
    } else {
        0
    };
    let mut x = Xml {
        b: doc,
        pos: start,
        nodes: 0,
    };
    x.misc()?;
    if !x.starts(b"<") {
        return Err(PlistError::NotPlist);
    }
    let save = x.pos;
    let (name, sc) = x.open()?;
    if name == b"plist" {
        if sc {
            return Err(PlistError::Malformed);
        }
        let v = x.value(0)?;
        x.close(b"plist")?;
        Ok(v)
    } else {
        x.pos = save;
        x.value(0)
    }
}

// ---------------------------------------------------------------- binary

struct Bin<'a> {
    b: &'a [u8],
    offsets: &'a [u8],
    off_size: usize,
    ref_size: usize,
    count: u64,
    nodes: usize,
}

fn be_uint(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |a, &c| (a << 8) | u64::from(c))
}

impl Bin<'_> {
    fn object_offset(&self, r: u64) -> Result<usize, PlistError> {
        if r >= self.count {
            return Err(PlistError::BadRef);
        }
        let s = r as usize * self.off_size;
        let o = be_uint(
            self.offsets
                .get(s..s + self.off_size)
                .ok_or(PlistError::BadRef)?,
        );
        let o = usize::try_from(o).map_err(|_| PlistError::BadRef)?;
        if o >= self.b.len() {
            return Err(PlistError::BadRef);
        }
        Ok(o)
    }

    /// Length nibble, or the following integer object when it is `0xf`.
    fn len(&self, pos: &mut usize, nib: u8) -> Result<usize, PlistError> {
        if nib != 0xf {
            return Ok(nib as usize);
        }
        let m = *self.b.get(*pos).ok_or(PlistError::Truncated)?;
        if m >> 4 != 0x1 {
            return Err(PlistError::Malformed);
        }
        let n = 1usize << (m & 0xf);
        if n > 8 {
            return Err(PlistError::Malformed);
        }
        let v = be_uint(
            self.b
                .get(*pos + 1..*pos + 1 + n)
                .ok_or(PlistError::Truncated)?,
        );
        *pos += 1 + n;
        usize::try_from(v).map_err(|_| PlistError::Malformed)
    }

    fn refs(&self, pos: usize, n: usize) -> Result<Vec<u64>, PlistError> {
        let bytes = n.checked_mul(self.ref_size).ok_or(PlistError::Truncated)?;
        let s = self
            .b
            .get(pos..pos.checked_add(bytes).ok_or(PlistError::Truncated)?)
            .ok_or(PlistError::Truncated)?;
        Ok(s.chunks_exact(self.ref_size).map(be_uint).collect())
    }

    fn value(&mut self, r: u64, depth: usize) -> Result<Value, PlistError> {
        if depth > MAX_DEPTH {
            return Err(PlistError::TooDeep);
        }
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(PlistError::TooManyNodes);
        }
        let mut pos = self.object_offset(r)?;
        let m = self.b[pos];
        pos += 1;
        let (hi, lo) = (m >> 4, m & 0xf);
        let span = |pos: usize, len: usize, enc| -> Result<Span, PlistError> {
            if pos.checked_add(len).is_none_or(|e| e > self.b.len()) {
                return Err(PlistError::Truncated);
            }
            Ok(Span { off: pos, len, enc })
        };
        Ok(match hi {
            0x0 => match lo {
                0x8 => Value::Bool(false),
                0x9 => Value::Bool(true),
                _ => return Err(PlistError::Malformed),
            },
            0x1 => {
                let n = 1usize << lo;
                if n > 16 {
                    return Err(PlistError::Malformed);
                }
                let s = self.b.get(pos..pos + n).ok_or(PlistError::Truncated)?;
                let v = s.iter().fold(0i128, |a, &c| (a << 8) | i128::from(c));
                // 8-byte integers are signed; 16-byte ones store the value in the low half.
                Value::Int(if n == 8 { v as u64 as i64 as i128 } else { v })
            }
            0x2 => Value::Real,
            0x3 => Value::Date,
            0x4 => {
                let n = self.len(&mut pos, lo)?;
                Value::Data(span(pos, n, Enc::Utf8)?)
            }
            0x5 => {
                let n = self.len(&mut pos, lo)?;
                Value::Str(span(pos, n, Enc::Ascii)?)
            }
            0x6 => {
                let n = self.len(&mut pos, lo)?;
                Value::Str(span(
                    pos,
                    n.checked_mul(2).ok_or(PlistError::Truncated)?,
                    Enc::Utf16Be,
                )?)
            }
            0x7 => {
                let n = self.len(&mut pos, lo)?;
                Value::Str(span(pos, n, Enc::Utf8)?)
            }
            0x8 => {
                let n = lo as usize + 1;
                Value::Uid(be_uint(
                    self.b.get(pos..pos + n).ok_or(PlistError::Truncated)?,
                ))
            }
            0xa | 0xc => {
                let n = self.len(&mut pos, lo)?;
                let refs = self.refs(pos, n)?;
                let mut items = Vec::with_capacity(n.min(4096));
                for r in refs {
                    items.push(self.value(r, depth + 1)?);
                }
                Value::Array(items)
            }
            0xd => {
                let n = self.len(&mut pos, lo)?;
                let keys = self.refs(pos, n)?;
                let vals = self.refs(pos + n * self.ref_size, n)?;
                let mut items = Vec::with_capacity(n.min(4096));
                for (k, v) in keys.into_iter().zip(vals) {
                    let key = match self.value(k, depth + 1)? {
                        Value::Str(s) => s,
                        _ => return Err(PlistError::Malformed),
                    };
                    items.push((key, self.value(v, depth + 1)?));
                }
                Value::Dict(items)
            }
            _ => return Err(PlistError::Malformed),
        })
    }
}

fn parse_binary(doc: &[u8]) -> Result<Value, PlistError> {
    if doc.len() < 8 + 32 {
        return Err(PlistError::Truncated);
    }
    let t = &doc[doc.len() - 32..];
    let off_size = t[6] as usize;
    let ref_size = t[7] as usize;
    let count = be_uint(&t[8..16]);
    let top = be_uint(&t[16..24]);
    let table = usize::try_from(be_uint(&t[24..32])).map_err(|_| PlistError::Malformed)?;
    if !(1..=8).contains(&off_size) || !(1..=8).contains(&ref_size) || count > MAX_NODES as u64 {
        return Err(PlistError::Malformed);
    }
    let table_len = count as usize * off_size;
    let offsets = doc
        .get(table..table.checked_add(table_len).ok_or(PlistError::Truncated)?)
        .ok_or(PlistError::Truncated)?;
    let mut b = Bin {
        b: &doc[..doc.len() - 32],
        offsets,
        off_size,
        ref_size,
        count,
        nodes: 0,
    };
    b.value(top, 0)
}

/// Closed summary of a plist without any target text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    pub nodes: u64,
    pub max_depth: u64,
    pub dicts: u64,
    pub arrays: u64,
    pub strings: u64,
    pub data: u64,
    pub integers: u64,
    pub bools: u64,
    pub other: u64,
}

pub fn summarize(v: &Value) -> Summary {
    fn walk(v: &Value, d: u64, s: &mut Summary) {
        s.nodes += 1;
        s.max_depth = s.max_depth.max(d);
        match v {
            Value::Dict(items) => {
                s.dicts += 1;
                for (_, x) in items {
                    walk(x, d + 1, s);
                }
            }
            Value::Array(items) => {
                s.arrays += 1;
                for x in items {
                    walk(x, d + 1, s);
                }
            }
            Value::Str(_) => s.strings += 1,
            Value::Data(_) => s.data += 1,
            Value::Int(_) => s.integers += 1,
            Value::Bool(_) => s.bools += 1,
            _ => s.other += 1,
        }
    }
    let mut s = Summary::default();
    walk(v, 0, &mut s);
    s
}

impl Summary {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        for (k, v) in [
            ("nodes", self.nodes),
            ("max_depth", self.max_depth),
            ("dicts", self.dicts),
            ("arrays", self.arrays),
            ("strings", self.strings),
            ("data", self.data),
            ("integers", self.integers),
            ("bools", self.bools),
            ("other", self.other),
        ] {
            j.field_u64(k, v);
        }
        j.end_obj();
    }
}

/// Encode a binary plist (fixture builder): a dict of string keys to values.
pub mod build {
    pub enum B<'a> {
        Bool(bool),
        Int(i64),
        Ascii(&'a [u8]),
        Utf16(&'a str),
        Array(Vec<B<'a>>),
    }

    pub fn bplist(dict: &[(&[u8], B<'_>)]) -> Vec<u8> {
        let mut objs: Vec<Vec<u8>> = Vec::new();
        fn len_marker(out: &mut Vec<u8>, hi: u8, n: usize) {
            if n < 15 {
                out.push((hi << 4) | n as u8);
            } else {
                out.push((hi << 4) | 0xf);
                out.push(0x13);
                out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        fn emit(objs: &mut Vec<Vec<u8>>, v: &B<'_>) -> u8 {
            let mut o = Vec::new();
            match v {
                B::Bool(b) => o.push(if *b { 0x09 } else { 0x08 }),
                B::Int(i) => {
                    o.push(0x13);
                    o.extend_from_slice(&i.to_be_bytes());
                }
                B::Ascii(s) => {
                    len_marker(&mut o, 0x5, s.len());
                    o.extend_from_slice(s);
                }
                B::Utf16(s) => {
                    let u: Vec<u16> = s.encode_utf16().collect();
                    len_marker(&mut o, 0x6, u.len());
                    for c in u {
                        o.extend_from_slice(&c.to_be_bytes());
                    }
                }
                B::Array(items) => {
                    let refs: Vec<u8> = items.iter().map(|x| emit(objs, x)).collect();
                    len_marker(&mut o, 0xa, refs.len());
                    o.extend_from_slice(&refs);
                }
            }
            objs.push(o);
            (objs.len() - 1) as u8
        }
        let mut keys = Vec::new();
        let mut vals = Vec::new();
        for (k, v) in dict {
            keys.push(emit(&mut objs, &B::Ascii(k)));
            vals.push(emit(&mut objs, v));
        }
        let mut d = Vec::new();
        len_marker(&mut d, 0xd, keys.len());
        d.extend_from_slice(&keys);
        d.extend_from_slice(&vals);
        objs.push(d);
        let top = objs.len() - 1;
        let mut out = b"bplist00".to_vec();
        let mut offs = Vec::new();
        for o in &objs {
            offs.push(out.len() as u32);
            out.extend_from_slice(o);
        }
        let table = out.len();
        for o in offs {
            out.extend_from_slice(&o.to_be_bytes());
        }
        out.extend_from_slice(&[0; 6]);
        out.push(4);
        out.push(1);
        out.extend_from_slice(&(objs.len() as u64).to_be_bytes());
        out.extend_from_slice(&(top as u64).to_be_bytes());
        out.extend_from_slice(&(table as u64).to_be_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::build::{B, bplist};
    use super::*;

    const XML: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<!-- comment -->
	<key>com.apple.security.app-sandbox</key>
	<true/>
	<key>a&amp;b</key>
	<string>x &lt; y</string>
	<key>n</key>
	<integer>-42</integer>
	<key>list</key>
	<array><string>one</string><string/><data>AAEC</data></array>
	<key>empty</key>
	<dict/>
</dict>
</plist>"#;

    #[test]
    fn parses_xml_plists() {
        let (f, v) = parse(XML).unwrap();
        assert_eq!(f, Format::Xml);
        let Value::Dict(items) = &v else { panic!() };
        assert_eq!(items.len(), 5);
        assert_eq!(decode(XML, items[0].0), b"com.apple.security.app-sandbox");
        assert_eq!(items[0].1, Value::Bool(true));
        assert_eq!(decode(XML, items[1].0), b"a&b");
        let Value::Str(s) = items[1].1 else { panic!() };
        assert_eq!(decode(XML, s), b"x < y");
        assert_eq!(items[2].1, Value::Int(-42));
        let sum = summarize(&v);
        assert_eq!((sum.dicts, sum.arrays, sum.strings, sum.data), (2, 1, 3, 1));
    }

    #[test]
    fn parses_binary_plists() {
        let b = bplist(&[
            (b"get-task-allow", B::Bool(true)),
            (b"count", B::Int(-7)),
            (
                b"groups",
                B::Array(vec![B::Ascii(b"grp.one"), B::Utf16("gr\u{fc}p")]),
            ),
        ]);
        let (f, v) = parse(&b).unwrap();
        assert_eq!(f, Format::Binary);
        let Value::Dict(items) = &v else { panic!() };
        assert_eq!(decode(&b, items[0].0), b"get-task-allow");
        assert_eq!(items[1].1, Value::Int(-7));
        let Value::Array(a) = &items[2].1 else {
            panic!()
        };
        let Value::Str(s) = a[1] else { panic!() };
        assert_eq!(decode(&b, s), "gr\u{fc}p".as_bytes());
    }

    #[test]
    fn rejects_malformed_plists() {
        assert_eq!(parse(b"hello").unwrap_err(), PlistError::NotPlist);
        assert_eq!(
            parse(b"<plist><dict><key>a</key>").unwrap_err(),
            PlistError::Truncated
        );
        assert_eq!(
            parse(b"<plist><dict><string>a</string></dict></plist>").unwrap_err(),
            PlistError::Malformed
        );
        let deep = format!("<plist>{}</plist>", "<array>".repeat(MAX_DEPTH + 2));
        assert_eq!(parse(deep.as_bytes()).unwrap_err(), PlistError::TooDeep);
        let mut b = bplist(&[(b"k", B::Bool(true))]);
        let n = b.len();
        b[n - 9] = 99; // top object out of range
        assert_eq!(parse(&b).unwrap_err(), PlistError::BadRef);
        // A self-referencing array is cut off by the depth cap.
        let mut cyc = b"bplist00".to_vec();
        cyc.extend_from_slice(&[0xa1, 0x00]);
        let table = cyc.len();
        cyc.push(8);
        cyc.extend_from_slice(&[0; 6]);
        cyc.extend_from_slice(&[1, 1]);
        cyc.extend_from_slice(&1u64.to_be_bytes());
        cyc.extend_from_slice(&0u64.to_be_bytes());
        cyc.extend_from_slice(&(table as u64).to_be_bytes());
        assert_eq!(parse(&cyc).unwrap_err(), PlistError::TooDeep);
    }
}
