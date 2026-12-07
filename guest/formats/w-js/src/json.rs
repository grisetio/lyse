#![forbid(unsafe_code)]

//! Bounded, span-preserving JSON reader (RFC 8259) for ASAR headers and source maps.
//!
//! The reader never copies target text into its tree: strings and numbers are
//! byte spans into the input, so callers can hash the exact source bytes into a
//! canonical handle (§6.3). Depth and node counts are capped.

/// Maximum nesting depth of arrays and objects.
pub const MAX_DEPTH: usize = 128;
/// Maximum number of values in one document.
pub const MAX_NODES: usize = 2_000_000;

/// Closed parse error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonError {
    UnexpectedEof,
    UnexpectedByte,
    TooDeep,
    TooManyNodes,
    TrailingData,
    BadEscape,
    ControlInString,
}

impl JsonError {
    pub const fn code(self) -> u64 {
        match self {
            Self::UnexpectedEof => 1,
            Self::UnexpectedByte => 2,
            Self::TooDeep => 3,
            Self::TooManyNodes => 4,
            Self::TrailingData => 5,
            Self::BadEscape => 6,
            Self::ControlInString => 7,
        }
    }
}

/// A byte span `[start, end)` into the parsed document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub fn bytes<'a>(&self, src: &'a [u8]) -> &'a [u8] {
        &src[self.start..self.end]
    }
}

/// A JSON value whose strings and numbers are spans into the source.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// Raw number text.
    Num(Span),
    /// Raw string contents between the quotes, escapes not decoded.
    Str(Span),
    Arr(Vec<Value>),
    Obj(Vec<(Span, Value)>),
}

impl Value {
    /// First member of an object whose decoded key equals `key`.
    pub fn get(&self, src: &[u8], key: &[u8]) -> Option<&Value> {
        match self {
            Self::Obj(members) => members
                .iter()
                .find(|(k, _)| key_eq(src, *k, key))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[Value]> {
        match self {
            Self::Arr(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_obj(&self) -> Option<&[(Span, Value)]> {
        match self {
            Self::Obj(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_str_span(&self) -> Option<Span> {
        match self {
            Self::Str(s) => Some(*s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Non-negative integer value of a number, or of a string holding only digits
    /// (ASAR stores offsets as decimal strings).
    pub fn as_u64(&self, src: &[u8]) -> Option<u64> {
        let span = match self {
            Self::Num(s) | Self::Str(s) => *s,
            _ => return None,
        };
        parse_u64(span.bytes(src))
    }
}

/// Parse a plain decimal integer (no sign, no fraction, no exponent).
pub fn parse_u64(b: &[u8]) -> Option<u64> {
    if b.is_empty() || b.len() > 20 {
        return None;
    }
    let mut v: u64 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(c - b'0'))?;
    }
    Some(v)
}

/// Compare a raw key span with a literal key. Keys containing escapes are
/// decoded first, so `"fi\u006ces"` still matches `files`.
pub fn key_eq(src: &[u8], span: Span, key: &[u8]) -> bool {
    let raw = span.bytes(src);
    if !raw.contains(&b'\\') {
        return raw == key;
    }
    decode_string(raw).is_some_and(|d| d == key)
}

/// Decode the escapes of a raw string span into UTF-8 bytes. Lone surrogates
/// are replaced with U+FFFD.
pub fn decode_string(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let c = raw[i];
        if c != b'\\' {
            out.push(c);
            i += 1;
            continue;
        }
        let e = *raw.get(i + 1)?;
        i += 2;
        let ch = match e {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let hi = hex4(raw.get(i..i + 4)?)?;
                i += 4;
                if (0xd800..0xdc00).contains(&hi)
                    && raw.get(i) == Some(&b'\\')
                    && raw.get(i + 1) == Some(&b'u')
                {
                    if let Some(lo) = raw.get(i + 2..i + 6).and_then(hex4) {
                        if (0xdc00..0xe000).contains(&lo) {
                            i += 6;
                            let cp = 0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00);
                            char::from_u32(cp).unwrap_or('\u{fffd}')
                        } else {
                            '\u{fffd}'
                        }
                    } else {
                        '\u{fffd}'
                    }
                } else {
                    char::from_u32(hi).unwrap_or('\u{fffd}')
                }
            }
            _ => return None,
        };
        let mut buf = [0u8; 4];
        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    }
    Some(out)
}

fn hex4(b: &[u8]) -> Option<u32> {
    if b.len() != 4 {
        return None;
    }
    let mut v = 0u32;
    for &c in b {
        v = (v << 4) | (c as char).to_digit(16)?;
    }
    Some(v)
}

/// Parse one complete JSON document.
pub fn parse(src: &[u8]) -> Result<Value, JsonError> {
    let mut p = Parser {
        src,
        pos: 0,
        nodes: 0,
    };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.pos != src.len() {
        return Err(JsonError::TrailingData);
    }
    Ok(v)
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while let Some(&c) = self.src.get(self.pos) {
            if matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Result<u8, JsonError> {
        self.src
            .get(self.pos)
            .copied()
            .ok_or(JsonError::UnexpectedEof)
    }

    fn expect(&mut self, c: u8) -> Result<(), JsonError> {
        if self.peek()? == c {
            self.pos += 1;
            Ok(())
        } else {
            Err(JsonError::UnexpectedByte)
        }
    }

    fn literal(&mut self, lit: &[u8]) -> Result<(), JsonError> {
        let end = self
            .pos
            .checked_add(lit.len())
            .ok_or(JsonError::UnexpectedEof)?;
        match self.src.get(self.pos..end) {
            Some(s) if s == lit => {
                self.pos = end;
                Ok(())
            }
            Some(_) => Err(JsonError::UnexpectedByte),
            None => Err(JsonError::UnexpectedEof),
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(JsonError::TooManyNodes);
        }
        match self.peek()? {
            b'n' => self.literal(b"null").map(|()| Value::Null),
            b't' => self.literal(b"true").map(|()| Value::Bool(true)),
            b'f' => self.literal(b"false").map(|()| Value::Bool(false)),
            b'"' => self.string().map(Value::Str),
            b'[' => {
                if depth >= MAX_DEPTH {
                    return Err(JsonError::TooDeep);
                }
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Value::Arr(items));
                }
                loop {
                    self.ws();
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Ok(Value::Arr(items));
                        }
                        _ => return Err(JsonError::UnexpectedByte),
                    }
                }
            }
            b'{' => {
                if depth >= MAX_DEPTH {
                    return Err(JsonError::TooDeep);
                }
                self.pos += 1;
                let mut members = Vec::new();
                self.ws();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Ok(Value::Obj(members));
                }
                loop {
                    self.ws();
                    if self.peek()? != b'"' {
                        return Err(JsonError::UnexpectedByte);
                    }
                    let key = self.string()?;
                    self.ws();
                    self.expect(b':')?;
                    self.ws();
                    let v = self.value(depth + 1)?;
                    members.push((key, v));
                    self.ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Ok(Value::Obj(members));
                        }
                        _ => return Err(JsonError::UnexpectedByte),
                    }
                }
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(JsonError::UnexpectedByte),
        }
    }

    fn string(&mut self) -> Result<Span, JsonError> {
        self.expect(b'"')?;
        let start = self.pos;
        loop {
            let c = self.peek()?;
            match c {
                b'"' => {
                    let span = Span {
                        start,
                        end: self.pos,
                    };
                    self.pos += 1;
                    return Ok(span);
                }
                b'\\' => {
                    self.pos += 1;
                    match self.peek()? {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.pos += 1,
                        b'u' => {
                            self.pos += 1;
                            let end = self.pos + 4;
                            let hex = self
                                .src
                                .get(self.pos..end)
                                .ok_or(JsonError::UnexpectedEof)?;
                            if !hex.iter().all(u8::is_ascii_hexdigit) {
                                return Err(JsonError::BadEscape);
                            }
                            self.pos = end;
                        }
                        _ => return Err(JsonError::BadEscape),
                    }
                }
                0..=0x1f => return Err(JsonError::ControlInString),
                _ => self.pos += 1,
            }
        }
    }

    fn number(&mut self) -> Result<Value, JsonError> {
        let start = self.pos;
        if self.peek()? == b'-' {
            self.pos += 1;
        }
        let digits = |p: &mut Self| {
            let s = p.pos;
            while p.src.get(p.pos).is_some_and(u8::is_ascii_digit) {
                p.pos += 1;
            }
            p.pos > s
        };
        if !digits(self) {
            return Err(JsonError::UnexpectedByte);
        }
        if self.src.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !digits(self) {
                return Err(JsonError::UnexpectedByte);
            }
        }
        if matches!(self.src.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.src.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !digits(self) {
                return Err(JsonError::UnexpectedByte);
            }
        }
        Ok(Value::Num(Span {
            start,
            end: self.pos,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_documents_with_spans() {
        let src = br#"{"a": [1, -2.5e3, "x\"y", true, null], "b": {"c": "42"}}"#;
        let v = parse(src).unwrap();
        let a = v.get(src, b"a").unwrap().as_arr().unwrap();
        assert_eq!(a.len(), 5);
        assert_eq!(a[0].as_u64(src), Some(1));
        assert_eq!(a[1].as_u64(src), None);
        let s = a[2].as_str_span().unwrap();
        assert_eq!(decode_string(s.bytes(src)).unwrap(), b"x\"y");
        assert_eq!(
            v.get(src, b"b")
                .unwrap()
                .get(src, b"c")
                .unwrap()
                .as_u64(src),
            Some(42)
        );
    }

    #[test]
    fn escaped_keys_and_surrogates_decode() {
        let src = br#"{"fi\u006ces": "\ud83d\ude00\u00e9"}"#;
        let v = parse(src).unwrap();
        let s = v.get(src, b"files").unwrap().as_str_span().unwrap();
        assert_eq!(
            decode_string(s.bytes(src)).unwrap(),
            "\u{1f600}\u{e9}".as_bytes()
        );
    }

    #[test]
    fn rejects_malformed_and_deep_input() {
        assert_eq!(parse(b"{"), Err(JsonError::UnexpectedEof));
        assert_eq!(parse(b"[1,]"), Err(JsonError::UnexpectedByte));
        assert_eq!(parse(b"\"\\q\""), Err(JsonError::BadEscape));
        assert_eq!(parse(b"\"a\nb\""), Err(JsonError::ControlInString));
        assert_eq!(parse(b"1 2"), Err(JsonError::TrailingData));
        let deep = "[".repeat(MAX_DEPTH + 1);
        assert_eq!(parse(deep.as_bytes()), Err(JsonError::TooDeep));
    }
}
