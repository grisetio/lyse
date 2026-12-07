//! Strict std-only RFC 8259 JSON parser and serializer (no `serde`, zero `unsafe`).

use std::collections::BTreeMap;
use std::fmt::Write as _;

const MAX_DEPTH: usize = 128;

/// Dynamic JSON value with exact 64-bit integer preservation.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn obj(entries: impl IntoIterator<Item = (impl Into<String>, JsonValue)>) -> Self {
        let mut map = BTreeMap::new();
        for (k, v) in entries {
            map.insert(k.into(), v);
        }
        Self::Object(map)
    }

    pub fn opt_str(s: Option<&str>) -> Self {
        match s {
            Some(v) => Self::Str(v.to_string()),
            None => Self::Null,
        }
    }

    pub fn opt_u64(v: Option<u64>) -> Self {
        match v {
            Some(n) => Self::Uint(n),
            None => Self::Null,
        }
    }

    pub fn opt_f64(v: Option<f64>) -> Self {
        match v {
            Some(n) if n.is_finite() => Self::Float(n),
            _ => Self::Null,
        }
    }

    pub fn num_f64(v: f64) -> Self {
        if v.is_finite() {
            Self::Float(v)
        } else {
            Self::Null
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::Uint(n) => Some(n),
            Self::Int(n) if n >= 0 => Some(n as u64),
            Self::Float(f) if f.is_finite() && f >= 0.0 && f.fract() == 0.0 => Some(f as u64),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::Int(n) => Some(n),
            Self::Uint(n) => i64::try_from(n).ok(),
            Self::Float(f) if f.is_finite() && f.fract() == 0.0 => Some(f as i64),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match *self {
            Self::Float(f) => Some(f),
            Self::Int(n) => Some(n as f64),
            Self::Uint(n) => Some(n as f64),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }

    pub fn get_path(&self, path: &[&str]) -> Option<&JsonValue> {
        let mut cur = self;
        for &seg in path {
            cur = cur.get(seg)?;
        }
        Some(cur)
    }

    /// Compact single-line RFC 8259 JSON representation (suitable for JSONL).
    pub fn to_compact_string(&self) -> String {
        let mut out = String::new();
        self.write_compact(&mut out);
        out
    }

    /// Pretty-printed 2-space indented JSON representation with trailing newline.
    pub fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0);
        out.push('\n');
        out
    }

    fn write_compact(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Uint(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Float(f) => {
                if f.is_finite() {
                    format_f64(out, *f);
                } else {
                    out.push_str("null");
                }
            }
            Self::Str(s) => write_escaped_str(out, s),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_compact(out);
                }
                out.push(']');
            }
            Self::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_escaped_str(out, k);
                    out.push(':');
                    v.write_compact(out);
                }
                out.push('}');
            }
        }
    }

    fn write_pretty(&self, out: &mut String, indent: usize) {
        match self {
            Self::Array(items) if items.is_empty() => out.push_str("[]"),
            Self::Object(map) if map.is_empty() => out.push_str("{}"),
            Self::Array(items) => {
                out.push_str("[\n");
                let child = indent + 2;
                for (i, item) in items.iter().enumerate() {
                    push_indent(out, child);
                    item.write_pretty(out, child);
                    if i + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                push_indent(out, indent);
                out.push(']');
            }
            Self::Object(map) => {
                out.push_str("{\n");
                let child = indent + 2;
                for (i, (k, v)) in map.iter().enumerate() {
                    push_indent(out, child);
                    write_escaped_str(out, k);
                    out.push_str(": ");
                    v.write_pretty(out, child);
                    if i + 1 < map.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                push_indent(out, indent);
                out.push('}');
            }
            _ => self.write_compact(out),
        }
    }
}

impl From<bool> for JsonValue {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<u64> for JsonValue {
    fn from(v: u64) -> Self {
        Self::Uint(v)
    }
}

impl From<u32> for JsonValue {
    fn from(v: u32) -> Self {
        Self::Uint(u64::from(v))
    }
}

impl From<usize> for JsonValue {
    fn from(v: usize) -> Self {
        Self::Uint(v as u64)
    }
}

impl From<i64> for JsonValue {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl From<f64> for JsonValue {
    fn from(v: f64) -> Self {
        Self::num_f64(v)
    }
}

impl From<String> for JsonValue {
    fn from(v: String) -> Self {
        Self::Str(v)
    }
}

impl From<&str> for JsonValue {
    fn from(v: &str) -> Self {
        Self::Str(v.to_string())
    }
}

fn push_indent(out: &mut String, n: usize) {
    for _ in 0..n {
        out.push(' ');
    }
}

fn format_f64(out: &mut String, f: f64) {
    if f == 0.0 {
        out.push_str("0.0");
        return;
    }
    let s = format!("{f:.6}");
    let trimmed = s.trim_end_matches('0');
    if trimmed.ends_with('.') {
        out.push_str(trimmed);
        out.push('0');
    } else {
        out.push_str(trimmed);
    }
}

/// Format a quoted JSON string with full RFC 8259 escaping.
pub fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    write_escaped_str(&mut out, s);
    out
}

pub fn write_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Parse one complete RFC 8259 JSON document.
pub fn parse_json(input: &str) -> std::result::Result<JsonValue, String> {
    let mut p = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    let val = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing bytes at offset {}", p.pos));
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> std::result::Result<JsonValue, String> {
        if depth > MAX_DEPTH {
            return Err("JSON nesting depth exceeded".into());
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| format!("unexpected EOF at offset {}", self.pos))?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::Str),
            b't' => self.expect_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.expect_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.expect_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!(
                "unexpected byte 0x{other:02x} at offset {}",
                self.pos
            )),
        }
    }

    fn expect_literal(
        &mut self,
        lit: &[u8],
        val: JsonValue,
    ) -> std::result::Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at offset {}", self.pos))
        }
    }

    fn parse_object(&mut self, depth: usize) -> std::result::Result<JsonValue, String> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key string at offset {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> std::result::Result<JsonValue, String> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> std::result::Result<String, String> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| format!("unterminated escape at offset {}", self.pos))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate: must be followed by \uXXXX low surrogate.
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(format!(
                                        "unpaired UTF-16 high surrogate at offset {}",
                                        self.pos
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(format!(
                                        "invalid UTF-16 low surrogate at offset {}",
                                        self.pos
                                    ));
                                }
                                let cp = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| "invalid unicode scalar".to_string())?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(format!(
                                    "unexpected UTF-16 low surrogate at offset {}",
                                    self.pos
                                ));
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or_else(|| "invalid unicode scalar".to_string())?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(format!(
                                "invalid string escape \\x{other:02x} at offset {}",
                                self.pos
                            ));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(format!(
                        "unescaped control byte 0x{b:02x} in string at offset {}",
                        self.pos
                    ));
                }
                _ => {
                    // Decode UTF-8 chunk directly up to next '"' or '\\' or control byte.
                    let start = self.pos;
                    while self.pos < self.bytes.len() {
                        let c = self.bytes[self.pos];
                        if c == b'"' || c == b'\\' || c < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| format!("invalid UTF-8 in string at offset {start}"))?;
                    out.push_str(slice);
                }
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_hex4(&mut self) -> std::result::Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| format!("truncated \\u escape at offset {}", self.pos))?;
        let s = std::str::from_utf8(slice)
            .map_err(|_| format!("invalid \\u escape at offset {}", self.pos))?;
        let v = u16::from_str_radix(s, 16)
            .map_err(|_| format!("invalid hex in \\u{s} at offset {}", self.pos))?;
        self.pos += 4;
        Ok(v)
    }

    fn parse_number(&mut self) -> std::result::Result<JsonValue, String> {
        let start = self.pos;
        let neg = self.peek() == Some(b'-');
        if neg {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!("leading zero in number at offset {start}"));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid number at offset {start}")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("expected digit after '.' at offset {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("expected exponent digit at offset {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| format!("invalid UTF-8 in number at offset {start}"))?;
        if !is_float {
            if neg {
                if let Ok(v) = text.parse::<i64>() {
                    return Ok(JsonValue::Int(v));
                }
            } else if let Ok(v) = text.parse::<u64>() {
                return Ok(JsonValue::Uint(v));
            }
        }
        let f = text
            .parse::<f64>()
            .map_err(|_| format!("invalid float {text:?} at offset {start}"))?;
        if !f.is_finite() {
            return Err(format!("non-finite float {text:?} at offset {start}"));
        }
        Ok(JsonValue::Float(f))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_complex_document() {
        let src = r#"{
            "null": null,
            "bools": [true, false],
            "int": -42,
            "u64": 18446744073709551615,
            "float": 3.25,
            "exp": -1.5e2,
            "str": "hello \"world\"\n\t\\/\u0041\uD83D\uDE00",
            "nested": {"a": [1, 2, {"b": "ok"}]}
        }"#;
        let v = parse_json(src).unwrap();
        assert_eq!(v.get("int").and_then(JsonValue::as_i64), Some(-42));
        assert_eq!(v.get("u64").and_then(JsonValue::as_u64), Some(u64::MAX));
        assert_eq!(v.get("float").and_then(JsonValue::as_f64), Some(3.25));
        assert_eq!(v.get("exp").and_then(JsonValue::as_f64), Some(-150.0));
        assert_eq!(
            v.get("str").and_then(JsonValue::as_str),
            Some("hello \"world\"\n\t\\/A😀")
        );
        assert_eq!(
            v.get_path(&["nested", "a"])
                .and_then(JsonValue::as_array)
                .map(|a| a.len()),
            Some(3)
        );
        let compact = v.to_compact_string();
        assert_eq!(parse_json(&compact).unwrap(), v);
        let pretty = v.to_pretty_string();
        assert_eq!(parse_json(&pretty).unwrap(), v);
    }

    #[test]
    fn rejects_malformed_json() {
        for bad in [
            "",
            "[1,]",
            "{\"a\": 1,}",
            "{a: 1}",
            "01",
            "\"raw\nnewline\"",
            "\"\\uD800\"",
            "1 2",
            "tru",
        ] {
            assert!(parse_json(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn non_finite_float_serializes_as_null() {
        let j = JsonValue::obj([
            ("nan", JsonValue::from(f64::NAN)),
            ("inf", JsonValue::from(f64::INFINITY)),
        ]);
        assert_eq!(j.to_compact_string(), r#"{"inf":null,"nan":null}"#);
    }
}
