#![forbid(unsafe_code)]

//! Closed JSON report writer (INV-RED-2, INV-RED-4).
//!
//! Every key and every name value must be a `&'static str` from this crate, so
//! the writer has no way to accept bytes read from a target. The only other
//! values it writes are numbers, booleans, canonical handles (`str@...#...`,
//! `sym@...#...`), SHA-256 digests in hex, and closed [`Token`] values.

use lyse_proto::handle::Handle;
use lyse_proto::hash::hex_encode;
use lyse_proto::token::Token;

#[derive(Default)]
pub struct JsonOut {
    buf: String,
    /// One entry per open container: `true` once it holds a value.
    filled: Vec<bool>,
    after_key: bool,
}

impl JsonOut {
    pub fn new() -> Self {
        Self::default()
    }

    fn sep(&mut self) {
        if self.after_key {
            self.after_key = false;
            return;
        }
        if let Some(f) = self.filled.last_mut() {
            if *f {
                self.buf.push(',');
            }
            *f = true;
        }
    }

    pub fn key(&mut self, k: &'static str) {
        debug_assert!(k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
        self.sep();
        self.buf.push('"');
        self.buf.push_str(k);
        self.buf.push_str("\":");
        self.after_key = true;
    }

    pub fn begin_obj(&mut self) {
        self.sep();
        self.buf.push('{');
        self.filled.push(false);
    }

    pub fn end_obj(&mut self) {
        self.filled.pop();
        self.buf.push('}');
    }

    pub fn begin_arr(&mut self) {
        self.sep();
        self.buf.push('[');
        self.filled.push(false);
    }

    pub fn end_arr(&mut self) {
        self.filled.pop();
        self.buf.push(']');
    }

    pub fn u64(&mut self, v: u64) {
        self.sep();
        self.buf.push_str(&v.to_string());
    }

    pub fn i64(&mut self, v: i64) {
        self.sep();
        self.buf.push_str(&v.to_string());
    }

    pub fn bool(&mut self, v: bool) {
        self.sep();
        self.buf.push_str(if v { "true" } else { "false" });
    }

    pub fn null(&mut self) {
        self.sep();
        self.buf.push_str("null");
    }

    /// A closed enum name or other literal owned by this crate.
    pub fn name(&mut self, v: &'static str) {
        debug_assert!(
            v.bytes()
                .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
        );
        self.sep();
        self.buf.push('"');
        self.buf.push_str(v);
        self.buf.push('"');
    }

    pub fn handle(&mut self, h: &Handle) {
        self.sep();
        self.buf.push('"');
        self.buf.push_str(&h.to_string());
        self.buf.push('"');
    }

    pub fn digest(&mut self, d: &[u8; 32]) {
        self.sep();
        self.buf.push('"');
        self.buf.push_str(&hex_encode(d));
        self.buf.push('"');
    }

    pub fn field_u64(&mut self, k: &'static str, v: u64) {
        self.key(k);
        self.u64(v);
    }

    pub fn field_bool(&mut self, k: &'static str, v: bool) {
        self.key(k);
        self.bool(v);
    }

    pub fn field_name(&mut self, k: &'static str, v: &'static str) {
        self.key(k);
        self.name(v);
    }

    pub fn field_handle(&mut self, k: &'static str, h: Option<&Handle>) {
        self.key(k);
        match h {
            Some(h) => self.handle(h),
            None => self.null(),
        }
    }

    pub fn field_digest(&mut self, k: &'static str, d: &[u8; 32]) {
        self.key(k);
        self.digest(d);
    }

    /// One closed token as a compact array, for example `["sym","sym@ro:0x4#..."]`.
    pub fn token(&mut self, t: &Token) {
        self.begin_arr();
        match *t {
            Token::Keyword(k) => {
                self.name("kw");
                self.u64(u64::from(k.as_u16()));
            }
            Token::Operator(o) => {
                self.name("op");
                self.u64(u64::from(o.as_u16()));
            }
            Token::Punct(p) => {
                self.name("punct");
                self.u64(u64::from(p.as_u8()));
            }
            Token::Layout(l) => {
                self.name("layout");
                self.u64(u64::from(l.as_u8()));
            }
            Token::Mnemonic(i) => {
                self.name("mnem");
                self.u64(u64::from(i));
            }
            Token::Register(i) => {
                self.name("reg");
                self.u64(u64::from(i));
            }
            Token::Number {
                value,
                width,
                radix,
            } => {
                self.name("num");
                self.u64(value);
                self.u64(u64::from(width));
                self.u64(u64::from(radix.as_u8()));
            }
            Token::Local(s) => {
                self.name("local");
                self.u64(u64::from(s));
            }
            Token::Label(s) => {
                self.name("label");
                self.u64(u64::from(s));
            }
            Token::FnRef(a) => {
                self.name("fnref");
                self.u64(a);
            }
            Token::DataRef(a) => {
                self.name("dataref");
                self.u64(a);
            }
            Token::TypeRef { type_id, offset } => {
                self.name("typeref");
                self.u64(u64::from(type_id));
                self.u64(u64::from(offset));
            }
            Token::FieldRef { type_id, offset } => {
                self.name("fieldref");
                self.u64(u64::from(type_id));
                self.u64(u64::from(offset));
            }
            Token::StrRef(h) => {
                self.name("str");
                self.handle(&h);
            }
            Token::SymRef(h) => {
                self.name("sym");
                self.handle(&h);
            }
            Token::SafeToken(i) => {
                self.name("safe");
                self.u64(u64::from(i));
            }
            Token::Diag(d) => {
                self.name("diag");
                self.u64(u64::from(d.as_u16()));
            }
        }
        self.end_arr();
    }

    pub fn into_string(self) -> String {
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lyse_proto::handle::{HandleKind, HandleLoc};
    use lyse_proto::token::Punct;

    #[test]
    fn writes_closed_values_only() {
        let h = Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::RoData(4), b"secret");
        let mut j = JsonOut::new();
        j.begin_obj();
        j.field_u64("n", 3);
        j.field_name("kind", "asar");
        j.field_handle("h", Some(&h));
        j.field_handle("none", None);
        j.key("toks");
        j.begin_arr();
        j.token(&Token::Punct(Punct::Semi));
        j.token(&Token::SymRef(h));
        j.end_arr();
        j.end_obj();
        let s = j.into_string();
        assert!(s.starts_with("{\"n\":3,\"kind\":\"asar\",\"h\":\"sym@ro:0x4#"));
        assert!(s.contains("\"none\":null"));
        assert!(s.contains("[[\"punct\",7],[\"sym\",\"sym@ro:0x4#"));
        assert!(!s.contains("secret"));
    }
}
