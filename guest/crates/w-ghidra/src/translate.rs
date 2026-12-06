//! Closed translation of the Ghidra token stream into [`Token`] (§6.2).
//!
//! `LyseDecompileRpc.java` walks Ghidra's `ClangTokenGroup` and emits one JSON
//! object per token. This module is the only consumer of that stream, and it
//! treats every byte as hostile:
//!
//! - Comments and any unknown token kind are dropped (INV-RED-2).
//! - A name becomes text only through a `SAFE_TOKENS` index (INV-RED-3).
//! - Every other name, string, type, or field becomes an address, a handle, a
//!   hashed type ID, a dense local slot, or a dense label ordinal.
//! - Syntax text is re-tokenized against the closed keyword, operator, and
//!   punctuation enums. Unknown identifiers become a [`DiagCode`].
//!
//! No input string is ever copied into the output.
//!
//! # Token objects (`"k"` selects the kind)
//!
//! | `k` | Fields | Output |
//! |---|---|---|
//! | `syn` | `t` text, `u` unary hint | Keywords, operators, punctuation, numbers, spaces |
//! | `sp` | | `Layout::Space` |
//! | `br` | `i` indent | `Layout::Newline` plus `Indent`/`Dedent` |
//! | `num` | `v` value, `w` bits, `r` radix, `neg`, `fp` | `Number` |
//! | `var` | `v` local identity | `Local(slot)` |
//! | `glob` | `a` address, `n` name | `SafeToken` or `DataRef` |
//! | `fn` | `a` entry, `n` name | `SafeToken` or `FnRef` |
//! | `ext` | `a` reference address, `n` imported name | `SafeToken` or `SymRef` |
//! | `str` | `a` address, `h` 12-hex hash of raw bytes | `StrRef` |
//! | `type` | `n` name, `tp` path, `bi` builtin, `sz` size | `Keyword`, `SafeToken`, or `TypeRef` |
//! | `field` | `tp` parent path, `o` offset | `FieldRef` |
//! | `label` | `a` address | `Label(ord)` |
//! | `diag` | `c` code | `Diag` |
//! | `cmt` or anything else | | dropped |

use std::collections::HashMap;

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::{hex_decode_lower_fixed, sha256};
use lyse_proto::token::{
    DiagCode, Keyword, Layout, Operator, Punct, Radix, Token, lookup_safe_token,
};
use lyse_proto::wire::MAX_TOKENS_PER_STREAM;

use crate::json::Value;

/// Most `Layout::Space` tokens emitted for one whitespace run.
const MAX_SPACE_RUN: usize = 16;
/// Deepest indentation the translator tracks.
const MAX_INDENT_DEPTH: usize = 256;
/// Domain separator for hashed type IDs.
const TYPE_ID_DOMAIN: &[u8] = b"lyse/w-ghidra/type-id/v1\0";

/// Why a decompile result could not be translated at all. Carries no input text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TranslateError {
    NotObject,
    MissingTokens,
    MissingEntry,
    EntryMismatch,
}

/// Counters for what the translator discarded. Numbers only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub comments_dropped: u32,
    pub unknown_dropped: u32,
    pub truncated: bool,
}

/// A translated function body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Translated {
    /// Entry address in lyse's address space.
    pub entry_va: u64,
    pub tokens: Vec<Token>,
    pub stats: Stats,
}

/// Address translation between lyse and Ghidra: `ghidra = lyse + delta`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AddrMap {
    pub delta: u64,
}

impl AddrMap {
    pub const fn to_ghidra(self, va: u64) -> u64 {
        va.wrapping_add(self.delta)
    }

    pub const fn to_lyse(self, va: u64) -> u64 {
        va.wrapping_sub(self.delta)
    }
}

/// Stable 32-bit type ID derived from a Ghidra data type path. The path is
/// hashed with a domain separator and never leaves the guest.
pub fn type_id_for(path: &str) -> u32 {
    let mut buf = Vec::with_capacity(TYPE_ID_DOMAIN.len() + path.len());
    buf.extend_from_slice(TYPE_ID_DOMAIN);
    buf.extend_from_slice(path.as_bytes());
    let d = sha256(&buf);
    // 0 is reserved for "unknown parent type".
    u32::from_be_bytes([d[0], d[1], d[2], d[3]]).max(1)
}

/// Translate a `decompile` result object. `expected_ghidra_va` is the entry
/// the adapter asked for; a result for any other function is rejected.
pub fn translate_result(
    result: &Value,
    expected_ghidra_va: u64,
    map: AddrMap,
) -> Result<Translated, TranslateError> {
    if !result.is_object() {
        return Err(TranslateError::NotObject);
    }
    let entry = result
        .get("entry_va")
        .and_then(Value::as_addr)
        .ok_or(TranslateError::MissingEntry)?;
    if entry != expected_ghidra_va {
        return Err(TranslateError::EntryMismatch);
    }
    let items = result
        .get("tokens")
        .and_then(Value::as_array)
        .ok_or(TranslateError::MissingTokens)?;
    let engine_truncated = result.get("truncated").and_then(Value::as_bool) == Some(true);
    let (tokens, mut stats) = translate_tokens(items, map, engine_truncated);
    stats.truncated |= engine_truncated;
    Ok(Translated {
        entry_va: map.to_lyse(entry),
        tokens,
        stats,
    })
}

/// Translate a token array. Never fails: malformed entries are dropped.
pub fn translate_tokens(
    items: &[Value],
    map: AddrMap,
    engine_truncated: bool,
) -> (Vec<Token>, Stats) {
    let mut t = Translator::new(map);
    for item in items {
        if t.full() {
            t.stats.truncated = true;
            break;
        }
        t.item(item);
    }
    t.finish(engine_truncated)
}

struct Translator {
    map: AddrMap,
    out: Vec<Token>,
    stats: Stats,
    locals: HashMap<u64, u32>,
    labels: HashMap<u64, u32>,
    indents: Vec<u64>,
}

/// Room kept free for the trailing `TruncatedFunction` diagnostic.
const TOKEN_BUDGET: usize = MAX_TOKENS_PER_STREAM - 1;

impl Translator {
    fn new(map: AddrMap) -> Self {
        Self {
            map,
            out: Vec::new(),
            stats: Stats::default(),
            locals: HashMap::new(),
            labels: HashMap::new(),
            indents: vec![0],
        }
    }

    fn full(&self) -> bool {
        self.out.len() >= TOKEN_BUDGET
    }

    fn push(&mut self, tok: Token) {
        if self.full() {
            self.stats.truncated = true;
            return;
        }
        // Belt and braces: every constructed token is valid by construction.
        if tok.validate().is_ok() {
            self.out.push(tok);
        } else {
            self.stats.unknown_dropped += 1;
        }
    }

    fn finish(mut self, engine_truncated: bool) -> (Vec<Token>, Stats) {
        if self.stats.truncated || engine_truncated {
            self.out.truncate(TOKEN_BUDGET);
            self.out.push(Token::Diag(DiagCode::TruncatedFunction));
        }
        (self.out, self.stats)
    }

    fn item(&mut self, item: &Value) {
        let Some(kind) = item.get("k").and_then(Value::as_str) else {
            self.stats.unknown_dropped += 1;
            return;
        };
        match kind {
            "syn" => {
                let unary = item.get("u").and_then(Value::as_bool) == Some(true);
                match item.get("t").and_then(Value::as_str) {
                    Some(text) => self.syntax(text, unary),
                    None => self.stats.unknown_dropped += 1,
                }
            }
            "sp" => self.push(Token::Layout(Layout::Space)),
            "br" => self.line_break(item),
            "num" => self.number(item),
            "var" => self.local(item),
            "glob" => self.global(item),
            "fn" => self.function(item),
            "ext" => self.external(item),
            "str" => self.string(item),
            "type" => self.data_type(item),
            "field" => self.field(item),
            "label" => self.label(item),
            "diag" => self.diag(item),
            "cmt" => self.stats.comments_dropped += 1,
            _ => self.stats.unknown_dropped += 1,
        }
    }

    fn addr(&self, item: &Value) -> Option<u64> {
        item.get("a")
            .and_then(Value::as_addr)
            .map(|a| self.map.to_lyse(a))
    }

    fn safe_name(item: &Value) -> Option<u16> {
        item.get("n")
            .and_then(Value::as_str)
            .and_then(safe_token_for)
    }

    fn line_break(&mut self, item: &Value) {
        self.push(Token::Layout(Layout::Newline));
        let Some(level) = item.get("i").and_then(Value::as_u64) else {
            return;
        };
        // Unit-agnostic: each strictly deeper level is one Indent; returning
        // to a shallower level pops one Dedent per stacked level.
        while self.indents.len() > 1 && level < *self.indents.last().unwrap_or(&0) {
            self.indents.pop();
            self.push(Token::Layout(Layout::Dedent));
        }
        if level > *self.indents.last().unwrap_or(&0) && self.indents.len() < MAX_INDENT_DEPTH {
            self.indents.push(level);
            self.push(Token::Layout(Layout::Indent));
        }
    }

    fn number(&mut self, item: &Value) {
        if item.get("fp").and_then(Value::as_bool) == Some(true) {
            self.push(Token::Diag(DiagCode::FloatingPointOmitted));
            return;
        }
        let Some(value) = item.get("v").and_then(Value::as_addr) else {
            self.stats.unknown_dropped += 1;
            return;
        };
        let width = item
            .get("w")
            .and_then(Value::as_u64)
            .map_or(64, |w| w.clamp(1, 64)) as u8;
        let radix = match item.get("r").and_then(Value::as_str) {
            Some("dec") => Radix::Dec,
            Some("oct") => Radix::Oct,
            Some("bin") => Radix::Bin,
            _ => Radix::Hex,
        };
        if item.get("neg").and_then(Value::as_bool) == Some(true) {
            self.push(Token::Operator(Operator::Sub));
        }
        self.push(Token::Number {
            value,
            width,
            radix,
        });
    }

    fn local(&mut self, item: &Value) {
        let Some(id) = item.get("v").and_then(Value::as_u64) else {
            self.stats.unknown_dropped += 1;
            return;
        };
        let next = self.locals.len() as u32;
        let slot = *self.locals.entry(id).or_insert(next);
        self.push(Token::Local(slot));
    }

    fn label(&mut self, item: &Value) {
        let Some(a) = self.addr(item) else {
            self.stats.unknown_dropped += 1;
            return;
        };
        let next = self.labels.len() as u32;
        let ord = *self.labels.entry(a).or_insert(next);
        self.push(Token::Label(ord));
    }

    fn global(&mut self, item: &Value) {
        let tok = match (Self::safe_name(item), self.addr(item)) {
            (Some(idx), _) => Token::SafeToken(idx),
            (None, Some(a)) => Token::DataRef(a),
            (None, None) => Token::Diag(DiagCode::UnknownIntrinsic),
        };
        self.push(tok);
    }

    fn function(&mut self, item: &Value) {
        let tok = match (Self::safe_name(item), self.addr(item)) {
            (Some(idx), _) => Token::SafeToken(idx),
            (None, Some(a)) => Token::FnRef(a),
            (None, None) => Token::Diag(DiagCode::UnresolvedIndirectCall),
        };
        self.push(tok);
    }

    fn external(&mut self, item: &Value) {
        if let Some(idx) = Self::safe_name(item) {
            self.push(Token::SafeToken(idx));
            return;
        }
        let name = item.get("n").and_then(Value::as_str);
        let tok = match (name, self.addr(item)) {
            (Some(n), Some(a)) => Token::SymRef(Handle::from_raw_bytes(
                HandleKind::Sym,
                HandleLoc::Va(a),
                n.as_bytes(),
            )),
            (None, Some(a)) => Token::FnRef(a),
            (_, None) => Token::Diag(DiagCode::UnresolvedIndirectCall),
        };
        self.push(tok);
    }

    fn string(&mut self, item: &Value) {
        let hash = item
            .get("h")
            .and_then(Value::as_str)
            .and_then(hex_decode_lower_fixed::<6>);
        let tok = match (self.addr(item), hash) {
            (Some(a), Some(hash6)) => Token::StrRef(Handle {
                kind: HandleKind::Str,
                loc: HandleLoc::Va(a),
                hash6,
            }),
            (Some(a), None) => Token::DataRef(a),
            (None, _) => Token::Diag(DiagCode::UnknownIntrinsic),
        };
        self.push(tok);
    }

    fn data_type(&mut self, item: &Value) {
        let name = item.get("n").and_then(Value::as_str);
        let builtin = item.get("bi").and_then(Value::as_bool) == Some(true);
        let size = item.get("sz").and_then(Value::as_u64).unwrap_or(0);
        if builtin && let Some(kw) = name.and_then(|n| builtin_keyword(n, size)) {
            self.push(Token::Keyword(kw));
            return;
        }
        if let Some(idx) = name.and_then(safe_token_for) {
            self.push(Token::SafeToken(idx));
            return;
        }
        let path = item.get("tp").and_then(Value::as_str).or(name);
        let tok = match path {
            Some(p) => Token::TypeRef {
                type_id: type_id_for(p),
                offset: 0,
            },
            None => Token::Diag(DiagCode::TypeInferenceFallback),
        };
        self.push(tok);
    }

    fn field(&mut self, item: &Value) {
        let type_id = item
            .get("tp")
            .and_then(Value::as_str)
            .map_or(0, type_id_for);
        let Some(offset) = item
            .get("o")
            .and_then(Value::as_u64)
            .and_then(|o| u32::try_from(o).ok())
        else {
            self.stats.unknown_dropped += 1;
            return;
        };
        self.push(Token::FieldRef { type_id, offset });
    }

    fn diag(&mut self, item: &Value) {
        match item
            .get("c")
            .and_then(Value::as_u64)
            .and_then(|c| u16::try_from(c).ok())
            .and_then(DiagCode::from_u16)
        {
            Some(code) => self.push(Token::Diag(code)),
            None => self.stats.unknown_dropped += 1,
        }
    }

    /// Re-tokenize engine syntax text against the closed enums.
    fn syntax(&mut self, text: &str, unary: bool) {
        let b = text.as_bytes();
        let mut i = 0;
        let mut spaces = 0usize;
        while i < b.len() {
            let c = b[i];
            if c == b' ' || c == b'\t' {
                if spaces < MAX_SPACE_RUN {
                    let l = if c == b'\t' {
                        Layout::Tab
                    } else {
                        Layout::Space
                    };
                    self.push(Token::Layout(l));
                }
                spaces += 1;
                i += 1;
                continue;
            }
            spaces = 0;
            if c == b'\n' {
                self.push(Token::Layout(Layout::Newline));
                i += 1;
            } else if c.is_ascii_alphabetic() || c == b'_' {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                self.identifier(&text[start..i]);
            } else if c.is_ascii_digit() {
                i = self.literal(b, i);
            } else if c == b'"' || c == b'\'' {
                // A quoted literal never belongs in syntax text. Skip it whole.
                i += 1;
                while i < b.len() && b[i] != c {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
                self.push(Token::Diag(DiagCode::UnknownIntrinsic));
            } else if let Some((tok, len)) = match_symbol(&b[i..], unary) {
                self.push(tok);
                i += len;
            } else {
                // Unknown byte or a non-ASCII character: drop the whole char.
                let ch_len = text[i..].chars().next().map_or(1, char::len_utf8);
                self.stats.unknown_dropped += 1;
                i += ch_len;
            }
        }
    }

    fn identifier(&mut self, word: &str) {
        if let Some(kw) = keyword_for(word) {
            self.push(Token::Keyword(kw));
        } else if let Some(idx) = safe_token_for(word) {
            self.push(Token::SafeToken(idx));
        } else {
            // Engine intrinsics (CONCAT44, ZEXT48, halt_baddata, ...) or
            // anything hostile: reveal only that something was there.
            self.push(Token::Diag(DiagCode::UnknownIntrinsic));
        }
    }

    /// Parse a numeric literal starting at `i` and return the index after it.
    fn literal(&mut self, b: &[u8], start: usize) -> usize {
        let mut i = start;
        let hex = b.len() > i + 1 && b[i] == b'0' && (b[i + 1] == b'x' || b[i + 1] == b'X');
        let (radix, digits_start) = if hex { (16, i + 2) } else { (10, i) };
        i = digits_start;
        while i < b.len() && (b[i] as char).is_digit(radix) {
            i += 1;
        }
        let digits = core::str::from_utf8(&b[digits_start..i]).unwrap_or("");
        let parsed = u64::from_str_radix(digits, radix).ok();
        // Integer suffixes and any trailing identifier characters belong to
        // the literal (for example `10U`, `0x1fULL`, or a malformed `1.5f`).
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'.') {
            i += 1;
        }
        let tail_ok = b[digits_start + digits.len()..i]
            .iter()
            .all(|c| matches!(c, b'u' | b'U' | b'l' | b'L'));
        match parsed {
            Some(value) if tail_ok && !digits.is_empty() => self.push(Token::Number {
                value,
                width: 64,
                radix: if hex { Radix::Hex } else { Radix::Dec },
            }),
            _ => self.push(Token::Diag(DiagCode::FloatingPointOmitted)),
        }
        i
    }
}

/// Allowlisted name lookup, accepting one leading underscore for Mach-O C
/// symbols (`_malloc`). The result is only ever an index into `SAFE_TOKENS`.
pub fn safe_token_for(name: &str) -> Option<u16> {
    lookup_safe_token(name).or_else(|| name.strip_prefix('_').and_then(lookup_safe_token))
}

fn keyword_for(word: &str) -> Option<Keyword> {
    (1..=64u16)
        .filter_map(Keyword::from_u16)
        .find(|k| k.as_str() == word)
}

/// Longest match of operator or punctuation text at the start of `b`.
fn match_symbol(b: &[u8], unary: bool) -> Option<(Token, usize)> {
    let mut best: Option<(Token, usize)> = None;
    let mut consider = |tok: Token, s: &str| {
        if b.starts_with(s.as_bytes()) && best.is_none_or(|(_, l)| s.len() > l) {
            best = Some((tok, s.len()));
        }
    };
    for op in (1..=64u16).filter_map(Operator::from_u16) {
        // `*` and `&` resolve to Mul/BitAnd unless the engine said unary.
        let skip = match op {
            Operator::Deref | Operator::AddrOf => !unary,
            Operator::Mul | Operator::BitAnd => unary,
            _ => false,
        };
        if !skip {
            consider(Token::Operator(op), op.as_str());
        }
    }
    for p in (1..=32u8).filter_map(Punct::from_u8) {
        // `!` is always the logical-not operator in pseudocode.
        if p != Punct::Bang {
            consider(Token::Punct(p), p.as_str());
        }
    }
    best
}

/// Map a Ghidra built-in data type name to a closed keyword.
fn builtin_keyword(name: &str, size: u64) -> Option<Keyword> {
    let by_size = |signed: bool| -> Option<Keyword> {
        Some(match (signed, size) {
            (true, 1) => Keyword::Int8,
            (true, 2) => Keyword::Int16,
            (true, 4) => Keyword::Int32,
            (true, 8) => Keyword::Int64,
            (false, 1) => Keyword::Uint8,
            (false, 2) => Keyword::Uint16,
            (false, 4) => Keyword::Uint32,
            (false, 8) => Keyword::Uint64,
            _ => return None,
        })
    };
    let kw = match name {
        "void" => Keyword::Void,
        "bool" => Keyword::Bool,
        "char" => Keyword::Char,
        "short" => Keyword::Short,
        "int" => Keyword::Int,
        "long" => Keyword::Long,
        "float" => Keyword::Float,
        "double" | "longdouble" | "float10" => Keyword::Double,
        "schar" | "sbyte" => Keyword::Int8,
        "uchar" | "byte" | "undefined" | "undefined1" => Keyword::Uint8,
        "ushort" | "word" | "undefined2" | "wchar16" => Keyword::Uint16,
        "uint" | "dword" | "undefined4" | "wchar32" => Keyword::Uint32,
        "qword" | "undefined8" | "ulonglong" => Keyword::Uint64,
        "longlong" => Keyword::Int64,
        "ulong" => return by_size(false).or(Some(Keyword::Uint64)),
        "wchar_t" => return by_size(false),
        "pointer" | "pointer32" | "pointer64" | "addr" => Keyword::UintptrT,
        "size_t" => Keyword::SizeT,
        "ssize_t" => Keyword::SsizeT,
        other => return keyword_for(other),
    };
    Some(kw)
}
