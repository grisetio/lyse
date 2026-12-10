//! Closed translation of IDA output into `lyse-proto` facts and tokens.
//!
//! Everything this module reads is hostile target-derived text: function and
//! data names, string contents, type names, and the Hex-Rays pseudocode.
//! Nothing it writes contains a byte of that text:
//!
//! - Names become an allowlist index ([`Token::SafeToken`], INV-RED-3), an
//!   address ([`Token::FnRef`], [`Token::DataRef`]), a canonical handle
//!   ([`Token::SymRef`], [`Token::StrRef`], §6.3), a hashed type ID, a dense
//!   local slot, or a dense label ordinal.
//! - String literals become `str@<va>#<hash>` handles when they match a string
//!   the database knows. A literal that matches nothing is dropped and marked
//!   with [`UNRESOLVED_LITERAL`].
//! - Comments, preprocessor lines, and calling-convention noise are dropped
//!   (INV-RED-2).
//! - Syntax is re-tokenized against the closed keyword, operator, and
//!   punctuation enums. Anything else is dropped and counted in [`Stats`].
//!
//! The translator never fails on malformed input; it drops what it cannot
//! classify. Every emitted token passes [`Token::validate`].

use std::collections::HashMap;

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::sha256;
use lyse_proto::id::FnContentHash;
use lyse_proto::token::{
    DiagCode, Keyword, Layout, Operator, Punct, Radix, Token, lookup_safe_token,
};
use lyse_proto::wire::{
    CallKind, CallRecord, FnRecord, ImpRecord, MAX_CALLS, MAX_FNS, MAX_IMPS, MAX_SEGS, MAX_STRS,
    MAX_TOKENS_PER_STREAM, MAX_XREFS, SegRecord, StrRecord, T0T1Facts, XrefKind, XrefRecord,
};

use crate::backend::RawFacts;

/// Diagnostic emitted where a string literal matched no known string.
/// `lyse-proto` has no dedicated code for this yet.
pub const UNRESOLVED_LITERAL: DiagCode = DiagCode::TypeInferenceFallback;
/// File offset recorded when IDA does not expose one (idalib has no
/// `get_fileregion_offset`).
pub const UNKNOWN_FILE_OFF: u64 = u64::MAX;

/// Longest name the translator tries to match against the name table.
const MAX_NAME_SCAN: usize = 1024;
/// Deepest indentation the translator tracks.
const MAX_INDENT_DEPTH: usize = 256;
const TYPE_ID_DOMAIN: &[u8] = b"lyse/engine-ida/type-id/v1\0";
const FIELD_ID_DOMAIN: &[u8] = b"lyse/engine-ida/field-id/v1\0";

/// Counters for what the translator discarded. Numbers only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub comments_dropped: u32,
    pub unknown_dropped: u32,
    pub literals_unresolved: u32,
    pub truncated: bool,
}

/// A translated function body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Translated {
    pub entry_va: u64,
    pub tokens: Vec<Token>,
    pub stats: Stats,
}

/// Stable 32-bit ID for a type name, derived with a domain separator.
/// 0 is reserved for "unknown parent type".
pub fn type_id_for(name: &str) -> u32 {
    hashed_id(TYPE_ID_DOMAIN, name)
}

/// Stable 32-bit ID for a struct member name that IDA prints without an
/// offset. Used as the `type_id` of a `FieldRef` with offset 0.
pub fn field_id_for(name: &str) -> u32 {
    hashed_id(FIELD_ID_DOMAIN, name)
}

fn hashed_id(domain: &[u8], name: &str) -> u32 {
    let mut buf = Vec::with_capacity(domain.len() + name.len());
    buf.extend_from_slice(domain);
    buf.extend_from_slice(name.as_bytes());
    let d = sha256(&buf);
    u32::from_be_bytes([d[0], d[1], d[2], d[3]]).max(1)
}

/// What a name in the database resolves to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resolved {
    Fn(u64),
    Import(Handle),
    Str(Handle),
    Data(u64),
    Type(u32),
    Safe(u16),
}

/// Name and string lookup tables built once per database. Keys are hostile
/// text, but lookups only ever yield closed [`Resolved`] values.
#[derive(Debug, Default, Clone)]
pub struct SymbolTable {
    names: HashMap<String, Resolved>,
    /// SHA-256 of raw string bytes to the lowest VA holding them.
    strings: HashMap<[u8; 32], u64>,
}

impl SymbolTable {
    pub fn from_facts(facts: &RawFacts) -> Self {
        let mut t = Self::default();
        for s in &facts.strings {
            t.strings
                .entry(sha256(&s.bytes))
                .and_modify(|va| *va = (*va).min(s.va))
                .or_insert(s.va);
        }
        let str_at: HashMap<u64, &[u8]> = facts
            .strings
            .iter()
            .map(|s| (s.va, s.bytes.as_slice()))
            .collect();
        let fn_starts: HashMap<u64, bool> = facts
            .functions
            .iter()
            .map(|f| (f.start, f.is_lib))
            .collect();
        for ty in &facts.type_names {
            t.names
                .entry(ty.clone())
                .or_insert(Resolved::Type(type_id_for(ty)));
        }
        for n in &facts.names {
            let r = if let Some(idx) = lookup_safe_token(&n.name) {
                Resolved::Safe(idx)
            } else if fn_starts.contains_key(&n.va) {
                Resolved::Fn(n.va)
            } else if let Some(bytes) = str_at.get(&n.va) {
                Resolved::Str(Handle::from_raw_bytes(
                    HandleKind::Str,
                    HandleLoc::Va(n.va),
                    bytes,
                ))
            } else {
                Resolved::Data(n.va)
            };
            t.names.insert(n.name.clone(), r);
        }
        // Imports win over plain names at the same spelling.
        for imp in &facts.imports {
            let r = match lookup_safe_token(&imp.name) {
                Some(idx) => Resolved::Safe(idx),
                None => Resolved::Import(import_handle(imp.va, &imp.name)),
            };
            t.names.insert(imp.name.clone(), r);
        }
        t
    }

    fn lookup(&self, name: &str) -> Option<Resolved> {
        self.names.get(name).copied()
    }

    fn string_handle(&self, raw: &[u8]) -> Option<Handle> {
        let va = *self.strings.get(&sha256(raw))?;
        Some(Handle::from_raw_bytes(
            HandleKind::Str,
            HandleLoc::Va(va),
            raw,
        ))
    }
}

fn import_handle(va: u64, name: &str) -> Handle {
    Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::Va(va), name.as_bytes())
}

// ---------------------------------------------------------------------------
// T0 + T1 facts
// ---------------------------------------------------------------------------

/// Counters for records dropped by the wire caps. Numbers only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FactStats {
    pub segs_dropped: u32,
    pub fns_dropped: u32,
    pub calls_dropped: u32,
    pub xrefs_dropped: u32,
    pub strs_dropped: u32,
    pub imps_dropped: u32,
}

fn push_capped<T>(v: &mut Vec<T>, cap: usize, dropped: &mut u32, item: T) {
    if v.len() < cap {
        v.push(item);
    } else {
        *dropped = dropped.saturating_add(1);
    }
}

/// Translate whole-database facts into the closed T0+T1 record set.
///
/// - `fn_content_hash` is `range-v1` over the function's bytes. The
///   normalized `lyse-fnhash-v1` belongs to `lyse-disasm`, which stays the
///   T1 boundary authority (§8.2).
/// - `asm_streams` is empty: assembly is T1's job in `w-native`.
pub fn translate_facts(facts: &RawFacts) -> (T0T1Facts, FactStats) {
    let mut st = FactStats::default();
    let mut out = T0T1Facts {
        format: facts.format,
        segs: Vec::new(),
        fns: Vec::new(),
        calls: Vec::new(),
        xrefs: Vec::new(),
        strs: Vec::new(),
        imps: Vec::new(),
        syms: Vec::new(),
        asm_streams: Vec::new(),
        fn_imms: Vec::new(),
        fn_algos: Vec::new(),
        fn_profiles: Vec::new(),
        fn_bounds: Vec::new(),
    };

    for s in &facts.segments {
        let rec = SegRecord {
            va: s.start,
            size: s.end.saturating_sub(s.start),
            file_off: s.file_off.unwrap_or(UNKNOWN_FILE_OFF),
            file_size: s.file_size,
            perms: s.perms & 0b111,
            kind: s.kind,
            slice_offset: 0,
        };
        push_capped(&mut out.segs, MAX_SEGS, &mut st.segs_dropped, rec);
    }

    let mut fn_starts = std::collections::HashSet::new();
    for f in &facts.functions {
        fn_starts.insert(f.start);
        let lib_safe_token = if f.is_lib {
            f.name.as_deref().and_then(lookup_safe_token)
        } else {
            None
        };
        let rec = FnRecord {
            entry_va: f.start,
            size: f.end.saturating_sub(f.start),
            is_lib: f.is_lib,
            lib_safe_token,
            fn_content_hash: FnContentHash::compute_range_v1(&f.bytes),
            block_count: u32::try_from(f.blocks.len()).unwrap_or(u32::MAX),
            sym: None,
            sym_safe_token: None,
            // Landmark flags come from `w-native` T1; the engine facts carry none.
            flags: 0,
        };
        push_capped(&mut out.fns, MAX_FNS, &mut st.fns_dropped, rec);
    }

    let import_vas: std::collections::HashSet<u64> = facts.imports.iter().map(|i| i.va).collect();
    for x in &facts.xrefs {
        push_capped(
            &mut out.xrefs,
            MAX_XREFS,
            &mut st.xrefs_dropped,
            XrefRecord {
                from_va: x.from,
                to_va: x.to,
                kind: x.kind,
            },
        );
        if x.kind == XrefKind::Call {
            let kind = if import_vas.contains(&x.to) {
                CallKind::Import
            } else if fn_starts.contains(&x.to) {
                CallKind::Direct
            } else {
                CallKind::Indirect
            };
            push_capped(
                &mut out.calls,
                MAX_CALLS,
                &mut st.calls_dropped,
                CallRecord {
                    from_va: x.from,
                    to_va: x.to,
                    kind,
                },
            );
        }
    }

    for s in &facts.strings {
        let rec = StrRecord {
            handle: Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(s.va), &s.bytes),
            va: Some(s.va),
            file_off: s.file_off.unwrap_or(UNKNOWN_FILE_OFF),
            len: u32::try_from(s.bytes.len()).unwrap_or(u32::MAX),
        };
        push_capped(&mut out.strs, MAX_STRS, &mut st.strs_dropped, rec);
    }

    for i in &facts.imports {
        let rec = ImpRecord {
            handle: import_handle(i.va, &i.name),
            va: i.va,
            safe_token: lookup_safe_token(&i.name),
            stub_va: None,
            file_off: 0,
            byte_len: 0,
        };
        push_capped(&mut out.imps, MAX_IMPS, &mut st.imps_dropped, rec);
    }

    (out, st)
}

/// Pull type names out of IDA's `format_decls()` text: the identifier after
/// `struct`, `union`, or `enum`, and the last identifier of a `typedef`.
pub fn parse_type_names(decls: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in decls.lines() {
        let line = line.split("//").next().unwrap_or("");
        let words: Vec<&str> = line
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
            .filter(|w| !w.is_empty())
            .collect();
        for (i, w) in words.iter().enumerate() {
            if matches!(*w, "struct" | "union" | "enum")
                && let Some(next) = words[i + 1..].iter().find(|w| !is_attribute(w))
                && is_ident_start(next.as_bytes()[0])
            {
                out.push((*next).to_owned());
            }
        }
        if words.first() == Some(&"typedef")
            && let Some(last) = words.last()
            && is_ident_start(last.as_bytes()[0])
        {
            out.push((*last).to_owned());
        }
    }
    out.sort();
    out.dedup();
    out
}

// ---------------------------------------------------------------------------
// Hex-Rays pseudocode
// ---------------------------------------------------------------------------

fn keyword(word: &str) -> Option<Keyword> {
    Some(match word {
        "if" => Keyword::If,
        "else" => Keyword::Else,
        "while" => Keyword::While,
        "for" => Keyword::For,
        "do" => Keyword::Do,
        "switch" => Keyword::Switch,
        "case" => Keyword::Case,
        "default" => Keyword::Default,
        "break" => Keyword::Break,
        "continue" => Keyword::Continue,
        "return" => Keyword::Return,
        "goto" => Keyword::Goto,
        "struct" => Keyword::Struct,
        "union" => Keyword::Union,
        "enum" => Keyword::Enum,
        "typedef" => Keyword::Typedef,
        "const" => Keyword::Const,
        "volatile" => Keyword::Volatile,
        "static" => Keyword::Static,
        "extern" => Keyword::Extern,
        "inline" | "__inline" | "__forceinline" => Keyword::Inline,
        "signed" => Keyword::Signed,
        "unsigned" => Keyword::Unsigned,
        "void" => Keyword::Void,
        "bool" | "_BOOL1" | "_BOOL2" | "_BOOL4" | "_BOOL8" => Keyword::Bool,
        "char" => Keyword::Char,
        "short" => Keyword::Short,
        "int" => Keyword::Int,
        "long" => Keyword::Long,
        "__int8" | "int8_t" => Keyword::Int8,
        "__int16" | "int16_t" => Keyword::Int16,
        "__int32" | "int32_t" => Keyword::Int32,
        "__int64" | "int64_t" => Keyword::Int64,
        "_BYTE" | "uint8_t" => Keyword::Uint8,
        "_WORD" | "uint16_t" => Keyword::Uint16,
        "_DWORD" | "uint32_t" => Keyword::Uint32,
        "_QWORD" | "uint64_t" => Keyword::Uint64,
        "size_t" => Keyword::SizeT,
        "ssize_t" => Keyword::SsizeT,
        "intptr_t" => Keyword::IntptrT,
        "uintptr_t" => Keyword::UintptrT,
        "float" => Keyword::Float,
        "double" => Keyword::Double,
        "sizeof" => Keyword::Sizeof,
        "true" => Keyword::True,
        "false" => Keyword::False,
        "NULL" | "nullptr" => Keyword::Null,
        _ => return None,
    })
}

/// Calling conventions and type attributes that carry no meaning for the
/// reader. Dropped with any `<...>` argument list that follows.
fn is_attribute(word: &str) -> bool {
    matches!(
        word,
        "__fastcall"
            | "__cdecl"
            | "__stdcall"
            | "__thiscall"
            | "__pascal"
            | "__vectorcall"
            | "__usercall"
            | "__userpurge"
            | "__golang"
            | "__swiftcall"
            | "__noreturn"
            | "__pure"
            | "__spoils"
            | "__hidden"
            | "__return_ptr"
            | "__struct_ptr"
            | "__array_ptr"
            | "__shifted"
            | "__high"
            | "__ptr32"
            | "__ptr64"
            | "__unaligned"
            | "__restrict"
            | "__far"
            | "__near"
            | "__huge"
            | "__cppobj"
            | "__attribute__"
            | "__declspec"
            | "__noinline"
    )
}

/// IDA auto-name prefixes that embed an address, and what they denote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoKind {
    Fn,
    Label,
    Data,
}

const AUTO_PREFIXES: &[(&str, AutoKind)] = &[
    ("sub_", AutoKind::Fn),
    ("nullsub_", AutoKind::Fn),
    ("j_sub_", AutoKind::Fn),
    ("start_", AutoKind::Fn),
    ("loc_", AutoKind::Label),
    ("locret_", AutoKind::Label),
    ("off_", AutoKind::Data),
    ("dword_", AutoKind::Data),
    ("qword_", AutoKind::Data),
    ("word_", AutoKind::Data),
    ("byte_", AutoKind::Data),
    ("unk_", AutoKind::Data),
    ("stru_", AutoKind::Data),
    ("asc_", AutoKind::Data),
    ("xmmword_", AutoKind::Data),
    ("ymmword_", AutoKind::Data),
    ("zmmword_", AutoKind::Data),
    ("oword_", AutoKind::Data),
    ("tbyte_", AutoKind::Data),
    ("flt_", AutoKind::Data),
    ("dbl_", AutoKind::Data),
    ("seg_", AutoKind::Data),
    ("funcs_", AutoKind::Data),
    ("jpt_", AutoKind::Data),
    ("def_", AutoKind::Label),
];

fn parse_hex(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(s, 16).ok()
}

fn auto_name(word: &str) -> Option<(AutoKind, u64)> {
    for (prefix, kind) in AUTO_PREFIXES {
        if let Some(rest) = word.strip_prefix(prefix)
            && let Some(va) = parse_hex(rest)
        {
            return Some((*kind, va));
        }
    }
    None
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$' || b == b'?' || b >= 0x80
}

fn is_ident_cont(b: u8) -> bool {
    is_ident_start(b) || b.is_ascii_digit() || b == b'@'
}

/// Local variable spellings Hex-Rays generates.
fn is_ida_local(word: &str) -> bool {
    let b = word.as_bytes();
    (b.len() > 1 && matches!(b[0], b'v' | b'a') && b[1..].iter().all(u8::is_ascii_digit))
        || matches!(word, "result" | "retaddr" | "savedregs" | "this")
}

struct Emitter<'a> {
    table: &'a SymbolTable,
    out: Vec<Token>,
    stats: Stats,
    locals: HashMap<String, u32>,
    labels: HashMap<u64, u32>,
    named_labels: HashMap<String, u32>,
    next_label: u32,
    depth: usize,
    /// The previous significant token, used to tell unary from binary.
    prev: Option<Token>,
    full: bool,
}

impl<'a> Emitter<'a> {
    fn new(table: &'a SymbolTable) -> Self {
        Self {
            table,
            out: Vec::new(),
            stats: Stats::default(),
            locals: HashMap::new(),
            labels: HashMap::new(),
            named_labels: HashMap::new(),
            next_label: 0,
            depth: 0,
            prev: None,
            full: false,
        }
    }

    fn push(&mut self, t: Token) {
        if self.full {
            return;
        }
        debug_assert!(t.validate().is_ok());
        // Keep one slot for the truncation marker.
        if self.out.len() + 1 >= MAX_TOKENS_PER_STREAM {
            self.out.push(Token::Diag(DiagCode::TruncatedFunction));
            self.stats.truncated = true;
            self.full = true;
            return;
        }
        if !matches!(t, Token::Layout(_)) {
            self.prev = Some(t);
        }
        self.out.push(t);
    }

    fn local(&mut self, name: &str) -> Token {
        let next = u32::try_from(self.locals.len()).unwrap_or(u32::MAX);
        Token::Local(*self.locals.entry(name.to_owned()).or_insert(next))
    }

    fn label_for_va(&mut self, va: u64) -> Token {
        let next = self.next_label;
        let ord = *self.labels.entry(va).or_insert(next);
        if ord == next {
            self.next_label = self.next_label.saturating_add(1);
        }
        Token::Label(ord)
    }

    fn named_label(&mut self, name: &str) -> Token {
        let next = self.next_label;
        let ord = *self.named_labels.entry(name.to_owned()).or_insert(next);
        if ord == next {
            self.next_label = self.next_label.saturating_add(1);
        }
        Token::Label(ord)
    }

    /// True when the next `*`, `&`, `-`, or `+` is a prefix operator.
    fn unary_position(&self) -> bool {
        match self.prev {
            None => true,
            Some(Token::Operator(_)) => true,
            Some(Token::Punct(p)) => !matches!(p, Punct::RParen | Punct::RBracket),
            Some(Token::Keyword(k)) => !matches!(k, Keyword::True | Keyword::False | Keyword::Null),
            _ => false,
        }
    }

    fn set_depth(&mut self, depth: usize) {
        let depth = depth.min(MAX_INDENT_DEPTH);
        while self.depth < depth {
            self.push(Token::Layout(Layout::Indent));
            self.depth += 1;
        }
        while self.depth > depth {
            self.push(Token::Layout(Layout::Dedent));
            self.depth -= 1;
        }
    }
}

/// Translation knobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PseudocodeOptions {
    /// Spaces per indentation level in Hex-Rays output.
    pub indent_width: usize,
}

impl Default for PseudocodeOptions {
    fn default() -> Self {
        Self { indent_width: 2 }
    }
}

/// Translate Hex-Rays pseudocode text into closed tokens.
pub fn translate_pseudocode(
    text: &str,
    entry_va: u64,
    table: &SymbolTable,
    opts: PseudocodeOptions,
) -> Translated {
    let mut em = Emitter::new(table);
    let indent_width = opts.indent_width.max(1);
    let mut in_block_comment = false;

    for line in text.lines() {
        if em.full {
            break;
        }
        let bytes = line.as_bytes();
        let mut i = 0usize;
        let mut lead = 0usize;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            lead += if bytes[i] == b'\t' { indent_width } else { 1 };
            i += 1;
        }
        if !in_block_comment && bytes.get(i) == Some(&b'#') {
            // `#error`, `#pragma`, and similar: never shown.
            em.stats.unknown_dropped = em.stats.unknown_dropped.saturating_add(1);
            em.push(Token::Layout(Layout::Newline));
            continue;
        }
        let start_len = em.out.len();
        let mut line_started = false;
        let mut pending_space = false;
        while i < bytes.len() && !em.full {
            let b = bytes[i];
            if in_block_comment {
                if bytes[i..].starts_with(b"*/") {
                    in_block_comment = false;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if b == b' ' || b == b'\t' {
                pending_space = line_started;
                i += 1;
                continue;
            }
            if bytes[i..].starts_with(b"//") {
                em.stats.comments_dropped = em.stats.comments_dropped.saturating_add(1);
                break;
            }
            if bytes[i..].starts_with(b"/*") {
                em.stats.comments_dropped = em.stats.comments_dropped.saturating_add(1);
                in_block_comment = true;
                i += 2;
                continue;
            }
            if !line_started {
                em.set_depth(lead / indent_width);
                line_started = true;
            }
            let before = em.out.len();
            i = lex_one(&mut em, line, i);
            // Emit the separating space only if the item produced a token, so
            // dropped items never leave double spaces.
            if pending_space && em.out.len() > before {
                if !em.full {
                    em.out.insert(before, Token::Layout(Layout::Space));
                }
                pending_space = false;
            }
        }
        if em.out.len() > start_len || !line_started {
            em.push(Token::Layout(Layout::Newline));
        }
    }
    em.set_depth(0);
    Translated {
        entry_va,
        tokens: em.out,
        stats: em.stats,
    }
}

/// Lex one item starting at `i` in `line`. Returns the next index. Always
/// advances by at least one byte.
fn lex_one(em: &mut Emitter<'_>, line: &str, i: usize) -> usize {
    let bytes = line.as_bytes();
    let b = bytes[i];

    // `@<reg>` argument locations of `__usercall` functions.
    if b == b'@' && bytes.get(i + 1) == Some(&b'<') {
        return skip_angle(bytes, i + 1);
    }

    if b == b'"' {
        return lex_string(em, bytes, i + 1, false);
    }
    if matches!(b, b'L' | b'u' | b'U') && bytes.get(i + 1) == Some(&b'"') {
        return lex_string(em, bytes, i + 2, true);
    }
    if b == b'\'' {
        return lex_char(em, bytes, i + 1);
    }
    if b.is_ascii_digit() || (b == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)) {
        return lex_number(em, bytes, i);
    }
    if is_ident_start(b) {
        return lex_ident(em, line, i);
    }
    lex_punct(em, bytes, i)
}

fn skip_angle(bytes: &[u8], mut i: usize) -> usize {
    let mut depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => depth += 1,
            b'>' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    i
}

/// Decode a C string body starting after the opening quote. Returns the raw
/// bytes and the index after the closing quote.
fn decode_c_string(bytes: &[u8], mut i: usize, quote: u8) -> (Vec<u8>, usize) {
    let mut raw = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == quote {
            return (raw, i + 1);
        }
        if b != b'\\' {
            raw.push(b);
            i += 1;
            continue;
        }
        i += 1;
        let Some(&e) = bytes.get(i) else { break };
        i += 1;
        match e {
            b'n' => raw.push(b'\n'),
            b't' => raw.push(b'\t'),
            b'r' => raw.push(b'\r'),
            b'0'..=b'7' => {
                let mut v = u32::from(e - b'0');
                let mut n = 1;
                while n < 3 && i < bytes.len() && (b'0'..=b'7').contains(&bytes[i]) {
                    v = v * 8 + u32::from(bytes[i] - b'0');
                    i += 1;
                    n += 1;
                }
                raw.push((v & 0xff) as u8);
            }
            b'x' => {
                let mut v = 0u32;
                let mut n = 0;
                while n < 2 && i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    v = v * 16 + (bytes[i] as char).to_digit(16).unwrap_or(0);
                    i += 1;
                    n += 1;
                }
                raw.push((v & 0xff) as u8);
            }
            b'a' => raw.push(0x07),
            b'b' => raw.push(0x08),
            b'f' => raw.push(0x0c),
            b'v' => raw.push(0x0b),
            b'e' => raw.push(0x1b),
            other => raw.push(other),
        }
    }
    (raw, i)
}

fn lex_string(em: &mut Emitter<'_>, bytes: &[u8], i: usize, wide: bool) -> usize {
    let (raw, next) = decode_c_string(bytes, i, b'"');
    let mut handle = em.table.string_handle(&raw);
    if handle.is_none() && wide {
        let utf16: Vec<u8> = String::from_utf8_lossy(&raw)
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        handle = em.table.string_handle(&utf16);
    }
    match handle {
        Some(h) => em.push(Token::StrRef(h)),
        None => {
            em.stats.literals_unresolved = em.stats.literals_unresolved.saturating_add(1);
            em.push(Token::Diag(UNRESOLVED_LITERAL));
        }
    }
    next
}

fn lex_char(em: &mut Emitter<'_>, bytes: &[u8], i: usize) -> usize {
    let (raw, next) = decode_c_string(bytes, i, b'\'');
    if raw.is_empty() || raw.len() > 8 {
        em.stats.unknown_dropped = em.stats.unknown_dropped.saturating_add(1);
        return next.max(i);
    }
    let value = raw.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    let width = u8::try_from(raw.len() * 8).unwrap_or(64);
    em.push(Token::Number {
        value,
        width,
        radix: Radix::Hex,
    });
    next
}

fn lex_number(em: &mut Emitter<'_>, bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.') {
        // Exponent sign of a float: `1.0e-5`.
        i += 1;
        if i < bytes.len()
            && matches!(bytes[i], b'-' | b'+')
            && matches!(bytes[i - 1], b'e' | b'E')
            && !bytes[start..i].starts_with(b"0x")
        {
            i += 1;
        }
    }
    let lit = std::str::from_utf8(&bytes[start..i]).unwrap_or("");
    match parse_int_literal(lit) {
        Some((value, width, radix)) => em.push(Token::Number {
            value,
            width,
            radix,
        }),
        None if lit.contains('.') || (!lit.starts_with("0x") && lit.contains(['e', 'E'])) => {
            em.push(Token::Diag(DiagCode::FloatingPointOmitted));
        }
        None => em.stats.unknown_dropped = em.stats.unknown_dropped.saturating_add(1),
    }
    i
}

/// Parse a C or Hex-Rays integer literal (`0x10uLL`, `42i64`, `017`, `0b101`).
pub fn parse_int_literal(lit: &str) -> Option<(u64, u8, Radix)> {
    let lower = lit.to_ascii_lowercase();
    let (body, radix, base) = if let Some(r) = lower.strip_prefix("0x") {
        (r, Radix::Hex, 16)
    } else if let Some(r) = lower.strip_prefix("0b") {
        (r, Radix::Bin, 2)
    } else if lower.len() > 1 && lower.starts_with('0') {
        (&lower[1..], Radix::Oct, 8)
    } else {
        (lower.as_str(), Radix::Dec, 10)
    };
    let digits_end = body.find(|c: char| !c.is_digit(base)).unwrap_or(body.len());
    let (digits, suffix) = body.split_at(digits_end);
    if digits.is_empty() {
        return None;
    }
    let value = u64::from_str_radix(digits, base).ok()?;
    let width = match suffix {
        "" | "u" | "l" | "ul" | "lu" | "i32" | "ui32" => 32,
        "ll" | "ull" | "llu" | "i64" | "ui64" => 64,
        "i8" | "ui8" => 8,
        "i16" | "ui16" => 16,
        _ => return None,
    };
    let width = if value > u64::from(u32::MAX) {
        64
    } else {
        width
    };
    Some((value, width, radix))
}

/// Find the longest run starting at `i` that names something in the table.
/// Hex-Rays prints demangled C++ names with `::`, templates, and spaces, so
/// the scan tries every plausible end up to [`MAX_NAME_SCAN`] bytes.
fn longest_known_name(table: &SymbolTable, line: &str, i: usize) -> Option<(usize, Resolved)> {
    let bytes = line.as_bytes();
    let limit = (i + MAX_NAME_SCAN).min(bytes.len());
    let mut best = None;
    let mut j = i + 1;
    while j <= limit {
        let at_end = j == bytes.len()
            || matches!(
                bytes[j],
                b'(' | b')' | b',' | b';' | b' ' | b'[' | b']' | b'.'
            )
            || (bytes[j] == b'-' && bytes.get(j + 1) == Some(&b'>'));
        if at_end
            && line.is_char_boundary(j)
            && let Some(r) = table.lookup(&line[i..j])
        {
            best = Some((j, r));
        }
        j += 1;
    }
    best
}

fn lex_ident(em: &mut Emitter<'_>, line: &str, start: usize) -> usize {
    let bytes = line.as_bytes();
    let mut i = start;
    // Stop before `@<reg>` so `__usercall` locations are dropped separately.
    while i < bytes.len()
        && is_ident_cont(bytes[i])
        && !(bytes[i] == b'@' && bytes.get(i + 1) == Some(&b'<'))
    {
        i += 1;
    }
    while !line.is_char_boundary(i) {
        i += 1;
    }
    let word = &line[start..i];
    let after_member = matches!(
        em.prev,
        Some(Token::Operator(Operator::Dot | Operator::Arrow))
    );

    if after_member {
        let tok = match word.strip_prefix("field_").and_then(parse_hex) {
            Some(off) => Token::FieldRef {
                type_id: 0,
                offset: u32::try_from(off).unwrap_or(u32::MAX),
            },
            None => Token::FieldRef {
                type_id: field_id_for(word),
                offset: 0,
            },
        };
        em.push(tok);
        return i;
    }

    if let Some(k) = keyword(word) {
        em.push(Token::Keyword(k));
        return i;
    }
    if is_attribute(word) {
        // Drop `__spoils<rcx>`-style argument lists along with the word.
        if bytes.get(i) == Some(&b'<') {
            return skip_angle(bytes, i);
        }
        return i;
    }
    if let Some(n) = word.strip_prefix("LABEL_")
        && !n.is_empty()
        && n.bytes().all(|b| b.is_ascii_digit())
    {
        let t = em.named_label(word);
        em.push(t);
        return i;
    }
    // A type name right after `struct`, `union`, or `enum`.
    if matches!(
        em.prev,
        Some(Token::Keyword(
            Keyword::Struct | Keyword::Union | Keyword::Enum
        ))
    ) {
        em.push(Token::TypeRef {
            type_id: type_id_for(word),
            offset: 0,
        });
        return i;
    }
    // Locals already declared win over everything below.
    if em.locals.contains_key(word) {
        let t = em.local(word);
        em.push(t);
        return i;
    }
    if let Some((end, r)) = longest_known_name(em.table, line, start) {
        let tok = match r {
            Resolved::Safe(idx) => Token::SafeToken(idx),
            Resolved::Fn(va) => Token::FnRef(va),
            Resolved::Import(h) => Token::SymRef(h),
            Resolved::Str(h) => Token::StrRef(h),
            Resolved::Data(va) => Token::DataRef(va),
            Resolved::Type(id) => Token::TypeRef {
                type_id: id,
                offset: 0,
            },
        };
        em.push(tok);
        return end;
    }
    if let Some((kind, va)) = auto_name(word) {
        let tok = match kind {
            AutoKind::Fn => Token::FnRef(va),
            AutoKind::Data => Token::DataRef(va),
            AutoKind::Label => em.label_for_va(va),
        };
        em.push(tok);
        return i;
    }
    if let Some(idx) = lookup_safe_token(word) {
        em.push(Token::SafeToken(idx));
        return i;
    }
    let next_sig = bytes[i..].iter().copied().find(|b| *b != b' ');
    if next_sig == Some(b'(') && !is_ida_local(word) {
        // A call to a helper or name the database does not know.
        em.push(Token::Diag(DiagCode::UnknownIntrinsic));
        return i;
    }
    if next_sig == Some(b':') && bytes.get(i + 1) != Some(&b':') && em.prev.is_none() {
        // A user-named label at line start.
        let t = em.named_label(word);
        em.push(t);
        return i;
    }
    let t = em.local(word);
    em.push(t);
    i
}

fn lex_punct(em: &mut Emitter<'_>, bytes: &[u8], i: usize) -> usize {
    let rest = &bytes[i..];
    let three: &[(&[u8], Token)] = &[
        (b"<<=", Token::Operator(Operator::ShlAssign)),
        (b">>=", Token::Operator(Operator::ShrAssign)),
        (b"...", Token::Punct(Punct::Ellipsis)),
    ];
    for (pat, tok) in three {
        if rest.starts_with(pat) {
            em.push(*tok);
            return i + 3;
        }
    }
    let two: &[(&[u8], Token)] = &[
        (b"->", Token::Operator(Operator::Arrow)),
        (b"++", Token::Operator(Operator::Inc)),
        (b"--", Token::Operator(Operator::Dec)),
        (b"<<", Token::Operator(Operator::Shl)),
        (b">>", Token::Operator(Operator::Shr)),
        (b"<=", Token::Operator(Operator::Le)),
        (b">=", Token::Operator(Operator::Ge)),
        (b"==", Token::Operator(Operator::Eq)),
        (b"!=", Token::Operator(Operator::Ne)),
        (b"&&", Token::Operator(Operator::LogAnd)),
        (b"||", Token::Operator(Operator::LogOr)),
        (b"+=", Token::Operator(Operator::AddAssign)),
        (b"-=", Token::Operator(Operator::SubAssign)),
        (b"*=", Token::Operator(Operator::MulAssign)),
        (b"/=", Token::Operator(Operator::DivAssign)),
        (b"%=", Token::Operator(Operator::ModAssign)),
        (b"&=", Token::Operator(Operator::BitAndAssign)),
        (b"|=", Token::Operator(Operator::BitOrAssign)),
        (b"^=", Token::Operator(Operator::BitXorAssign)),
    ];
    for (pat, tok) in two {
        if rest.starts_with(pat) {
            em.push(*tok);
            return i + 2;
        }
    }
    let unary = em.unary_position();
    let tok = match bytes[i] {
        b'=' => Token::Operator(Operator::Assign),
        b'+' => Token::Operator(Operator::Add),
        b'-' => Token::Operator(Operator::Sub),
        b'*' if unary => Token::Operator(Operator::Deref),
        b'*' => Token::Operator(Operator::Mul),
        b'&' if unary => Token::Operator(Operator::AddrOf),
        b'&' => Token::Operator(Operator::BitAnd),
        b'/' => Token::Operator(Operator::Div),
        b'%' => Token::Operator(Operator::Mod),
        b'|' => Token::Operator(Operator::BitOr),
        b'^' => Token::Operator(Operator::BitXor),
        b'~' => Token::Operator(Operator::BitNot),
        b'!' => Token::Operator(Operator::LogNot),
        b'<' => Token::Operator(Operator::Lt),
        b'>' => Token::Operator(Operator::Gt),
        b'.' => Token::Operator(Operator::Dot),
        b'?' => Token::Operator(Operator::Question),
        b'(' => Token::Punct(Punct::LParen),
        b')' => Token::Punct(Punct::RParen),
        b'{' => Token::Punct(Punct::LBrace),
        b'}' => Token::Punct(Punct::RBrace),
        b'[' => Token::Punct(Punct::LBracket),
        b']' => Token::Punct(Punct::RBracket),
        b';' => Token::Punct(Punct::Semi),
        b',' => Token::Punct(Punct::Comma),
        b':' => Token::Punct(Punct::Colon),
        _ => {
            em.stats.unknown_dropped = em.stats.unknown_dropped.saturating_add(1);
            // Skip one whole UTF-8 scalar so we never split a character.
            let mut j = i + 1;
            while j < bytes.len() && (bytes[j] & 0xc0) == 0x80 {
                j += 1;
            }
            return j;
        }
    };
    em.push(tok);
    i + 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{RawFunction, RawName, RawString};
    use lyse_proto::caps::TargetFormatIsa;
    use lyse_proto::token::safe_token_name;

    fn facts() -> RawFacts {
        let mut f = RawFacts::empty(TargetFormatIsa::ElfX86_64);
        f.functions.push(RawFunction {
            start: 0x401000,
            end: 0x401040,
            blocks: vec![(0x401000, 0x401020), (0x401020, 0x401040)],
            is_lib: false,
            name: Some("parse_config".into()),
            bytes: vec![0x55, 0x48, 0x89, 0xe5],
        });
        f.functions.push(RawFunction {
            start: 0x401100,
            end: 0x401110,
            blocks: vec![(0x401100, 0x401110)],
            is_lib: true,
            name: Some("strlen".into()),
            bytes: vec![0xc3],
        });
        f.names.push(RawName {
            va: 0x401000,
            name: "parse_config".into(),
        });
        f.names.push(RawName {
            va: 0x404000,
            name: "g_state".into(),
        });
        f.names.push(RawName {
            va: 0x402000,
            name: "aHello".into(),
        });
        f.strings.push(RawString {
            va: 0x402000,
            bytes: b"hello\n".to_vec(),
            file_off: Some(0x2000),
        });
        f.imports.push(RawName {
            va: 0x405000,
            name: "printf".into(),
        });
        f.imports.push(RawName {
            va: 0x405008,
            name: "weird_import".into(),
        });
        f.type_names.push("config_t".into());
        f
    }

    fn tr(text: &str) -> Translated {
        let t = SymbolTable::from_facts(&facts());
        translate_pseudocode(text, 0x401000, &t, PseudocodeOptions::default())
    }

    fn sig(tokens: &[Token]) -> Vec<Token> {
        tokens
            .iter()
            .copied()
            .filter(|t| !matches!(t, Token::Layout(_)))
            .collect()
    }

    #[test]
    fn function_header_and_body() {
        let out = tr(
            "__int64 __fastcall parse_config(config_t *a1, int a2)\n{\n  return strlen(\"hello\\n\") + a2;\n}\n",
        );
        let s = sig(&out.tokens);
        assert_eq!(s[0], Token::Keyword(Keyword::Int64));
        assert_eq!(s[1], Token::FnRef(0x401000));
        assert_eq!(s[2], Token::Punct(Punct::LParen));
        assert!(matches!(s[3], Token::TypeRef { .. }));
        assert_eq!(s[4], Token::Operator(Operator::Mul));
        assert_eq!(s[5], Token::Local(0));
        let strlen = lookup_safe_token("strlen").unwrap();
        assert!(s.contains(&Token::SafeToken(strlen)));
        let h = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(0x402000), b"hello\n");
        assert!(s.contains(&Token::StrRef(h)));
        assert!(s.contains(&Token::Keyword(Keyword::Return)));
        assert!(out.tokens.contains(&Token::Layout(Layout::Indent)));
        assert!(out.tokens.contains(&Token::Layout(Layout::Dedent)));
        for t in &out.tokens {
            t.validate().unwrap();
        }
    }

    #[test]
    fn comments_and_preprocessor_are_dropped() {
        let out = tr("int v1; // rax secret\n/* block\n secret */ v1 = 1;\n#error \"secret\"\n");
        assert_eq!(out.stats.comments_dropped, 2);
        assert_eq!(out.stats.unknown_dropped, 1);
        let s = sig(&out.tokens);
        assert_eq!(
            s,
            vec![
                Token::Keyword(Keyword::Int),
                Token::Local(0),
                Token::Punct(Punct::Semi),
                Token::Local(0),
                Token::Operator(Operator::Assign),
                Token::Number {
                    value: 1,
                    width: 32,
                    radix: Radix::Dec
                },
                Token::Punct(Punct::Semi),
            ]
        );
    }

    #[test]
    fn auto_names_labels_and_fields() {
        let out =
            tr("sub_401200(qword_404010);\nLABEL_7:\n  goto LABEL_7;\nv1->field_18 = v2.member;\n");
        let s = sig(&out.tokens);
        assert_eq!(s[0], Token::FnRef(0x401200));
        assert_eq!(s[2], Token::DataRef(0x404010));
        assert!(s.contains(&Token::Label(0)));
        assert_eq!(s.iter().filter(|t| **t == Token::Label(0)).count(), 2);
        assert!(s.contains(&Token::FieldRef {
            type_id: 0,
            offset: 0x18
        }));
        assert!(s.contains(&Token::FieldRef {
            type_id: field_id_for("member"),
            offset: 0
        }));
    }

    #[test]
    fn imports_and_names_resolve() {
        let out = tr("printf(aHello); weird_import(g_state);\n");
        let s = sig(&out.tokens);
        assert_eq!(s[0], Token::SafeToken(lookup_safe_token("printf").unwrap()));
        assert_eq!(
            s[2],
            Token::StrRef(Handle::from_raw_bytes(
                HandleKind::Str,
                HandleLoc::Va(0x402000),
                b"hello\n"
            ))
        );
        assert_eq!(
            s[5],
            Token::SymRef(Handle::from_raw_bytes(
                HandleKind::Sym,
                HandleLoc::Va(0x405008),
                b"weird_import"
            ))
        );
        assert_eq!(s[7], Token::DataRef(0x404000));
    }

    #[test]
    fn unknown_call_and_literal_become_diags() {
        let out = tr("mystery_helper(\"not in db\");\n");
        let s = sig(&out.tokens);
        assert_eq!(s[0], Token::Diag(DiagCode::UnknownIntrinsic));
        assert_eq!(s[2], Token::Diag(UNRESOLVED_LITERAL));
        assert_eq!(out.stats.literals_unresolved, 1);
    }

    #[test]
    fn numbers_and_chars() {
        assert_eq!(parse_int_literal("0x10uLL"), Some((16, 64, Radix::Hex)));
        assert_eq!(parse_int_literal("42i64"), Some((42, 64, Radix::Dec)));
        assert_eq!(parse_int_literal("017"), Some((15, 32, Radix::Oct)));
        assert_eq!(parse_int_literal("0"), Some((0, 32, Radix::Dec)));
        assert_eq!(
            parse_int_literal("0xFFFFFFFFFF"),
            Some((0xff_ffff_ffff, 64, Radix::Hex))
        );
        assert_eq!(parse_int_literal("12zz"), None);
        let s = sig(&tr("v1 = 'A' + 1.5;\n").tokens);
        assert_eq!(
            s[2],
            Token::Number {
                value: 0x41,
                width: 8,
                radix: Radix::Hex
            }
        );
        assert_eq!(s[4], Token::Diag(DiagCode::FloatingPointOmitted));
    }

    #[test]
    fn unary_and_binary_star() {
        let s = sig(&tr("v1 = *(_QWORD *)(a1 + 8) * 2 & ~v2;\nv3 = &v1;\n").tokens);
        assert_eq!(s[2], Token::Operator(Operator::Deref));
        assert!(s.contains(&Token::Operator(Operator::Mul)));
        assert!(s.contains(&Token::Operator(Operator::BitAnd)));
        assert!(s.contains(&Token::Operator(Operator::AddrOf)));
    }

    #[test]
    fn usercall_annotations_are_dropped() {
        let s = sig(&tr("int __usercall sub_401000@<eax>(int a1@<ecx>) __spoils<rdx>\n").tokens);
        assert_eq!(
            s,
            vec![
                Token::Keyword(Keyword::Int),
                Token::FnRef(0x401000),
                Token::Punct(Punct::LParen),
                Token::Keyword(Keyword::Int),
                Token::Local(0),
                Token::Punct(Punct::RParen),
            ]
        );
    }

    #[test]
    fn truncates_at_stream_cap() {
        let body = "v1;".repeat(MAX_TOKENS_PER_STREAM);
        let out = tr(&body);
        assert!(out.stats.truncated);
        assert!(out.tokens.len() <= MAX_TOKENS_PER_STREAM);
        assert_eq!(
            out.tokens.last(),
            Some(&Token::Diag(DiagCode::TruncatedFunction))
        );
    }

    #[test]
    fn hostile_bytes_never_panic() {
        let inputs = [
            "\u{0}\u{1}\u{7f}\"unterminated",
            "'\\",
            "@<<<<",
            "0x",
            "\u{202e}evil\u{202c}(\"x\")",
            "/* never closed",
            "a->",
            "\t\t\t\t}",
        ];
        for i in inputs {
            let out = tr(i);
            for t in &out.tokens {
                t.validate().unwrap();
            }
        }
    }

    #[test]
    fn facts_translate_with_handles_and_range_hash() {
        let (t, st) = translate_facts(&facts());
        assert_eq!(st, FactStats::default());
        assert_eq!(t.fns.len(), 2);
        assert_eq!(
            t.fns[0].fn_content_hash,
            FnContentHash::compute_range_v1(&[0x55, 0x48, 0x89, 0xe5])
        );
        assert_eq!(t.fns[0].block_count, 2);
        assert_eq!(
            t.fns[1].lib_safe_token.and_then(safe_token_name),
            Some("strlen")
        );
        assert_eq!(t.strs.len(), 1);
        assert_eq!(t.strs[0].file_off, 0x2000);
        assert_eq!(t.imps.len(), 2);
        assert_eq!(t.imps[0].safe_token, lookup_safe_token("printf"));
        assert_eq!(t.imps[1].safe_token, None);
        assert!(t.asm_streams.is_empty());
    }

    #[test]
    fn type_names_from_decls() {
        let decls = "struct __cppobj Foo : Bar\n{\n  int x;\n};\ntypedef unsigned int my_u32; // c\nenum Color { RED };\nunion U;\n";
        assert_eq!(parse_type_names(decls), vec!["Color", "Foo", "U", "my_u32"]);
    }
}
