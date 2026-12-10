//! Closed translation of Binary Ninja output into `lyse-proto` facts and
//! tokens.
//!
//! Binary Ninja's "Pseudo C" arrives as typed tokens ([`RawTokenKind`]), so
//! most identities come from engine numbers, not from text:
//!
//! - Code and data symbols become [`Token::FnRef`] / [`Token::DataRef`] by
//!   address, [`Token::StrRef`] when a string lives there, or
//!   [`Token::SafeToken`] when the name is allowlisted (INV-RED-3).
//! - Imports become `sym@<va>#<hash>` handles (§6.3) or allowlisted names.
//! - String literals become `str@<va>#<hash>` handles. A literal that matches
//!   no known string is dropped and marked with [`UNRESOLVED_LITERAL`].
//! - Variables become dense local slots keyed by the engine's variable ID;
//!   goto targets become dense label ordinals; fields become
//!   `FieldRef { type_id: hash(parent type), offset }`.
//! - Syntax text is re-tokenized against the closed keyword, operator, and
//!   punctuation enums. Comments, annotations, and every other kind are
//!   dropped (INV-RED-2).
//!
//! The translator never fails on malformed input, and no input text is ever
//! copied into the output. Every emitted token passes [`Token::validate`].

use std::collections::{HashMap, HashSet};

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::sha256;
use lyse_proto::id::FnContentHash;
use lyse_proto::token::{
    DiagCode, Keyword, Layout, Operator, Punct, Radix, Token, lookup_mnemonic, lookup_register,
    lookup_safe_token,
};
use lyse_proto::wire::{
    CallKind, CallRecord, FnRecord, ImpRecord, MAX_CALLS, MAX_FNS, MAX_IMPS, MAX_SEGS, MAX_STRS,
    MAX_TOKENS_PER_STREAM, MAX_XREFS, SegRecord, StrRecord, T0T1Facts, XrefKind, XrefRecord,
};

use crate::backend::{RawFacts, RawPseudocode, RawToken, RawTokenKind};
use crate::warp::WarpMatch;

/// Diagnostic emitted where a string literal matched no known string.
/// `lyse-proto` has no dedicated code for this yet.
pub const UNRESOLVED_LITERAL: DiagCode = DiagCode::TypeInferenceFallback;
/// File offset recorded when the engine does not know one.
pub const UNKNOWN_FILE_OFF: u64 = u64::MAX;

const MAX_INDENT_DEPTH: usize = 256;
const TYPE_ID_DOMAIN: &[u8] = b"lyse/engine-binja/type-id/v1\0";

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
    let mut buf = Vec::with_capacity(TYPE_ID_DOMAIN.len() + name.len());
    buf.extend_from_slice(TYPE_ID_DOMAIN);
    buf.extend_from_slice(name.as_bytes());
    let d = sha256(&buf);
    u32::from_be_bytes([d[0], d[1], d[2], d[3]]).max(1)
}

fn import_handle(va: u64, name: &str) -> Handle {
    Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::Va(va), name.as_bytes())
}

/// Address-keyed lookup tables built once per view. Every value is closed.
#[derive(Debug, Default, Clone)]
pub struct SymbolTable {
    /// Function starts, with a WARP-matched allowlist index if any.
    fns: HashMap<u64, Option<u16>>,
    /// String handles by address.
    strings: HashMap<u64, Handle>,
    /// SHA-256 of raw string bytes to the lowest address holding them.
    string_content: HashMap<[u8; 32], u64>,
    /// Import handles and allowlist indices by address.
    imports: HashMap<u64, (Handle, Option<u16>)>,
}

impl SymbolTable {
    pub fn from_facts(facts: &RawFacts, warp: &[WarpMatch]) -> Self {
        let mut t = Self::default();
        let warp_by_va: HashMap<u64, Option<u16>> = warp
            .iter()
            .map(|m| (m.entry_va, m.lib_safe_token))
            .collect();
        for f in &facts.functions {
            let safe = warp_by_va.get(&f.start).copied().flatten();
            t.fns.insert(f.start, safe);
        }
        for s in &facts.strings {
            t.strings.insert(
                s.va,
                Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(s.va), &s.bytes),
            );
            t.string_content
                .entry(sha256(&s.bytes))
                .and_modify(|va| *va = (*va).min(s.va))
                .or_insert(s.va);
        }
        for i in &facts.imports {
            t.imports.insert(
                i.va,
                (import_handle(i.va, &i.name), lookup_safe_token(&i.name)),
            );
        }
        t
    }

    fn string_by_content(&self, raw: &[u8]) -> Option<Handle> {
        let va = *self.string_content.get(&sha256(raw))?;
        Some(Handle::from_raw_bytes(
            HandleKind::Str,
            HandleLoc::Va(va),
            raw,
        ))
    }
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
    pub warp_matched: u32,
}

fn push_capped<T>(v: &mut Vec<T>, cap: usize, dropped: &mut u32, item: T) {
    if v.len() < cap {
        v.push(item);
    } else {
        *dropped = dropped.saturating_add(1);
    }
}

/// Translate whole-view facts into the closed T0+T1 record set.
///
/// - A WARP match marks the function as a library function and selects its
///   allowlisted name by index.
/// - `fn_content_hash` is `range-v1` over the function's bytes. The
///   normalized `lyse-fnhash-v1` belongs to `lyse-disasm` (§8.2).
/// - `asm_streams` is empty: assembly is T1's job in `w-native`.
pub fn translate_facts(facts: &RawFacts, warp: &[WarpMatch]) -> (T0T1Facts, FactStats) {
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

    let warp_by_va: HashMap<u64, Option<u16>> = warp
        .iter()
        .map(|m| (m.entry_va, m.lib_safe_token))
        .collect();
    let mut fn_starts = HashSet::new();
    for f in &facts.functions {
        fn_starts.insert(f.start);
        let (is_lib, lib_safe_token) = match warp_by_va.get(&f.start) {
            Some(safe) => {
                st.warp_matched = st.warp_matched.saturating_add(1);
                (true, *safe)
            }
            None if f.is_lib => (true, f.name.as_deref().and_then(lookup_safe_token)),
            None => (false, None),
        };
        let rec = FnRecord {
            entry_va: f.start,
            size: f.end.saturating_sub(f.start),
            is_lib,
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

    let import_vas: HashSet<u64> = facts.imports.iter().map(|i| i.va).collect();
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

// ---------------------------------------------------------------------------
// "Pseudo C" token streams
// ---------------------------------------------------------------------------

/// Built-in C type and keyword spellings Binary Ninja prints.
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
        "inline" => Keyword::Inline,
        "signed" => Keyword::Signed,
        "unsigned" => Keyword::Unsigned,
        "void" => Keyword::Void,
        "bool" | "_Bool" => Keyword::Bool,
        "char" => Keyword::Char,
        "short" => Keyword::Short,
        "int" => Keyword::Int,
        "long" => Keyword::Long,
        "int8_t" => Keyword::Int8,
        "int16_t" => Keyword::Int16,
        "int32_t" => Keyword::Int32,
        "int64_t" => Keyword::Int64,
        "uint8_t" => Keyword::Uint8,
        "uint16_t" => Keyword::Uint16,
        "uint32_t" => Keyword::Uint32,
        "uint64_t" => Keyword::Uint64,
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

/// Hashable identity of a local: engine variable IDs, or the argument text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum LocalKey {
    Var(u64),
    Stack(u64),
    Arg([u8; 32]),
}

struct Emitter<'a> {
    table: &'a SymbolTable,
    out: Vec<Token>,
    stats: Stats,
    locals: HashMap<LocalKey, u32>,
    labels: HashMap<u64, u32>,
    depth: usize,
    /// The previous significant token, used to tell unary from binary.
    prev: Option<Token>,
    full: bool,
    pending_space: bool,
}

impl<'a> Emitter<'a> {
    fn new(table: &'a SymbolTable) -> Self {
        Self {
            table,
            out: Vec::new(),
            stats: Stats::default(),
            locals: HashMap::new(),
            labels: HashMap::new(),
            depth: 0,
            prev: None,
            full: false,
            pending_space: false,
        }
    }

    fn push_raw(&mut self, t: Token) {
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

    /// Push a significant token, flushing one pending space before it.
    fn push(&mut self, t: Token) {
        if self.pending_space {
            self.pending_space = false;
            self.push_raw(Token::Layout(Layout::Space));
        }
        self.push_raw(t);
    }

    fn drop_unknown(&mut self) {
        self.stats.unknown_dropped = self.stats.unknown_dropped.saturating_add(1);
    }

    fn local(&mut self, key: LocalKey) -> Token {
        let next = u32::try_from(self.locals.len()).unwrap_or(u32::MAX);
        Token::Local(*self.locals.entry(key).or_insert(next))
    }

    fn label(&mut self, target: u64) -> Token {
        let next = u32::try_from(self.labels.len()).unwrap_or(u32::MAX);
        Token::Label(*self.labels.entry(target).or_insert(next))
    }

    /// True when the next `*` or `&` is a prefix operator.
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
            self.push_raw(Token::Layout(Layout::Indent));
            self.depth += 1;
        }
        while self.depth > depth {
            self.push_raw(Token::Layout(Layout::Dedent));
            self.depth -= 1;
        }
    }

    fn newline(&mut self) {
        self.pending_space = false;
        self.push_raw(Token::Layout(Layout::Newline));
    }
}

/// Translation knobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PseudocodeOptions {
    /// Spaces per indentation level in "Pseudo C" output.
    pub indent_width: usize,
}

impl Default for PseudocodeOptions {
    fn default() -> Self {
        Self { indent_width: 4 }
    }
}

/// Columns of leading indentation on a line, and the index of its first
/// non-indentation token.
fn leading_indent(line: &[RawToken], tab_width: usize) -> (usize, usize) {
    let mut cols = 0usize;
    for (i, t) in line.iter().enumerate() {
        let is_ws = matches!(t.kind, RawTokenKind::Indentation | RawTokenKind::Text)
            && t.text.bytes().all(|b| b == b' ' || b == b'\t');
        if !is_ws {
            return (cols, i);
        }
        for b in t.text.bytes() {
            cols = cols.saturating_add(if b == b'\t' { tab_width } else { 1 });
        }
    }
    (cols, line.len())
}

/// Translate "Pseudo C" lines into closed tokens.
pub fn translate_pseudocode(
    raw: &RawPseudocode,
    table: &SymbolTable,
    opts: PseudocodeOptions,
) -> Translated {
    let indent_width = opts.indent_width.max(1);
    let mut em = Emitter::new(table);
    for line in &raw.lines {
        if em.full {
            break;
        }
        let (cols, first) = leading_indent(line, indent_width);
        let before = em.out.len();
        let mut started = false;
        for tok in &line[first..] {
            if em.full {
                break;
            }
            if matches!(tok.kind, RawTokenKind::NewLine) {
                em.newline();
                started = false;
                continue;
            }
            if !started && !is_whitespace_token(tok) && !is_dropped(tok) {
                em.set_depth(cols / indent_width);
                started = true;
            }
            translate_token(&mut em, tok);
        }
        if em.out.len() > before || line.is_empty() {
            em.newline();
        }
    }
    em.set_depth(0);
    Translated {
        entry_va: raw.entry_va,
        tokens: em.out,
        stats: em.stats,
    }
}

fn is_whitespace_token(t: &RawToken) -> bool {
    matches!(t.kind, RawTokenKind::Text | RawTokenKind::Indentation)
        && t.text.bytes().all(|b| b == b' ' || b == b'\t')
}

fn is_dropped(t: &RawToken) -> bool {
    matches!(t.kind, RawTokenKind::Dropped)
}

fn number_token(value: u64, size: Option<usize>, text: &str) -> Token {
    let width = size
        .and_then(|s| u8::try_from(s.saturating_mul(8)).ok())
        .filter(|w| (1..=64).contains(w))
        .unwrap_or(64);
    let t = text.trim_start_matches('-').to_ascii_lowercase();
    let radix = if t.starts_with("0x") {
        Radix::Hex
    } else if t.starts_with("0b") {
        Radix::Bin
    } else {
        Radix::Dec
    };
    Token::Number {
        value,
        width,
        radix,
    }
}

fn translate_token(em: &mut Emitter<'_>, tok: &RawToken) {
    use RawTokenKind as K;
    let table = em.table;
    match &tok.kind {
        K::Dropped => {
            em.stats.comments_dropped = em.stats.comments_dropped.saturating_add(1);
        }
        K::NewLine => em.newline(),
        K::Indentation => {
            if !tok.text.is_empty() {
                em.pending_space = !em.out.is_empty();
            }
        }
        K::Text | K::Keyword | K::Operation | K::Brace => lex_syntax(em, &tok.text),
        K::Integer { value, size } => {
            if tok.text.trim_start().starts_with('-') {
                em.push(Token::Operator(Operator::Sub));
                let v = number_token(value.wrapping_neg(), *size, &tok.text);
                em.push(mask_number(v));
            } else {
                em.push(number_token(*value, *size, &tok.text));
            }
        }
        K::ArrayIndex { index } => em.push(Token::Number {
            value: *index,
            width: 64,
            radix: Radix::Dec,
        }),
        K::EnumerationMember { value } => em.push(Token::Number {
            value: *value,
            width: 64,
            radix: Radix::Hex,
        }),
        K::PossibleAddress { value } | K::CodeRelativeAddress { value } => {
            if table.fns.contains_key(value) {
                em.push(Token::FnRef(*value));
            } else if let Some(h) = table.strings.get(value) {
                em.push(Token::StrRef(*h));
            } else {
                em.push(Token::DataRef(*value));
            }
        }
        K::FloatingPoint => em.push(Token::Diag(DiagCode::FloatingPointOmitted)),
        K::CharacterConstant => lex_syntax(em, &tok.text),
        K::String { value } => {
            let h = table.strings.get(value).copied().or_else(|| {
                let body = tok.text.trim();
                let body = body
                    .strip_prefix(['L', 'u', 'U'])
                    .filter(|b| b.starts_with('"'))
                    .unwrap_or(body);
                let inner = body.strip_prefix('"').unwrap_or(body);
                let (raw, _) = decode_c_string(inner.as_bytes(), 0, b'"');
                table.string_by_content(&raw)
            });
            match h {
                Some(h) => em.push(Token::StrRef(h)),
                None => {
                    em.stats.literals_unresolved = em.stats.literals_unresolved.saturating_add(1);
                    em.push(Token::Diag(UNRESOLVED_LITERAL));
                }
            }
        }
        K::CodeSymbol { value } => {
            let tok_out = match table.fns.get(value) {
                Some(Some(idx)) => Token::SafeToken(*idx),
                _ => match lookup_safe_token(&tok.text) {
                    Some(idx) => Token::SafeToken(idx),
                    None => Token::FnRef(*value),
                },
            };
            em.push(tok_out);
        }
        K::DataSymbol { value } => {
            let t = if let Some(h) = table.strings.get(value) {
                Token::StrRef(*h)
            } else if let Some((h, safe)) = table.imports.get(value) {
                safe.map_or(Token::SymRef(*h), Token::SafeToken)
            } else if let Some(idx) = lookup_safe_token(&tok.text) {
                Token::SafeToken(idx)
            } else {
                Token::DataRef(*value)
            };
            em.push(t);
        }
        K::Import { target: va }
        | K::IndirectImport { target: va }
        | K::ExternalSymbol { value: va } => {
            let t = match table.imports.get(va) {
                Some((_, Some(idx))) => Token::SafeToken(*idx),
                Some((h, None)) => Token::SymRef(*h),
                None => match lookup_safe_token(&tok.text) {
                    Some(idx) => Token::SafeToken(idx),
                    None => Token::SymRef(import_handle(*va, &tok.text)),
                },
            };
            em.push(t);
        }
        K::LocalVariable { variable_id } => {
            let t = em.local(LocalKey::Var(*variable_id));
            em.push(t);
        }
        K::StackVariable { variable_id } => {
            let t = em.local(LocalKey::Stack(*variable_id));
            em.push(t);
        }
        K::ArgumentName => {
            let t = em.local(LocalKey::Arg(sha256(tok.text.as_bytes())));
            em.push(t);
        }
        K::GotoLabel { target } => {
            let t = em.label(*target);
            em.push(t);
        }
        K::FieldName { offset, type_names } | K::StructOffset { offset, type_names } => {
            let type_id = if type_names.is_empty() {
                0
            } else {
                type_id_for(&type_names.join("::"))
            };
            em.push(Token::FieldRef {
                type_id,
                offset: u32::try_from(*offset).unwrap_or(u32::MAX),
            });
        }
        K::TypeName => {
            let name = tok.text.trim();
            match keyword(name) {
                Some(k) => em.push(Token::Keyword(k)),
                None if name.is_empty() => {}
                None => em.push(Token::TypeRef {
                    type_id: type_id_for(name),
                    offset: 0,
                }),
            }
        }
        K::Register => match lookup_register(&tok.text.trim().to_ascii_lowercase()) {
            Some(i) => em.push(Token::Register(i)),
            None => em.drop_unknown(),
        },
        K::Instruction => match lookup_mnemonic(&tok.text.trim().to_ascii_lowercase()) {
            Some(i) => em.push(Token::Mnemonic(i)),
            None => em.drop_unknown(),
        },
    }
}

fn mask_number(t: Token) -> Token {
    match t {
        Token::Number {
            value,
            width,
            radix,
        } if width < 64 => Token::Number {
            value: value & ((1u64 << width) - 1),
            width,
            radix,
        },
        other => other,
    }
}

/// Decode a C string body starting at `i`. Returns the raw bytes and the
/// index after the closing quote.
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

/// Parse a C integer literal (`0x10`, `42`, `017`, `0b101`, with suffixes).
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
        "" | "u" | "l" | "ul" | "lu" => 32,
        "ll" | "ull" | "llu" => 64,
        _ => return None,
    };
    let width = if value > u64::from(u32::MAX) {
        64
    } else {
        width
    };
    Some((value, width, radix))
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$' || b >= 0x80
}

fn is_ident_cont(b: u8) -> bool {
    is_ident_start(b) || b.is_ascii_digit()
}

/// Re-lex syntax text against the closed enums. Identifiers that are not a
/// keyword or an allowlisted name are dropped and counted.
fn lex_syntax(em: &mut Emitter<'_>, text: &str) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && !em.full {
        let b = bytes[i];
        if b == b' ' || b == b'\t' {
            em.pending_space = !em.out.is_empty()
                && !matches!(em.out.last(), Some(Token::Layout(Layout::Newline)));
            i += 1;
            continue;
        }
        if b == b'\r' || b == b'\n' {
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"//") {
            em.stats.comments_dropped = em.stats.comments_dropped.saturating_add(1);
            return;
        }
        if bytes[i..].starts_with(b"/*") {
            em.stats.comments_dropped = em.stats.comments_dropped.saturating_add(1);
            i = match text[i + 2..].find("*/") {
                Some(end) => i + 2 + end + 2,
                None => bytes.len(),
            };
            continue;
        }
        if b == b'"' {
            let (raw, next) = decode_c_string(bytes, i + 1, b'"');
            match em.table.string_by_content(&raw) {
                Some(h) => em.push(Token::StrRef(h)),
                None => {
                    em.stats.literals_unresolved = em.stats.literals_unresolved.saturating_add(1);
                    em.push(Token::Diag(UNRESOLVED_LITERAL));
                }
            }
            i = next;
            continue;
        }
        if b == b'\'' {
            let (raw, next) = decode_c_string(bytes, i + 1, b'\'');
            if raw.is_empty() || raw.len() > 8 {
                em.drop_unknown();
            } else {
                let value = raw.iter().fold(0u64, |acc, &c| (acc << 8) | u64::from(c));
                em.push(Token::Number {
                    value,
                    width: u8::try_from(raw.len() * 8).unwrap_or(64),
                    radix: Radix::Hex,
                });
            }
            i = next.max(i + 1);
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.') {
                i += 1;
            }
            let lit = &text[start..i];
            match parse_int_literal(lit) {
                Some((value, width, radix)) => em.push(Token::Number {
                    value,
                    width,
                    radix,
                }),
                None if lit.contains('.') => em.push(Token::Diag(DiagCode::FloatingPointOmitted)),
                None => em.drop_unknown(),
            }
            continue;
        }
        if is_ident_start(b) {
            let start = i;
            while i < bytes.len() && is_ident_cont(bytes[i]) {
                i += 1;
            }
            while !text.is_char_boundary(i) {
                i += 1;
            }
            let word = &text[start..i];
            if let Some(k) = keyword(word) {
                em.push(Token::Keyword(k));
            } else if let Some(idx) = lookup_safe_token(word) {
                em.push(Token::SafeToken(idx));
            } else {
                em.drop_unknown();
            }
            continue;
        }
        i = lex_punct(em, bytes, i);
    }
}

fn lex_punct(em: &mut Emitter<'_>, bytes: &[u8], i: usize) -> usize {
    let rest = &bytes[i..];
    let multi: &[(&[u8], Token)] = &[
        (b"<<=", Token::Operator(Operator::ShlAssign)),
        (b">>=", Token::Operator(Operator::ShrAssign)),
        (b"...", Token::Punct(Punct::Ellipsis)),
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
    for (pat, tok) in multi {
        if rest.starts_with(pat) {
            em.push(*tok);
            return i + pat.len();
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
            em.drop_unknown();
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
            warp_guid: Some([7; 16]),
        });
        f.functions.push(RawFunction {
            start: 0x401100,
            end: 0x401110,
            blocks: vec![(0x401100, 0x401110)],
            is_lib: false,
            name: Some("sub_401100".into()),
            bytes: vec![0xc3],
            warp_guid: Some([8; 16]),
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
        f
    }

    fn warp() -> Vec<WarpMatch> {
        vec![WarpMatch {
            entry_va: 0x401100,
            guid: [8; 16],
            lib_safe_token: lookup_safe_token("strlen"),
        }]
    }

    fn t(kind: RawTokenKind, text: &str) -> RawToken {
        RawToken::new(kind, text)
    }

    fn tr(lines: Vec<Vec<RawToken>>) -> Translated {
        let table = SymbolTable::from_facts(&facts(), &warp());
        translate_pseudocode(
            &RawPseudocode {
                entry_va: 0x401000,
                lines,
            },
            &table,
            PseudocodeOptions::default(),
        )
    }

    fn sig(tokens: &[Token]) -> Vec<Token> {
        tokens
            .iter()
            .copied()
            .filter(|t| !matches!(t, Token::Layout(_)))
            .collect()
    }

    #[test]
    fn typed_tokens_map_to_closed_tokens() {
        use RawTokenKind as K;
        let out = tr(vec![
            vec![
                t(K::TypeName, "int64_t"),
                t(K::Text, " "),
                t(K::CodeSymbol { value: 0x401000 }, "parse_config"),
                t(K::Brace, "("),
                t(K::TypeName, "struct config"),
                t(K::Operation, "*"),
                t(K::Text, " "),
                t(K::LocalVariable { variable_id: 9 }, "arg1"),
                t(K::Brace, ")"),
            ],
            vec![t(K::Brace, "{")],
            vec![
                t(K::Indentation, "    "),
                t(K::Keyword, "return"),
                t(K::Text, " "),
                t(K::CodeSymbol { value: 0x401100 }, "sub_401100"),
                t(K::Brace, "("),
                t(K::String { value: 0x402000 }, "\"hello\\n\""),
                t(K::Text, ", "),
                t(K::Import { target: 0x405008 }, "weird_import"),
                t(K::Text, ", "),
                t(K::LocalVariable { variable_id: 9 }, "arg1"),
                t(K::Operation, "->"),
                t(
                    K::FieldName {
                        offset: 0x18,
                        type_names: vec!["config".into()],
                    },
                    "field_18",
                ),
                t(K::Brace, ")"),
                t(K::Operation, " + "),
                t(
                    K::Integer {
                        value: 0x10,
                        size: Some(4),
                    },
                    "0x10",
                ),
                t(K::Text, ";"),
                t(K::Dropped, "// comment"),
            ],
            vec![t(K::Brace, "}")],
        ]);
        let s = sig(&out.tokens);
        let sym = Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::Va(0x405008), b"weird_import");
        let st = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(0x402000), b"hello\n");
        assert_eq!(
            s,
            vec![
                Token::Keyword(Keyword::Int64),
                Token::FnRef(0x401000),
                Token::Punct(Punct::LParen),
                Token::TypeRef {
                    type_id: type_id_for("struct config"),
                    offset: 0
                },
                Token::Operator(Operator::Mul),
                Token::Local(0),
                Token::Punct(Punct::RParen),
                Token::Punct(Punct::LBrace),
                Token::Keyword(Keyword::Return),
                Token::SafeToken(lookup_safe_token("strlen").unwrap()),
                Token::Punct(Punct::LParen),
                Token::StrRef(st),
                Token::Punct(Punct::Comma),
                Token::SymRef(sym),
                Token::Punct(Punct::Comma),
                Token::Local(0),
                Token::Operator(Operator::Arrow),
                Token::FieldRef {
                    type_id: type_id_for("config"),
                    offset: 0x18
                },
                Token::Punct(Punct::RParen),
                Token::Operator(Operator::Add),
                Token::Number {
                    value: 0x10,
                    width: 32,
                    radix: Radix::Hex
                },
                Token::Punct(Punct::Semi),
                Token::Punct(Punct::RBrace),
            ]
        );
        assert_eq!(out.stats.comments_dropped, 1);
        assert!(out.tokens.contains(&Token::Layout(Layout::Indent)));
        assert!(out.tokens.contains(&Token::Layout(Layout::Dedent)));
        for t in &out.tokens {
            t.validate().unwrap();
        }
    }

    #[test]
    fn locals_labels_and_imports() {
        use RawTokenKind as K;
        let out = tr(vec![vec![
            t(K::StackVariable { variable_id: 3 }, "var_10"),
            t(K::Operation, " = "),
            t(K::LocalVariable { variable_id: 3 }, "rax"),
            t(K::Text, ";"),
            t(K::Keyword, "goto"),
            t(K::Text, " "),
            t(K::GotoLabel { target: 0x401030 }, "label_401030"),
            t(K::Text, ";"),
            t(K::GotoLabel { target: 0x401030 }, "label_401030"),
            t(K::Import { target: 0x405000 }, "printf"),
            t(K::ArgumentName, "argc"),
            t(K::ArgumentName, "argc"),
        ]]);
        let s = sig(&out.tokens);
        assert_eq!(s[0], Token::Local(0));
        assert_eq!(s[2], Token::Local(1));
        assert_eq!(s[5], Token::Label(0));
        assert_eq!(s[7], Token::Label(0));
        assert_eq!(s[8], Token::SafeToken(lookup_safe_token("printf").unwrap()));
        assert_eq!(s[9], Token::Local(2));
        assert_eq!(s[10], Token::Local(2));
    }

    #[test]
    fn data_symbols_strings_and_unknowns() {
        use RawTokenKind as K;
        let out = tr(vec![vec![
            t(K::DataSymbol { value: 0x402000 }, "data_402000"),
            t(K::DataSymbol { value: 0x404000 }, "g_state"),
            t(K::String { value: 0x999 }, "\"nope\""),
            t(K::String { value: 0x999 }, "\"hello\\n\""),
            t(K::FloatingPoint, "1.5"),
            t(K::Text, "mystery_ident"),
            t(K::CharacterConstant, "'A'"),
            t(
                K::Integer {
                    value: u64::MAX,
                    size: Some(4),
                },
                "-1",
            ),
        ]]);
        let s = sig(&out.tokens);
        let h = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(0x402000), b"hello\n");
        assert_eq!(s[0], Token::StrRef(h));
        assert_eq!(s[1], Token::DataRef(0x404000));
        assert_eq!(s[2], Token::Diag(UNRESOLVED_LITERAL));
        assert_eq!(s[3], Token::StrRef(h));
        assert_eq!(s[4], Token::Diag(DiagCode::FloatingPointOmitted));
        assert_eq!(
            s[5],
            Token::Number {
                value: 0x41,
                width: 8,
                radix: Radix::Hex
            }
        );
        assert_eq!(s[6], Token::Operator(Operator::Sub));
        assert_eq!(
            s[7],
            Token::Number {
                value: 1,
                width: 32,
                radix: Radix::Dec
            }
        );
        assert_eq!(out.stats.unknown_dropped, 1);
        assert_eq!(out.stats.literals_unresolved, 1);
    }

    #[test]
    fn truncates_at_stream_cap() {
        use RawTokenKind as K;
        let line: Vec<RawToken> = (0..MAX_TOKENS_PER_STREAM)
            .map(|i| {
                t(
                    K::LocalVariable {
                        variable_id: i as u64,
                    },
                    "v",
                )
            })
            .collect();
        let out = tr(vec![line]);
        assert!(out.stats.truncated);
        assert!(out.tokens.len() <= MAX_TOKENS_PER_STREAM);
        assert_eq!(
            out.tokens.last(),
            Some(&Token::Diag(DiagCode::TruncatedFunction))
        );
    }

    #[test]
    fn hostile_text_never_panics() {
        use RawTokenKind as K;
        let inputs = [
            "\u{0}\u{1}\u{7f}\"unterminated",
            "'\\",
            "0x",
            "\u{202e}evil\u{202c}(\"x\")",
            "/* never closed",
            "->->->",
        ];
        for i in inputs {
            for kind in [
                K::Text,
                K::Keyword,
                K::Operation,
                K::CharacterConstant,
                K::TypeName,
            ] {
                let out = tr(vec![vec![t(kind.clone(), i)]]);
                for tok in &out.tokens {
                    tok.validate().unwrap();
                }
            }
        }
    }

    #[test]
    fn facts_translate_with_warp_and_handles() {
        let (t, st) = translate_facts(&facts(), &warp());
        assert_eq!(st.warp_matched, 1);
        assert_eq!(t.fns.len(), 2);
        assert!(!t.fns[0].is_lib);
        assert!(t.fns[1].is_lib);
        assert_eq!(
            t.fns[1].lib_safe_token.and_then(safe_token_name),
            Some("strlen")
        );
        assert_eq!(
            t.fns[0].fn_content_hash,
            FnContentHash::compute_range_v1(&[0x55, 0x48, 0x89, 0xe5])
        );
        assert_eq!(t.strs[0].file_off, 0x2000);
        assert_eq!(t.imps[0].safe_token, lookup_safe_token("printf"));
        assert_eq!(t.imps[1].safe_token, None);
        assert!(t.asm_streams.is_empty());
    }

    #[test]
    fn int_literals() {
        assert_eq!(parse_int_literal("0x10"), Some((16, 32, Radix::Hex)));
        assert_eq!(parse_int_literal("017"), Some((15, 32, Radix::Oct)));
        assert_eq!(parse_int_literal("5ull"), Some((5, 64, Radix::Dec)));
        assert_eq!(parse_int_literal("1zz"), None);
    }
}
