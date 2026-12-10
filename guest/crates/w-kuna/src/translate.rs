#![forbid(unsafe_code)]

//! Strict translation of `kuna --json` output into the closed Token IR
//! (§6.2, §6.3, INV-RED-2, INV-RED-3, INV-RED-7).
//!
//! Every byte of a `kuna` document is target-derived and untrusted. This module
//! reads it and emits only [`Token`] values, which carry enums, table indexes,
//! numbers, and canonical handles. No path copies text from the input to the
//! output:
//!
//! - Engine comments and diagnostic messages are dropped. Known warning kinds
//!   become [`Token::Diag`] codes.
//! - A name becomes text on the host only through [`Token::SafeToken`], chosen by
//!   exact lookup in [`SAFE_TOKENS`].
//! - Every other symbol, string, type, or field name becomes a handle, a local
//!   slot, a label ordinal, or an address.
//!
//! # Inputs
//!
//! `kuna decompile --json` (v1.1013) emits
//! `{binary, language, count, error, functions: [{name, address, address_hex,
//! code, error, unstructured_gotos, warnings: [{kind, message, line, address}],
//! variables: [{name, type, kind, arg_index, ...}], ...}]}`.
//! The C text in `code` (or `pseudocode`) goes through
//! [`translate_c_pseudocode_redacted`]. Either form's tokens then go through
//! [`crate::simplify::simplify_tokens`], which removes noise and rewrites proven integer idioms
//! (rotates, wrap-around range checks, negated hex constants) into closed tokens.
//!
//! A record can instead carry a structured `ast` object. Its schema is below; it
//! is translated node by node, and any free-form text inside it (type spellings,
//! `code` expressions) goes through the same redacting lexer.
//!
//! ```text
//! ast   := {signature?: {return_type?: T, name?: S, params?: [{name, type?}], variadic?: bool},
//!           locals?: [{name, type?}], body: [Stmt]}
//! Stmt  := {stmt: "expr", expr: E} | {stmt: "decl", name, type?, init?: E}
//!        | {stmt: "return", value?: E} | {stmt: "if", cond: E, then: [Stmt], else?: [Stmt]}
//!        | {stmt: "while" | "do_while", cond: E, body: [Stmt]}
//!        | {stmt: "for", init?: E, cond?: E, step?: E, body: [Stmt]}
//!        | {stmt: "switch", value: E, cases: [{values?: [int], default?: bool, body: [Stmt]}]}
//!        | {stmt: "label", name} | {stmt: "goto", label} | {stmt: "block", body: [Stmt]}
//!        | {stmt: "break" | "continue"} | {stmt: "diag", kind} | {stmt: "comment", ...}
//! E     := {expr: "local", name} | {expr: "num", value: int, width?, radix?}
//!        | {expr: "char", value: int} | {expr: "bool", value} | {expr: "null"}
//!        | {expr: "str", value, addr?} | {expr: "sym", name, addr?} | {expr: "fn", addr, name?}
//!        | {expr: "data", addr} | {expr: "call", callee: E, args: [E]}
//!        | {expr: "binop", op, lhs: E, rhs: E} | {expr: "unop", op, operand: E, postfix?}
//!        | {expr: "assign", op?, lhs: E, rhs: E} | {expr: "index", base: E, index: E}
//!        | {expr: "field", base: E, name?, offset?, type_id?, arrow?}
//!        | {expr: "cast", type: T, operand: E} | {expr: "ternary", cond, then, else}
//!        | {expr: "sizeof", type: T} | {expr: "code", text}
//! ```

use std::collections::{HashMap, HashSet};

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::sha256;
use lyse_proto::token::{
    DiagCode, Keyword, Layout, Operator, Punct, Radix, SAFE_TOKENS, Token, lookup_safe_token,
};
use lyse_proto::wire::{
    ErrorCode, HandleFacts, ImpRecord, StrRecord, SymRecord, T0T1Facts, TypedError,
};

use crate::json::{self, Json};
use crate::pool::StderrClass;
use crate::simplify;

// ===========================================================================
// Handle index from T0/T1 facts
// ===========================================================================

#[derive(Debug, Clone, Copy)]
struct ImpEntry {
    handle: Handle,
    safe: Option<u16>,
}

/// Canonical handles and safe tokens known from T0/T1 facts (§4.2, INV-DB-5).
///
/// Lookups by address use the recorded location. Lookups by content compare the
/// 12-hex-digit hash, so a literal or a name the engine prints maps to the same
/// handle `facts.db` holds.
#[derive(Debug, Clone, Default)]
pub struct HandleIndex {
    strs_by_va: HashMap<u64, Handle>,
    strs_by_hash: HashMap<[u8; 6], Handle>,
    imps_by_va: HashMap<u64, ImpEntry>,
    imps_by_hash: HashMap<[u8; 6], ImpEntry>,
    /// Defined symbols by name hash: the `sym` row handle `facts.db` holds.
    syms_by_hash: HashMap<[u8; 6], Handle>,
    fns: HashSet<u64>,
}

fn hash6(bytes: &[u8]) -> [u8; 6] {
    let d = sha256(bytes);
    let mut h = [0u8; 6];
    h.copy_from_slice(&d[..6]);
    h
}

impl HandleIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Build the index from a slice's compact [`HandleFacts`] (what the
    /// supervisor saves for `w-kuna`). Safe-token indexes outside the host
    /// table are ignored.
    pub fn from_handle_facts(facts: &HandleFacts) -> Self {
        Self::from_parts(
            facts.fn_vas.iter().copied(),
            &facts.strs,
            &facts.imps,
            &facts.syms,
        )
    }

    /// Build the index from a full `T0T1Result`. Same result as
    /// [`HandleIndex::from_handle_facts`] on its projection.
    pub fn from_facts(facts: &T0T1Facts) -> Self {
        Self::from_parts(
            facts.fns.iter().map(|f| f.entry_va),
            &facts.strs,
            &facts.imps,
            &facts.syms,
        )
    }

    fn from_parts(
        fn_vas: impl Iterator<Item = u64>,
        strs: &[StrRecord],
        imps: &[ImpRecord],
        syms: &[SymRecord],
    ) -> Self {
        let mut idx = Self::new();
        for s in strs {
            if let Some(va) = s.va {
                idx.strs_by_va.entry(va).or_insert(s.handle);
            }
            idx.strs_by_hash.entry(s.handle.hash6).or_insert(s.handle);
        }
        for i in imps {
            let safe = i.safe_token.filter(|&t| usize::from(t) < SAFE_TOKENS.len());
            let e = ImpEntry {
                handle: i.handle,
                safe,
            };
            idx.imps_by_va.entry(i.va).or_insert(e);
            // A call to the PLT / `__stubs` entry is a call to the import.
            if let Some(stub) = i.stub_va {
                idx.imps_by_va.entry(stub).or_insert(e);
            }
            idx.imps_by_hash.entry(i.handle.hash6).or_insert(e);
        }
        for s in syms {
            idx.syms_by_hash.entry(s.handle.hash6).or_insert(s.handle);
        }
        idx.fns.extend(fn_vas);
        idx
    }

    fn imp_token(e: ImpEntry) -> Token {
        match e.safe {
            Some(t) => Token::SafeToken(t),
            None => Token::SymRef(e.handle),
        }
    }

    /// A string literal: the facts handle at `va` or with the same content,
    /// otherwise `str@0x<va>#<sha12>` computed from the bytes.
    pub fn str_token(&self, bytes: &[u8], va: Option<u64>) -> Token {
        if let Some(h) = va.and_then(|v| self.strs_by_va.get(&v)) {
            return Token::StrRef(*h);
        }
        if let Some(h) = self.strs_by_hash.get(&hash6(bytes)) {
            return Token::StrRef(*h);
        }
        Token::StrRef(Handle::from_raw_bytes(
            HandleKind::Str,
            HandleLoc::Va(va.unwrap_or(0)),
            bytes,
        ))
    }

    /// A symbol name: the allowlist index for an exact allowlisted name, the
    /// facts import or defined symbol with the same name hash, otherwise
    /// `sym@<loc>#<sha12>`. With no address the location is `fo:0x0` (an entity
    /// with no known address).
    pub fn sym_token(&self, name: &str, va: Option<u64>) -> Token {
        if let Some(t) = lookup_safe_token(name) {
            return Token::SafeToken(t);
        }
        if let Some(e) = va.and_then(|v| self.imps_by_va.get(&v)) {
            return Self::imp_token(*e);
        }
        let h = hash6(name.as_bytes());
        if let Some(e) = self.imps_by_hash.get(&h) {
            return Self::imp_token(*e);
        }
        if let Some(handle) = self.syms_by_hash.get(&h) {
            return Token::SymRef(*handle);
        }
        let loc = match va {
            Some(v) => HandleLoc::Va(v),
            None => HandleLoc::FileOff(0),
        };
        Token::SymRef(Handle::from_raw_bytes(
            HandleKind::Sym,
            loc,
            name.as_bytes(),
        ))
    }

    /// A code address: an import becomes its safe token or handle, anything
    /// else a function reference.
    pub fn fn_token(&self, va: u64) -> Token {
        match self.imps_by_va.get(&va) {
            Some(e) => Self::imp_token(*e),
            None => Token::FnRef(va),
        }
    }

    /// A data address: a known string becomes its handle, an import its safe
    /// token or handle, a known function a function reference.
    pub fn data_token(&self, va: u64) -> Token {
        if let Some(h) = self.strs_by_va.get(&va) {
            return Token::StrRef(*h);
        }
        if let Some(e) = self.imps_by_va.get(&va) {
            return Self::imp_token(*e);
        }
        if self.fns.contains(&va) {
            return Token::FnRef(va);
        }
        Token::DataRef(va)
    }
}

// ===========================================================================
// Translation scope: canonical local slots and label ordinals
// ===========================================================================

/// Per-function translation state. Local names map to slots and labels to
/// ordinals in first-seen order, so output is deterministic.
pub struct Scope<'a> {
    pub index: &'a HandleIndex,
    pub entry_va: u64,
    own_name: Option<String>,
    locals: HashMap<String, u32>,
    labels: HashMap<String, u32>,
}

impl<'a> Scope<'a> {
    pub fn new(index: &'a HandleIndex, entry_va: u64) -> Self {
        Self {
            index,
            entry_va,
            own_name: None,
            locals: HashMap::new(),
            labels: HashMap::new(),
        }
    }

    /// The engine's name for the function itself; it renders as `FnRef(entry_va)`.
    pub fn set_own_name(&mut self, name: &str) {
        self.own_name = Some(name.to_owned());
    }

    /// Slot for a local, allocating the next one on first use.
    pub fn local(&mut self, name: &str) -> u32 {
        let next = u32::try_from(self.locals.len()).unwrap_or(u32::MAX);
        *self.locals.entry(name.to_owned()).or_insert(next)
    }

    /// Ordinal for a label, allocating the next one on first use.
    pub fn label(&mut self, name: &str) -> u32 {
        let next = u32::try_from(self.labels.len()).unwrap_or(u32::MAX);
        *self.labels.entry(name.to_owned()).or_insert(next)
    }

    fn known_local(&self, name: &str) -> Option<u32> {
        self.locals.get(name).copied()
    }

    fn is_own_name(&self, name: &str) -> bool {
        self.own_name.as_deref() == Some(name)
    }

    /// A struct or union member name.
    fn field_token(&self, name: &str) -> Token {
        if let Some(off) = name.strip_prefix("field_0x").and_then(parse_hex)
            && let Ok(offset) = u32::try_from(off)
        {
            return Token::FieldRef { type_id: 0, offset };
        }
        Token::SymRef(Handle::from_raw_bytes(
            HandleKind::Sym,
            HandleLoc::FileOff(0),
            name.as_bytes(),
        ))
    }
}

// ===========================================================================
// Document and record translation
// ===========================================================================

fn err(code: ErrorCode) -> TypedError {
    TypedError::new(code, 0)
}

/// Map an engine error text to a closed code. The text itself is dropped.
fn engine_error(text: Option<&Json>) -> TypedError {
    let class = text
        .and_then(Json::as_str)
        .map(|s| StderrClass::classify(s.as_bytes()))
        .unwrap_or(StderrClass::Other);
    err(class.error_code())
}

/// Translate a complete `kuna --json` document for the function at `entry_va`.
pub fn translate_kuna_json(
    doc: &[u8],
    entry_va: u64,
    index: &HandleIndex,
) -> Result<Vec<Token>, TypedError> {
    let root = json::parse(doc).map_err(|_| err(ErrorCode::WorkerFailed))?;
    translate_kuna_doc(&root, entry_va, index)
}

/// [`translate_kuna_json`] on an already parsed document (a `kuna serve` line).
pub fn translate_kuna_doc(
    root: &Json,
    entry_va: u64,
    index: &HandleIndex,
) -> Result<Vec<Token>, TypedError> {
    translate_record(select_record(root, entry_va)?, entry_va, index)
}

/// [`translate_kuna_doc`] with the record's diagnostics returned apart from its
/// tokens, as one [`lyse_proto::wire::DecompileBatchEntry`] carries them.
pub fn translate_kuna_doc_parts(
    root: &Json,
    entry_va: u64,
    index: &HandleIndex,
) -> Result<(Vec<Token>, Vec<DiagCode>), TypedError> {
    translate_record_parts(select_record(root, entry_va)?, entry_va, index)
}

/// [`translate_kuna_json`] with the diagnostics returned apart from the tokens.
pub fn translate_kuna_json_parts(
    doc: &[u8],
    entry_va: u64,
    index: &HandleIndex,
) -> Result<(Vec<Token>, Vec<DiagCode>), TypedError> {
    let root = json::parse(doc).map_err(|_| err(ErrorCode::WorkerFailed))?;
    translate_kuna_doc_parts(&root, entry_va, index)
}

/// The record of a multi-function document whose address is exactly `entry_va`.
///
/// Unlike [`translate_kuna_doc`], a document without that record (for example the
/// run-level error a `kuna serve` batch gets when one address is not a function)
/// yields `None`, so the caller can ask for that function alone.
pub fn find_record(root: &Json, entry_va: u64) -> Option<&Json> {
    root.get("functions")?
        .as_array()?
        .iter()
        .find(|r| record_addr(r) == Some(entry_va))
}

fn record_addr(rec: &Json) -> Option<u64> {
    rec.get("address")
        .and_then(Json::as_addr)
        .or_else(|| rec.get("address_hex").and_then(Json::as_addr))
}

fn select_record(root: &Json, entry_va: u64) -> Result<&Json, TypedError> {
    let Some(funcs) = root.get("functions") else {
        if root.get("code").is_some()
            || root.get("pseudocode").is_some()
            || root.get("ast").is_some()
        {
            return Ok(root);
        }
        return Err(match root.get("error") {
            Some(e) if !e.is_null() => engine_error(Some(e)),
            _ => err(ErrorCode::WorkerFailed),
        });
    };
    let funcs = funcs
        .as_array()
        .ok_or_else(|| err(ErrorCode::WorkerFailed))?;
    if let Some(r) = funcs.iter().find(|r| record_addr(r) == Some(entry_va)) {
        return Ok(r);
    }
    match funcs {
        [only] => Ok(only),
        [] => Err(match root.get("error") {
            Some(e) if !e.is_null() => engine_error(Some(e)),
            _ => err(ErrorCode::NotFound),
        }),
        _ => Err(err(ErrorCode::NotFound)),
    }
}

/// Translate one function record (`functions[i]`): its tokens followed by one
/// `Diag` line per diagnostic.
pub fn translate_record(
    rec: &Json,
    entry_va: u64,
    index: &HandleIndex,
) -> Result<Vec<Token>, TypedError> {
    let (mut tokens, diags) = translate_record_parts(rec, entry_va, index)?;
    append_diags(&mut tokens, &diags);
    Ok(tokens)
}

/// Append diagnostics to a token stream, one `Diag` per line, as
/// [`translate_record`] renders them.
pub fn append_diags(tokens: &mut Vec<Token>, diags: &[DiagCode]) {
    if diags.is_empty() {
        return;
    }
    if !matches!(tokens.last(), None | Some(Token::Layout(Layout::Newline))) {
        tokens.push(Token::Layout(Layout::Newline));
    }
    for &d in diags {
        tokens.push(Token::Diag(d));
        tokens.push(Token::Layout(Layout::Newline));
    }
}

/// Translate one function record into its tokens and its diagnostics.
///
/// Both go through the same closed redacting lexer; no engine text survives.
pub fn translate_record_parts(
    rec: &Json,
    entry_va: u64,
    index: &HandleIndex,
) -> Result<(Vec<Token>, Vec<DiagCode>), TypedError> {
    let mut scope = Scope::new(index, entry_va);
    if let Some(name) = rec.get("name").and_then(Json::as_str) {
        scope.set_own_name(name);
    }
    declare_variables(&mut scope, rec.get("variables"));

    let mut tokens = if let Some(ast) = rec.get("ast").filter(|a| !a.is_null()) {
        AstEmitter::new(&mut scope).function(ast)
    } else {
        let code = rec
            .get("code")
            .and_then(Json::as_str)
            .or_else(|| rec.get("pseudocode").and_then(Json::as_str));
        match code {
            Some(c) => translate_c_pseudocode_redacted(c, &mut scope),
            None => return Err(engine_error(rec.get("error"))),
        }
    };
    // Both forms are C: drop unused declarations, identities, and stacked casts, and rewrite
    // proven integer idioms.
    simplify::simplify_tokens(&mut tokens);

    Ok((tokens, record_diags(rec)))
}

/// Declare `variables` rows as locals: parameters first in ABI order, then
/// the rest in document order.
fn declare_variables(scope: &mut Scope<'_>, vars: Option<&Json>) {
    let Some(vars) = vars.and_then(Json::as_array) else {
        return;
    };
    let mut args: Vec<(i128, &str)> = Vec::new();
    let mut rest: Vec<&str> = Vec::new();
    for v in vars {
        let Some(name) = v.get("name").and_then(Json::as_str) else {
            continue;
        };
        match v.get("arg_index").and_then(Json::as_i128) {
            Some(i) => args.push((i, name)),
            None => rest.push(name),
        }
    }
    args.sort_by_key(|(i, _)| *i);
    for (_, n) in args {
        scope.local(n);
    }
    for n in rest {
        scope.local(n);
    }
}

/// Map a `kuna` warning kind to a closed diagnostic code. Unknown kinds are dropped.
pub fn diag_for_kind(kind: &str) -> Option<DiagCode> {
    Some(match kind {
        "bad-instruction" | "instruction-limit" | "out-of-bounds" | "unmapped-flow"
        | "funcboundflow" => DiagCode::TruncatedFunction,
        "unimplemented-instruction" => DiagCode::UnknownIntrinsic,
        "jump-as-call" => DiagCode::UnresolvedIndirectCall,
        "jump-as-return" | "jumptable" => DiagCode::UnresolvedJumpTable,
        "structuring-declined" | "overlapbranch" => DiagCode::ObfuscatedControlFlow,
        "no-return" => DiagCode::NonReturningCall,
        "tail-call" | "tailcallframe" => DiagCode::TailCallDetected,
        "weak-relocation" => DiagCode::TypeInferenceFallback,
        "unaligned" => DiagCode::UnalignedAccess,
        _ => return None,
    })
}

fn record_diags(rec: &Json) -> Vec<DiagCode> {
    let mut out: Vec<DiagCode> = Vec::new();
    let mut add = |d: DiagCode| {
        if !out.contains(&d) {
            out.push(d);
        }
    };
    for w in rec.get("warnings").and_then(Json::as_array).unwrap_or(&[]) {
        if let Some(d) = w.get("kind").and_then(Json::as_str).and_then(diag_for_kind) {
            add(d);
        }
    }
    if rec
        .get("unstructured_gotos")
        .and_then(Json::as_u64)
        .unwrap_or(0)
        > 0
    {
        add(DiagCode::ObfuscatedControlFlow);
    }
    out
}

// ===========================================================================
// Redacting C-pseudocode lexer
// ===========================================================================

/// Tokenize C-like pseudocode into closed tokens only.
///
/// Comments are dropped. Keywords, operators, punctuation, layout, and numbers
/// map to their enums. String literals become `StrRef` handles. Identifiers
/// become locals, labels, function or data references, allowlisted safe tokens,
/// or `SymRef` handles. Any other byte is dropped.
pub fn translate_c_pseudocode_redacted(code: &str, scope: &mut Scope<'_>) -> Vec<Token> {
    Lexer::new(code, scope, Mode::Code).run()
}

/// Lex a one-line fragment (a type spelling or expression) without layout
/// other than spaces.
fn lex_inline(text: &str, scope: &mut Scope<'_>, mode: Mode) -> Vec<Token> {
    let mut toks = Lexer::new(text.trim(), scope, mode).run();
    toks.retain(|t| !matches!(t, Token::Layout(l) if *l != Layout::Space));
    toks
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Function bodies: unknown engine-style names may become locals and labels.
    Code,
    /// Type spellings: every unknown name becomes a handle.
    Type,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Prev {
    Start,
    Operand,
    Member,
    Goto,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Wide {
    Narrow,
    Utf16,
    Utf32,
}

struct Lexer<'s, 'c, 'a> {
    src: &'s str,
    b: &'s [u8],
    i: usize,
    scope: &'c mut Scope<'a>,
    mode: Mode,
    out: Vec<Token>,
    indents: Vec<usize>,
    line_indent: usize,
    line_has_content: bool,
    line_had_comment: bool,
    pending_space: bool,
    prev: Prev,
}

const OPS3: &[(&str, Token)] = &[
    ("<<=", Token::Operator(Operator::ShlAssign)),
    (">>=", Token::Operator(Operator::ShrAssign)),
    ("...", Token::Punct(Punct::Ellipsis)),
];

const OPS2: &[(&str, Token)] = &[
    ("->", Token::Operator(Operator::Arrow)),
    ("++", Token::Operator(Operator::Inc)),
    ("--", Token::Operator(Operator::Dec)),
    ("<<", Token::Operator(Operator::Shl)),
    (">>", Token::Operator(Operator::Shr)),
    ("<=", Token::Operator(Operator::Le)),
    (">=", Token::Operator(Operator::Ge)),
    ("==", Token::Operator(Operator::Eq)),
    ("!=", Token::Operator(Operator::Ne)),
    ("&&", Token::Operator(Operator::LogAnd)),
    ("||", Token::Operator(Operator::LogOr)),
    ("+=", Token::Operator(Operator::AddAssign)),
    ("-=", Token::Operator(Operator::SubAssign)),
    ("*=", Token::Operator(Operator::MulAssign)),
    ("/=", Token::Operator(Operator::DivAssign)),
    ("%=", Token::Operator(Operator::ModAssign)),
    ("&=", Token::Operator(Operator::BitAndAssign)),
    ("|=", Token::Operator(Operator::BitOrAssign)),
    ("^=", Token::Operator(Operator::BitXorAssign)),
];

fn op1(c: u8) -> Option<Token> {
    Some(match c {
        b'+' => Token::Operator(Operator::Add),
        b'-' => Token::Operator(Operator::Sub),
        b'/' => Token::Operator(Operator::Div),
        b'%' => Token::Operator(Operator::Mod),
        b'|' => Token::Operator(Operator::BitOr),
        b'^' => Token::Operator(Operator::BitXor),
        b'~' => Token::Operator(Operator::BitNot),
        b'!' => Token::Operator(Operator::LogNot),
        b'<' => Token::Operator(Operator::Lt),
        b'>' => Token::Operator(Operator::Gt),
        b'=' => Token::Operator(Operator::Assign),
        b'?' => Token::Operator(Operator::Question),
        b'.' => Token::Operator(Operator::Dot),
        b'(' => Token::Punct(Punct::LParen),
        b')' => Token::Punct(Punct::RParen),
        b'{' => Token::Punct(Punct::LBrace),
        b'}' => Token::Punct(Punct::RBrace),
        b'[' => Token::Punct(Punct::LBracket),
        b']' => Token::Punct(Punct::RBracket),
        b';' => Token::Punct(Punct::Semi),
        b',' => Token::Punct(Punct::Comma),
        b':' => Token::Punct(Punct::Colon),
        b'#' => Token::Punct(Punct::Hash),
        _ => return None,
    })
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'$' || c >= 0x80
}

fn is_ident_char(c: u8) -> bool {
    is_ident_start(c) || c.is_ascii_digit()
}

fn keyword_of(name: &str) -> Option<Keyword> {
    if name == "nullptr" || name == "null" {
        return Some(Keyword::Null);
    }
    if name == "_Bool" {
        return Some(Keyword::Bool);
    }
    (1..=47u16)
        .filter_map(Keyword::from_u16)
        .find(|k| k.as_str() == name)
}

/// One word of an engine type name's C spelling: a closed keyword, or a host-table safe token
/// for a type the keyword set cannot spell (`__int128`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TyPart {
    Kw(Keyword),
    Safe(&'static str),
}

/// Engine type names that are not C keywords, spelled with closed keywords and, for the 128-bit
/// integers, the GNU C `__int128` safe token (`unsigned __int128` for the unsigned forms).
fn type_alias(name: &str) -> Option<&'static [TyPart]> {
    use Keyword::*;
    use TyPart::{Kw, Safe};
    Some(match name {
        "undefined" | "undefined1" | "byte" | "uchar8" | "uint1" => &[Kw(Uint8)],
        "undefined2" | "word" | "char16_t" | "uint2" => &[Kw(Uint16)],
        "undefined4" | "dword" | "char32_t" | "uint4" => &[Kw(Uint32)],
        "undefined8" | "qword" | "uint8" => &[Kw(Uint64)],
        "undefined16" | "oword" | "uint128_t" | "__uint128_t" => &[Kw(Unsigned), Safe("__int128")],
        "int128_t" | "__int128_t" | "__int128" => &[Safe("__int128")],
        "int1" => &[Kw(Int8)],
        "int2" => &[Kw(Int16)],
        "int4" => &[Kw(Int32)],
        "int8" => &[Kw(Int64)],
        "float4" => &[Kw(Float)],
        "float8" | "float10" | "float16" => &[Kw(Double)],
        "uchar" => &[Kw(Unsigned), Kw(Char)],
        "schar" | "sbyte" => &[Kw(Signed), Kw(Char)],
        "ushort" => &[Kw(Unsigned), Kw(Short)],
        "uint" => &[Kw(Unsigned), Kw(Int)],
        "ulong" => &[Kw(Unsigned), Kw(Long)],
        "longlong" => &[Kw(Long), Kw(Long)],
        "ulonglong" => &[Kw(Unsigned), Kw(Long), Kw(Long)],
        "code" => &[Kw(Void)],
        _ => return None,
    })
}

fn parse_hex(s: &str) -> Option<u64> {
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if s.is_empty() || s.len() > 16 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(s, 16).ok()
}

#[derive(Clone, Copy)]
enum AddrKind {
    Fn,
    Data,
    Str,
}

/// Recognize engine-generated names that embed an address, such as
/// `sub_401000`, `FUN_00401000`, `DAT_00404010`, `s_text_00402000`, or
/// `code_r0x00401000`. Only the address is kept.
fn engine_addr_name(name: &str) -> Option<(AddrKind, u64)> {
    if let Some(rest) = name.strip_prefix("code_r0x") {
        return parse_hex(rest).map(|v| (AddrKind::Fn, v));
    }
    let (prefix, hex) = name.rsplit_once('_')?;
    let va = parse_hex(hex)?;
    let kind = match prefix {
        "sub" | "FUN" | "fun" | "func" | "fcn" | "thunk_FUN" | "j_sub" | "j_FUN" | "nullsub"
        | "LAB" | "lab" | "label" | "loc" => AddrKind::Fn,
        "DAT" | "dat" | "_DAT" | "unk" | "data" | "off" | "byte" | "word" | "dword" | "qword"
        | "gp" | "glob" | "g" => AddrKind::Data,
        "str" | "s" | "u" => AddrKind::Str,
        p if p.starts_with("PTR_") => AddrKind::Data,
        p if p.starts_with("s_") || p.starts_with("u_") => AddrKind::Str,
        _ => return None,
    };
    Some((kind, va))
}

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}

fn all_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Names the decompiler invents for locals and parameters.
fn is_engine_local(name: &str) -> bool {
    let b = name.as_bytes();
    if b.len() >= 2 && (b[0] == b'v' || b[0] == b'a') && all_digits(&name[1..]) {
        return true;
    }
    if let Some(r) = name.strip_prefix("param_") {
        return all_digits(r);
    }
    for p in [
        "local_res",
        "local_",
        "in_stack_",
        "stack0x",
        "register0x",
        "var_",
        "arg_",
    ] {
        if let Some(r) = name.strip_prefix(p) {
            return all_hex(r);
        }
    }
    for p in ["in_", "extraout_", "unaff_"] {
        if let Some(r) = name.strip_prefix(p) {
            return !r.is_empty() && r.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_');
        }
    }
    // uVar1, pcVar12, auStack_28, uStack_10
    let lower = b.iter().take_while(|c| c.is_ascii_lowercase()).count();
    if (1..=4).contains(&lower) {
        let rest = &name[lower..];
        if let Some(d) = rest.strip_prefix("Var") {
            return all_digits(d);
        }
        if let Some(h) = rest.strip_prefix("Stack_") {
            return all_hex(h);
        }
    }
    false
}

impl<'s, 'c, 'a> Lexer<'s, 'c, 'a> {
    fn new(src: &'s str, scope: &'c mut Scope<'a>, mode: Mode) -> Self {
        Self {
            src,
            b: src.as_bytes(),
            i: 0,
            scope,
            mode,
            out: Vec::new(),
            indents: vec![0],
            line_indent: 0,
            line_has_content: false,
            line_had_comment: false,
            pending_space: false,
            prev: Prev::Start,
        }
    }

    fn peek(&self, off: usize) -> Option<u8> {
        self.b.get(self.i + off).copied()
    }

    fn starts_with(&self, s: &str) -> bool {
        self.b[self.i..].starts_with(s.as_bytes())
    }

    /// Start a content token: apply the line's indentation once, then any
    /// pending inter-token space.
    fn begin_content(&mut self) {
        if !self.line_has_content {
            self.line_has_content = true;
            self.pending_space = false;
            let w = self.line_indent;
            let mut top = *self.indents.last().unwrap_or(&0);
            if w > top {
                self.indents.push(w);
                self.out.push(Token::Layout(Layout::Indent));
            } else {
                while w < top && self.indents.len() > 1 {
                    self.indents.pop();
                    self.out.push(Token::Layout(Layout::Dedent));
                    top = *self.indents.last().unwrap_or(&0);
                }
                if w > top {
                    self.indents.push(w);
                    self.out.push(Token::Layout(Layout::Indent));
                }
            }
        } else if self.pending_space {
            self.pending_space = false;
            self.out.push(Token::Layout(Layout::Space));
        }
    }

    fn put(&mut self, t: Token, prev: Prev) {
        self.begin_content();
        self.out.push(t);
        self.prev = prev;
    }

    fn end_line(&mut self) {
        if self.line_has_content || !self.line_had_comment {
            self.out.push(Token::Layout(Layout::Newline));
        }
        self.line_has_content = false;
        self.line_had_comment = false;
        self.pending_space = false;
        self.line_indent = 0;
    }

    fn run(mut self) -> Vec<Token> {
        while self.i < self.b.len() {
            let c = self.b[self.i];
            match c {
                b'\n' => {
                    self.end_line();
                    self.i += 1;
                }
                b'\r' => self.i += 1,
                b' ' | b'\t' | 0x0b | 0x0c => {
                    if self.line_has_content {
                        self.pending_space = true;
                    } else {
                        self.line_indent += if c == b'\t' { 4 } else { 1 };
                    }
                    self.i += 1;
                }
                b'/' if self.peek(1) == Some(b'/') => {
                    while self.i < self.b.len() && self.b[self.i] != b'\n' {
                        self.i += 1;
                    }
                    self.line_had_comment = true;
                    self.pending_space = self.line_has_content;
                }
                b'/' if self.peek(1) == Some(b'*') => {
                    self.i += 2;
                    while self.i < self.b.len() && !self.starts_with("*/") {
                        self.i += 1;
                    }
                    self.i = (self.i + 2).min(self.b.len());
                    self.line_had_comment = true;
                    self.pending_space = self.line_has_content;
                }
                b'"' => self.string(Wide::Narrow),
                b'\'' => self.char_lit(Wide::Narrow),
                b'0'..=b'9' => self.number(),
                b'.' if matches!(self.peek(1), Some(b'0'..=b'9')) => self.number(),
                c if is_ident_start(c) => self.ident(),
                _ => self.punct(),
            }
        }
        if self.line_has_content {
            self.out.push(Token::Layout(Layout::Newline));
        }
        while self.indents.len() > 1 {
            self.indents.pop();
            self.out.push(Token::Layout(Layout::Dedent));
        }
        self.out
    }

    fn punct(&mut self) {
        for (s, t) in OPS3 {
            if self.starts_with(s) {
                self.i += 3;
                return self.put(*t, Prev::Other);
            }
        }
        if self.starts_with("::") {
            self.i += 2;
            self.put(Token::Punct(Punct::Colon), Prev::Other);
            self.out.push(Token::Punct(Punct::Colon));
            return;
        }
        for (s, t) in OPS2 {
            if self.starts_with(s) {
                self.i += 2;
                let prev = match t {
                    Token::Operator(Operator::Arrow) => Prev::Member,
                    // Postfix ++/-- keeps an operand an operand.
                    Token::Operator(Operator::Inc | Operator::Dec)
                        if self.prev == Prev::Operand =>
                    {
                        Prev::Operand
                    }
                    _ => Prev::Other,
                };
                return self.put(*t, prev);
            }
        }
        let c = self.b[self.i];
        self.i += 1;
        let unary = self.prev != Prev::Operand;
        let tok = match c {
            b'*' if unary => Token::Operator(Operator::Deref),
            b'*' => Token::Operator(Operator::Mul),
            b'&' if unary => Token::Operator(Operator::AddrOf),
            b'&' => Token::Operator(Operator::BitAnd),
            _ => match op1(c) {
                Some(t) => t,
                // Bytes outside the closed alphabet are dropped.
                None => return,
            },
        };
        let prev = match tok {
            Token::Punct(Punct::RParen | Punct::RBracket) => Prev::Operand,
            Token::Operator(Operator::Dot) => Prev::Member,
            _ => Prev::Other,
        };
        self.put(tok, prev);
    }

    fn next_nonblank(&self, from: usize) -> Option<usize> {
        let mut j = from;
        while j < self.b.len() && matches!(self.b[j], b' ' | b'\t') {
            j += 1;
        }
        (j < self.b.len()).then_some(j)
    }

    fn ident(&mut self) {
        let start = self.i;
        while self.i < self.b.len() && is_ident_char(self.b[self.i]) {
            self.i += 1;
        }
        let name = &self.src[start..self.i];

        let quote = self.peek(0);
        if matches!(quote, Some(b'"' | b'\'')) {
            let wide = match name {
                "L" | "U" => Some(Wide::Utf32),
                "u" => Some(Wide::Utf16),
                "u8" => Some(Wide::Narrow),
                _ => None,
            };
            if let Some(w) = wide {
                return if quote == Some(b'"') {
                    self.string(w)
                } else {
                    self.char_lit(w)
                };
            }
        }

        let next = self.next_nonblank(self.i).map(|j| self.b[j]);
        let is_call = next == Some(b'(');

        if let Some(k) = keyword_of(name) {
            let prev = match k {
                Keyword::True | Keyword::False | Keyword::Null => Prev::Operand,
                Keyword::Goto => Prev::Goto,
                _ => Prev::Other,
            };
            return self.put(Token::Keyword(k), prev);
        }

        if self.mode == Mode::Code {
            let label_def = !self.line_has_content
                && next == Some(b':')
                && self.next_nonblank(self.i).and_then(|j| self.b.get(j + 1)) != Some(&b':');
            if self.prev == Prev::Goto || label_def {
                let ord = self.scope.label(name);
                return self.put(Token::Label(ord), Prev::Operand);
            }
        }

        if self.prev == Prev::Member {
            let t = self.scope.field_token(name);
            return self.put(t, Prev::Operand);
        }

        if self.scope.is_own_name(name) {
            return self.put(Token::FnRef(self.scope.entry_va), Prev::Operand);
        }

        if self.mode == Mode::Code
            && let Some(slot) = self.scope.known_local(name)
        {
            return self.put(Token::Local(slot), Prev::Operand);
        }

        if let Some(parts) = type_alias(name) {
            // A source sign keyword already qualifies the alias (`unsigned uint128_t`): keep it
            // and drop the alias's own, so the output never reads `unsigned unsigned`.
            let signed_already = matches!(
                self.out
                    .iter()
                    .rev()
                    .find(|t| !matches!(t, Token::Layout(_))),
                Some(Token::Keyword(Keyword::Signed | Keyword::Unsigned))
            );
            let parts = match parts {
                [TyPart::Kw(Keyword::Signed | Keyword::Unsigned), rest @ ..] if signed_already => {
                    rest
                }
                all => all,
            };
            for (n, part) in parts.iter().enumerate() {
                let t = match *part {
                    TyPart::Kw(k) => Token::Keyword(k),
                    TyPart::Safe(s) => lookup_safe_token(s)
                        .map_or(Token::Diag(DiagCode::UnknownIntrinsic), Token::SafeToken),
                };
                if n == 0 {
                    self.put(t, Prev::Other);
                } else {
                    self.out.push(Token::Layout(Layout::Space));
                    self.out.push(t);
                }
            }
            return;
        }

        if let Some(t) = lookup_safe_token(name) {
            return self.put(Token::SafeToken(t), Prev::Operand);
        }

        if let Some((kind, va)) = engine_addr_name(name) {
            let index = self.scope.index;
            let t = if va == self.scope.entry_va {
                Token::FnRef(va)
            } else {
                match kind {
                    AddrKind::Fn => index.fn_token(va),
                    AddrKind::Str | AddrKind::Data if is_call => index.fn_token(va),
                    AddrKind::Str | AddrKind::Data => index.data_token(va),
                }
            };
            return self.put(t, Prev::Operand);
        }

        if self.mode == Mode::Code && !is_call && is_engine_local(name) {
            let slot = self.scope.local(name);
            return self.put(Token::Local(slot), Prev::Operand);
        }

        let t = self.scope.index.sym_token(name, None);
        self.put(t, Prev::Operand)
    }

    fn number(&mut self) {
        let start = self.i;
        let hex = self.starts_with("0x") || self.starts_with("0X");
        if hex {
            self.i += 2;
        }
        while let Some(c) = self.peek(0) {
            let sign_ok = matches!(c, b'+' | b'-')
                && self.i > start
                && match self.b[self.i - 1] {
                    b'e' | b'E' => !hex,
                    b'p' | b'P' => hex,
                    _ => false,
                };
            if c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || sign_ok {
                self.i += 1;
            } else {
                break;
            }
        }
        let text = &self.src[start..self.i];
        let t = parse_c_number(text).unwrap_or(Token::Diag(DiagCode::FloatingPointOmitted));
        self.put(t, Prev::Operand);
    }

    /// Read one escape sequence after the backslash. Returns a code point, or a
    /// raw byte for `\x` and octal escapes in narrow literals.
    fn escape(&mut self) -> Esc {
        let Some(c) = self.peek(0) else {
            return Esc::Byte(b'\\');
        };
        self.i += 1;
        match c {
            b'n' => Esc::Byte(b'\n'),
            b't' => Esc::Byte(b'\t'),
            b'r' => Esc::Byte(b'\r'),
            b'a' => Esc::Byte(7),
            b'b' => Esc::Byte(8),
            b'f' => Esc::Byte(12),
            b'v' => Esc::Byte(11),
            b'e' => Esc::Byte(27),
            b'0'..=b'7' => {
                let mut v = u32::from(c - b'0');
                for _ in 0..2 {
                    match self.peek(0) {
                        Some(d @ b'0'..=b'7') => {
                            v = v * 8 + u32::from(d - b'0');
                            self.i += 1;
                        }
                        _ => break,
                    }
                }
                Esc::Unit(v)
            }
            b'x' => {
                let mut v: u32 = 0;
                while let Some(d) = self.peek(0).and_then(|d| (d as char).to_digit(16)) {
                    v = v.wrapping_mul(16).wrapping_add(d);
                    self.i += 1;
                }
                Esc::Unit(v)
            }
            b'u' | b'U' => {
                let n = if c == b'u' { 4 } else { 8 };
                let mut v: u32 = 0;
                for _ in 0..n {
                    match self.peek(0).and_then(|d| (d as char).to_digit(16)) {
                        Some(d) => {
                            v = v.wrapping_mul(16).wrapping_add(d);
                            self.i += 1;
                        }
                        None => break,
                    }
                }
                Esc::Char(char::from_u32(v).unwrap_or('\u{fffd}'))
            }
            _ => {
                // Unknown escape: the escaped character itself (may be multibyte).
                self.i -= 1;
                let ch = self.src[self.i..].chars().next().unwrap_or('\u{fffd}');
                self.i += ch.len_utf8();
                Esc::Char(ch)
            }
        }
    }

    /// Decode a quoted literal into code units. Stops at the closing quote,
    /// at end of line, or at end of input.
    fn literal_units(&mut self, quote: u8) -> Vec<Unit> {
        self.i += 1;
        let mut units = Vec::new();
        while let Some(c) = self.peek(0) {
            if c == quote {
                self.i += 1;
                break;
            }
            if c == b'\n' {
                break;
            }
            if c == b'\\' {
                self.i += 1;
                units.push(match self.escape() {
                    Esc::Byte(b) => Unit::Raw(u32::from(b)),
                    Esc::Unit(v) => Unit::Raw(v),
                    Esc::Char(ch) => Unit::Char(ch),
                });
            } else {
                let ch = self.src[self.i..].chars().next().unwrap_or('\u{fffd}');
                self.i += ch.len_utf8();
                units.push(Unit::Char(ch));
            }
        }
        units
    }

    fn string(&mut self, wide: Wide) {
        let units = self.literal_units(b'"');
        let bytes = encode_units(&units, wide);
        let t = self.scope.index.str_token(&bytes, None);
        self.put(t, Prev::Operand);
    }

    fn char_lit(&mut self, wide: Wide) {
        let units = self.literal_units(b'\'');
        let (value, width) = match wide {
            Wide::Narrow => {
                let bytes = encode_units(&units, Wide::Narrow);
                let v = bytes
                    .iter()
                    .take(8)
                    .fold(0u64, |a, &b| (a << 8) | u64::from(b));
                (v, if bytes.len() <= 1 { 8 } else { 32 })
            }
            Wide::Utf16 | Wide::Utf32 => {
                let v = units.first().map(|u| u.value()).unwrap_or(0);
                (u64::from(v), if wide == Wide::Utf16 { 16 } else { 32 })
            }
        };
        self.put(
            Token::Number {
                value,
                width,
                radix: Radix::Dec,
            },
            Prev::Operand,
        );
    }
}

enum Esc {
    Byte(u8),
    Unit(u32),
    Char(char),
}

#[derive(Clone, Copy)]
enum Unit {
    /// A numeric escape: a byte in narrow literals, a code unit in wide ones.
    Raw(u32),
    Char(char),
}

impl Unit {
    fn value(self) -> u32 {
        match self {
            Self::Raw(v) => v,
            Self::Char(c) => c as u32,
        }
    }
}

/// Raw bytes of a literal as the target would store them (without the NUL).
fn encode_units(units: &[Unit], wide: Wide) -> Vec<u8> {
    let mut out = Vec::new();
    for u in units {
        match (wide, *u) {
            (Wide::Narrow, Unit::Raw(v)) => out.push(v as u8),
            (Wide::Narrow, Unit::Char(c)) => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
            (Wide::Utf16, Unit::Raw(v)) => out.extend_from_slice(&(v as u16).to_le_bytes()),
            (Wide::Utf16, Unit::Char(c)) => {
                let mut buf = [0u16; 2];
                for cu in c.encode_utf16(&mut buf) {
                    out.extend_from_slice(&cu.to_le_bytes());
                }
            }
            (Wide::Utf32, u) => out.extend_from_slice(&u.value().to_le_bytes()),
        }
    }
    out
}

/// Parse a C integer literal with optional `u`/`l` suffixes. Floating-point
/// and malformed literals return `None`.
fn parse_c_number(text: &str) -> Option<Token> {
    let lower = text.to_ascii_lowercase();
    let (radix, digits_start, base) = if lower.starts_with("0x") {
        (Radix::Hex, 2, 16)
    } else if lower.starts_with("0b") {
        (Radix::Bin, 2, 2)
    } else if lower.len() > 1 && lower.starts_with('0') {
        (Radix::Oct, 1, 8)
    } else {
        (Radix::Dec, 0, 10)
    };
    let body = &lower[digits_start..];
    let digits_end = body.find(|c: char| !c.is_digit(base)).unwrap_or(body.len());
    let (digits, suffix) = body.split_at(digits_end);
    if digits.is_empty() || !suffix.bytes().all(|c| c == b'u' || c == b'l') {
        return None;
    }
    let mut v: u128 = 0;
    for c in digits.chars() {
        v = v
            .wrapping_mul(u128::from(base))
            .wrapping_add(u128::from(c.to_digit(base)?));
    }
    let value = v as u64;
    let width = if suffix.contains('l') || value > u64::from(u32::MAX) {
        64
    } else {
        32
    };
    Some(Token::Number {
        value,
        width,
        radix,
    })
}

// ===========================================================================
// Structured AST form
// ===========================================================================

struct AstEmitter<'c, 'a> {
    scope: &'c mut Scope<'a>,
    out: Vec<Token>,
}

const SP: Token = Token::Layout(Layout::Space);
const NL: Token = Token::Layout(Layout::Newline);

fn binop_token(op: &str) -> Option<Operator> {
    use Operator::*;
    Some(match op {
        "+" => Add,
        "-" => Sub,
        "*" => Mul,
        "/" => Div,
        "%" => Mod,
        "&" => BitAnd,
        "|" => BitOr,
        "^" => BitXor,
        "<<" => Shl,
        ">>" => Shr,
        "&&" => LogAnd,
        "||" => LogOr,
        "==" => Eq,
        "!=" => Ne,
        "<" => Lt,
        "<=" => Le,
        ">" => Gt,
        ">=" => Ge,
        _ => return None,
    })
}

fn assign_token(op: &str) -> Option<Operator> {
    use Operator::*;
    Some(match op {
        "=" => Assign,
        "+=" => AddAssign,
        "-=" => SubAssign,
        "*=" => MulAssign,
        "/=" => DivAssign,
        "%=" => ModAssign,
        "&=" => BitAndAssign,
        "|=" => BitOrAssign,
        "^=" => BitXorAssign,
        "<<=" => ShlAssign,
        ">>=" => ShrAssign,
        _ => return None,
    })
}

fn unop_token(op: &str) -> Option<Operator> {
    use Operator::*;
    Some(match op {
        "-" => Sub,
        "+" => Add,
        "!" => LogNot,
        "~" => BitNot,
        "*" => Deref,
        "&" => AddrOf,
        "++" => Inc,
        "--" => Dec,
        _ => return None,
    })
}

fn kind_of<'j>(node: &'j Json, key: &str) -> &'j str {
    node.get(key).and_then(Json::as_str).unwrap_or("")
}

fn list<'j>(node: &'j Json, key: &str) -> &'j [Json] {
    node.get(key).and_then(Json::as_array).unwrap_or(&[])
}

impl<'c, 'a> AstEmitter<'c, 'a> {
    fn new(scope: &'c mut Scope<'a>) -> Self {
        Self {
            scope,
            out: Vec::new(),
        }
    }

    fn t(&mut self, t: Token) {
        self.out.push(t);
    }

    fn kw(&mut self, k: Keyword) {
        self.out.push(Token::Keyword(k));
    }

    fn p(&mut self, p: Punct) {
        self.out.push(Token::Punct(p));
    }

    fn op(&mut self, o: Operator) {
        self.out.push(Token::Operator(o));
    }

    fn unknown(&mut self) {
        self.out.push(Token::Diag(DiagCode::UnknownIntrinsic));
    }

    fn ty(&mut self, node: &Json, key: &str) -> bool {
        match node.get(key).and_then(Json::as_str) {
            Some(text) if !text.trim().is_empty() => {
                let toks = lex_inline(text, self.scope, Mode::Type);
                self.out.extend(toks);
                true
            }
            _ => false,
        }
    }

    fn function(mut self, ast: &Json) -> Vec<Token> {
        if let Some(sig) = ast.get("signature") {
            if self.ty(sig, "return_type") {
                self.t(SP);
            }
            self.t(Token::FnRef(self.scope.entry_va));
            self.p(Punct::LParen);
            let params = list(sig, "params");
            for (n, prm) in params.iter().enumerate() {
                if n > 0 {
                    self.p(Punct::Comma);
                    self.t(SP);
                }
                if self.ty(prm, "type") {
                    self.t(SP);
                }
                let slot = self.scope.local(kind_of(prm, "name"));
                self.t(Token::Local(slot));
            }
            if sig.get("variadic").and_then(Json::as_bool) == Some(true) {
                if !params.is_empty() {
                    self.p(Punct::Comma);
                    self.t(SP);
                }
                self.p(Punct::Ellipsis);
            } else if params.is_empty() {
                self.kw(Keyword::Void);
            }
            self.p(Punct::RParen);
            self.t(SP);
        }
        self.p(Punct::LBrace);
        self.t(NL);
        self.t(Token::Layout(Layout::Indent));
        let locals = list(ast, "locals");
        for l in locals {
            self.decl(l);
        }
        if !locals.is_empty() {
            self.t(NL);
        }
        for s in list(ast, "body") {
            self.stmt(s);
        }
        self.t(Token::Layout(Layout::Dedent));
        self.p(Punct::RBrace);
        self.t(NL);
        self.out
    }

    fn decl(&mut self, node: &Json) {
        if self.ty(node, "type") {
            self.t(SP);
        }
        let slot = self.scope.local(kind_of(node, "name"));
        self.t(Token::Local(slot));
        if let Some(init) = node.get("init") {
            self.t(SP);
            self.op(Operator::Assign);
            self.t(SP);
            self.expr(init);
        }
        self.p(Punct::Semi);
        self.t(NL);
    }

    fn block(&mut self, stmts: &[Json]) {
        self.p(Punct::LBrace);
        self.t(NL);
        self.t(Token::Layout(Layout::Indent));
        for s in stmts {
            self.stmt(s);
        }
        self.t(Token::Layout(Layout::Dedent));
        self.p(Punct::RBrace);
    }

    fn paren_expr(&mut self, e: Option<&Json>) {
        self.p(Punct::LParen);
        if let Some(e) = e {
            self.expr(e);
        }
        self.p(Punct::RParen);
    }

    fn stmt(&mut self, s: &Json) {
        match kind_of(s, "stmt") {
            "comment" => {}
            "expr" => {
                match s.get("expr") {
                    Some(e) => self.expr(e),
                    None => self.unknown(),
                }
                self.p(Punct::Semi);
                self.t(NL);
            }
            "decl" => self.decl(s),
            "return" => {
                self.kw(Keyword::Return);
                if let Some(v) = s.get("value").filter(|v| !v.is_null()) {
                    self.t(SP);
                    self.expr(v);
                }
                self.p(Punct::Semi);
                self.t(NL);
            }
            "if" => {
                self.kw(Keyword::If);
                self.t(SP);
                self.paren_expr(s.get("cond"));
                self.t(SP);
                self.block(list(s, "then"));
                if let Some(e) = s.get("else").and_then(Json::as_array) {
                    self.t(SP);
                    self.kw(Keyword::Else);
                    self.t(SP);
                    self.block(e);
                }
                self.t(NL);
            }
            "while" => {
                self.kw(Keyword::While);
                self.t(SP);
                self.paren_expr(s.get("cond"));
                self.t(SP);
                self.block(list(s, "body"));
                self.t(NL);
            }
            "do_while" => {
                self.kw(Keyword::Do);
                self.t(SP);
                self.block(list(s, "body"));
                self.t(SP);
                self.kw(Keyword::While);
                self.t(SP);
                self.paren_expr(s.get("cond"));
                self.p(Punct::Semi);
                self.t(NL);
            }
            "for" => {
                self.kw(Keyword::For);
                self.t(SP);
                self.p(Punct::LParen);
                for (n, key) in ["init", "cond", "step"].iter().enumerate() {
                    if n > 0 {
                        self.p(Punct::Semi);
                    }
                    if let Some(e) = s.get(key).filter(|e| !e.is_null()) {
                        if n > 0 {
                            self.t(SP);
                        }
                        self.expr(e);
                    }
                }
                self.p(Punct::RParen);
                self.t(SP);
                self.block(list(s, "body"));
                self.t(NL);
            }
            "switch" => {
                self.kw(Keyword::Switch);
                self.t(SP);
                self.paren_expr(s.get("value"));
                self.t(SP);
                self.p(Punct::LBrace);
                self.t(NL);
                for c in list(s, "cases") {
                    for v in list(c, "values") {
                        self.kw(Keyword::Case);
                        self.t(SP);
                        self.number(v, None, Some("dec"));
                        self.p(Punct::Colon);
                        self.t(NL);
                    }
                    if c.get("default").and_then(Json::as_bool) == Some(true) {
                        self.kw(Keyword::Default);
                        self.p(Punct::Colon);
                        self.t(NL);
                    }
                    self.t(Token::Layout(Layout::Indent));
                    for b in list(c, "body") {
                        self.stmt(b);
                    }
                    self.t(Token::Layout(Layout::Dedent));
                }
                self.p(Punct::RBrace);
                self.t(NL);
            }
            "label" => {
                let ord = self.scope.label(kind_of(s, "name"));
                self.t(Token::Label(ord));
                self.p(Punct::Colon);
                self.t(NL);
            }
            "goto" => {
                let ord = self.scope.label(kind_of(s, "label"));
                self.kw(Keyword::Goto);
                self.t(SP);
                self.t(Token::Label(ord));
                self.p(Punct::Semi);
                self.t(NL);
            }
            "break" => {
                self.kw(Keyword::Break);
                self.p(Punct::Semi);
                self.t(NL);
            }
            "continue" => {
                self.kw(Keyword::Continue);
                self.p(Punct::Semi);
                self.t(NL);
            }
            "block" => {
                self.block(list(s, "body"));
                self.t(NL);
            }
            "diag" => {
                if let Some(d) = diag_for_kind(kind_of(s, "kind")) {
                    self.t(Token::Diag(d));
                    self.t(NL);
                }
            }
            _ => {
                self.unknown();
                self.t(NL);
            }
        }
    }

    /// Emit `e`, wrapped in parentheses when it is a compound expression.
    fn operand(&mut self, e: Option<&Json>) {
        let Some(e) = e else {
            return self.unknown();
        };
        let compound = matches!(
            kind_of(e, "expr"),
            "binop" | "assign" | "ternary" | "cast" | "unop"
        );
        if compound {
            self.p(Punct::LParen);
            self.expr(e);
            self.p(Punct::RParen);
        } else {
            self.expr(e);
        }
    }

    fn number(&mut self, v: &Json, width: Option<u64>, radix: Option<&str>) {
        let Some(n) = v.as_i128() else {
            return self.unknown();
        };
        let mag = n.unsigned_abs();
        if n < 0 {
            self.op(Operator::Sub);
        }
        let value = mag as u64;
        let width = match width {
            Some(w @ 1..=64) => w as u8,
            _ if value > u64::from(u32::MAX) => 64,
            _ => 32,
        };
        let radix = match radix {
            Some("hex") => Radix::Hex,
            Some("oct") => Radix::Oct,
            Some("bin") => Radix::Bin,
            _ => Radix::Dec,
        };
        self.t(Token::Number {
            value,
            width,
            radix,
        });
    }

    fn expr(&mut self, e: &Json) {
        let addr = e.get("addr").and_then(Json::as_addr);
        match kind_of(e, "expr") {
            "local" => {
                let slot = match e.get("slot").and_then(Json::as_u64) {
                    Some(s) => u32::try_from(s).unwrap_or(u32::MAX),
                    None => self.scope.local(kind_of(e, "name")),
                };
                self.t(Token::Local(slot));
            }
            "num" => {
                let width = e.get("width").and_then(Json::as_u64);
                let radix = e.get("radix").and_then(Json::as_str);
                match e.get("value") {
                    Some(v) => self.number(v, width, radix),
                    None => self.unknown(),
                }
            }
            "char" => match e.get("value").and_then(Json::as_u64) {
                Some(v) => self.t(Token::Number {
                    value: v,
                    width: 8,
                    radix: Radix::Dec,
                }),
                None => self.unknown(),
            },
            "bool" => {
                let k = if e.get("value").and_then(Json::as_bool) == Some(true) {
                    Keyword::True
                } else {
                    Keyword::False
                };
                self.kw(k);
            }
            "null" => self.kw(Keyword::Null),
            "str" => {
                let bytes = kind_of(e, "value").as_bytes();
                let t = self.scope.index.str_token(bytes, addr);
                self.t(t);
            }
            "sym" => {
                let name = kind_of(e, "name");
                let t = if !name.is_empty() && self.scope.is_own_name(name) {
                    Token::FnRef(self.scope.entry_va)
                } else {
                    self.scope.index.sym_token(name, addr)
                };
                self.t(t);
            }
            "fn" => {
                let name = kind_of(e, "name");
                let t = match (lookup_safe_token(name), addr) {
                    (Some(s), _) => Token::SafeToken(s),
                    (None, Some(va)) if va == self.scope.entry_va => Token::FnRef(va),
                    (None, Some(va)) => self.scope.index.fn_token(va),
                    (None, None) => self.scope.index.sym_token(name, None),
                };
                self.t(t);
            }
            "data" => match addr {
                Some(va) => {
                    let t = self.scope.index.data_token(va);
                    self.t(t);
                }
                None => self.unknown(),
            },
            "call" => {
                self.operand(e.get("callee"));
                self.p(Punct::LParen);
                for (n, a) in list(e, "args").iter().enumerate() {
                    if n > 0 {
                        self.p(Punct::Comma);
                        self.t(SP);
                    }
                    self.expr(a);
                }
                self.p(Punct::RParen);
            }
            "binop" => {
                self.operand(e.get("lhs"));
                self.t(SP);
                match binop_token(kind_of(e, "op")) {
                    Some(o) => self.op(o),
                    None => self.unknown(),
                }
                self.t(SP);
                self.operand(e.get("rhs"));
            }
            "assign" => {
                self.operand(e.get("lhs"));
                self.t(SP);
                let op = e.get("op").and_then(Json::as_str).unwrap_or("=");
                match assign_token(op) {
                    Some(o) => self.op(o),
                    None => self.unknown(),
                }
                self.t(SP);
                self.operand(e.get("rhs"));
            }
            "unop" => {
                let op = unop_token(kind_of(e, "op"));
                let postfix = e.get("postfix").and_then(Json::as_bool) == Some(true);
                if !postfix {
                    match op {
                        Some(o) => self.op(o),
                        None => self.unknown(),
                    }
                }
                self.operand(e.get("operand"));
                if postfix {
                    match op {
                        Some(o) => self.op(o),
                        None => self.unknown(),
                    }
                }
            }
            "index" => {
                self.operand(e.get("base"));
                self.p(Punct::LBracket);
                match e.get("index") {
                    Some(i) => self.expr(i),
                    None => self.unknown(),
                }
                self.p(Punct::RBracket);
            }
            "field" => {
                self.operand(e.get("base"));
                let arrow = e.get("arrow").and_then(Json::as_bool) == Some(true);
                self.op(if arrow {
                    Operator::Arrow
                } else {
                    Operator::Dot
                });
                let off = e
                    .get("offset")
                    .and_then(Json::as_u64)
                    .and_then(|o| u32::try_from(o).ok());
                let tid = e
                    .get("type_id")
                    .and_then(Json::as_u64)
                    .and_then(|o| u32::try_from(o).ok());
                let t = match (off, e.get("name").and_then(Json::as_str)) {
                    (Some(offset), _) => Token::FieldRef {
                        type_id: tid.unwrap_or(0),
                        offset,
                    },
                    (None, Some(name)) => self.scope.field_token(name),
                    (None, None) => Token::Diag(DiagCode::UnknownIntrinsic),
                };
                self.t(t);
            }
            "cast" => {
                self.p(Punct::LParen);
                if !self.ty(e, "type") {
                    self.unknown();
                }
                self.p(Punct::RParen);
                self.operand(e.get("operand"));
            }
            "ternary" => {
                self.operand(e.get("cond"));
                self.t(SP);
                self.op(Operator::Question);
                self.t(SP);
                self.operand(e.get("then"));
                self.t(SP);
                self.p(Punct::Colon);
                self.t(SP);
                self.operand(e.get("else"));
            }
            "sizeof" => {
                self.kw(Keyword::Sizeof);
                self.p(Punct::LParen);
                if !self.ty(e, "type") {
                    self.unknown();
                }
                self.p(Punct::RParen);
            }
            "code" => {
                let toks = lex_inline(kind_of(e, "text"), self.scope, Mode::Code);
                self.out.extend(toks);
            }
            _ => self.unknown(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lyse_proto::caps::TargetFormatIsa;
    use lyse_proto::id::{FnContentHash, FnHashAlg, Sha256};
    use lyse_proto::token::safe_token_name;
    use lyse_proto::wire::{FnRecord, ImpRecord, StrRecord, SymRecord};

    fn k(x: Keyword) -> Token {
        Token::Keyword(x)
    }
    fn o(x: Operator) -> Token {
        Token::Operator(x)
    }
    fn p(x: Punct) -> Token {
        Token::Punct(x)
    }
    fn num(value: u64, radix: Radix) -> Token {
        Token::Number {
            value,
            width: 32,
            radix,
        }
    }
    fn safe(name: &str) -> Token {
        Token::SafeToken(lookup_safe_token(name).unwrap())
    }
    const IN: Token = Token::Layout(Layout::Indent);
    const DE: Token = Token::Layout(Layout::Dedent);

    fn lex(code: &str) -> Vec<Token> {
        let idx = HandleIndex::new();
        let mut scope = Scope::new(&idx, 0x401000);
        translate_c_pseudocode_redacted(code, &mut scope)
    }

    fn sample_facts() -> T0T1Facts {
        let fh = FnContentHash {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256::digest(b"fn"),
        };
        T0T1Facts {
            format: TargetFormatIsa::from_u8(1).unwrap(),
            segs: vec![],
            fns: vec![FnRecord {
                entry_va: 0x401200,
                size: 16,
                is_lib: false,
                lib_safe_token: None,
                fn_content_hash: fh,
                block_count: 1,
                sym: None,
                sym_safe_token: None,
                flags: 0,
            }],
            calls: vec![],
            xrefs: vec![],
            strs: vec![StrRecord {
                handle: Handle::from_raw_bytes(
                    HandleKind::Str,
                    HandleLoc::Va(0x402010),
                    b"hello\n",
                ),
                va: Some(0x402010),
                file_off: 0x2010,
                len: 6,
            }],
            imps: vec![
                ImpRecord {
                    handle: Handle::from_raw_bytes(
                        HandleKind::Sym,
                        HandleLoc::Va(0x403000),
                        b"custom_import",
                    ),
                    va: 0x403000,
                    safe_token: None,
                    stub_va: Some(0x401f00),
                    file_off: 0x3000,
                    byte_len: 13,
                },
                ImpRecord {
                    handle: Handle::from_raw_bytes(
                        HandleKind::Sym,
                        HandleLoc::Va(0x403008),
                        b"puts",
                    ),
                    va: 0x403008,
                    safe_token: lookup_safe_token("puts"),
                    stub_va: None,
                    file_off: 0x3010,
                    byte_len: 4,
                },
            ],
            syms: vec![SymRecord {
                handle: Handle::from_raw_bytes(
                    HandleKind::Sym,
                    HandleLoc::Va(0x401200),
                    b"local_helper",
                ),
                va: Some(0x401200),
                file_off: 0x4000,
                byte_len: 12,
                safe_token: None,
            }],
            asm_streams: vec![],
            fn_imms: Vec::new(),
            fn_algos: Vec::new(),
            fn_profiles: Vec::new(),
            fn_bounds: Vec::new(),
        }
    }

    #[test]
    fn lexes_simple_function_with_layout() {
        let toks = lex("int f(int a0)\n{\n    return a0 + 0x10;\n}\n");
        let f = Token::SymRef(Handle::from_raw_bytes(
            HandleKind::Sym,
            HandleLoc::FileOff(0),
            b"f",
        ));
        assert_eq!(
            toks,
            vec![
                k(Keyword::Int),
                SP,
                f,
                p(Punct::LParen),
                k(Keyword::Int),
                SP,
                Token::Local(0),
                p(Punct::RParen),
                NL,
                p(Punct::LBrace),
                NL,
                IN,
                k(Keyword::Return),
                SP,
                Token::Local(0),
                SP,
                o(Operator::Add),
                SP,
                num(0x10, Radix::Hex),
                p(Punct::Semi),
                NL,
                DE,
                p(Punct::RBrace),
                NL,
            ]
        );
    }

    #[test]
    fn drops_comments_and_comment_only_lines() {
        let toks = lex("/* Kuna v1.1013 */\n// header\nx = 1; // trailing\n/* a\nb */\n");
        let x = Token::SymRef(Handle::from_raw_bytes(
            HandleKind::Sym,
            HandleLoc::FileOff(0),
            b"x",
        ));
        assert_eq!(
            toks,
            vec![
                x,
                SP,
                o(Operator::Assign),
                SP,
                num(1, Radix::Dec),
                p(Punct::Semi),
                NL
            ]
        );
    }

    #[test]
    fn unary_and_binary_star_amp() {
        let toks = lex("v1 = *v2 & v3 * &v4;");
        assert_eq!(
            toks,
            vec![
                Token::Local(0),
                SP,
                o(Operator::Assign),
                SP,
                o(Operator::Deref),
                Token::Local(1),
                SP,
                o(Operator::BitAnd),
                SP,
                Token::Local(2),
                SP,
                o(Operator::Mul),
                SP,
                o(Operator::AddrOf),
                Token::Local(3),
                p(Punct::Semi),
                NL,
            ]
        );
    }

    #[test]
    fn labels_gotos_and_case_colons() {
        let toks = lex(
            "label_1:\n  goto label_1;\n  switch (v1) { case 2: break; default: x ? y : z; }\n",
        );
        assert_eq!(toks[0], Token::Label(0));
        assert_eq!(toks[1], p(Punct::Colon));
        let goto_pos = toks.iter().position(|t| *t == k(Keyword::Goto)).unwrap();
        assert_eq!(toks[goto_pos + 2], Token::Label(0));
        // `x ? y : z` stays an expression: no labels for y or z.
        assert_eq!(
            toks.iter().filter(|t| matches!(t, Token::Label(_))).count(),
            2
        );
    }

    #[test]
    fn engine_address_names() {
        let toks =
            lex("sub_401230(DAT_00404010, &s_hello_00402000, PTR_foo_00405000); FUN_00401000();");
        assert!(toks.contains(&Token::FnRef(0x401230)));
        assert!(toks.contains(&Token::DataRef(0x404010)));
        assert!(toks.contains(&Token::DataRef(0x402000)));
        assert!(toks.contains(&Token::DataRef(0x405000)));
        // FUN_00401000 is the function itself.
        assert!(toks.contains(&Token::FnRef(0x401000)));
    }

    #[test]
    fn safe_tokens_and_handles() {
        let toks = lex("printf(\"%d\\n\", v1); mystery_fn(v1);");
        assert_eq!(toks[0], safe("printf"));
        let s = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(0), b"%d\n");
        assert!(toks.contains(&Token::StrRef(s)));
        let m = Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::FileOff(0), b"mystery_fn");
        assert!(toks.contains(&Token::SymRef(m)));
    }

    #[test]
    fn numbers_and_chars() {
        let toks = lex("a = 0x1fUL + 017 + 0b101 + 4294967296 + 'A' + '\\n' + 1.5f;");
        let nums: Vec<Token> = toks
            .iter()
            .copied()
            .filter(|t| matches!(t, Token::Number { .. } | Token::Diag(_)))
            .collect();
        assert_eq!(
            nums,
            vec![
                Token::Number {
                    value: 0x1f,
                    width: 64,
                    radix: Radix::Hex
                },
                Token::Number {
                    value: 0o17,
                    width: 32,
                    radix: Radix::Oct
                },
                Token::Number {
                    value: 5,
                    width: 32,
                    radix: Radix::Bin
                },
                Token::Number {
                    value: 1 << 32,
                    width: 64,
                    radix: Radix::Dec
                },
                Token::Number {
                    value: 65,
                    width: 8,
                    radix: Radix::Dec
                },
                Token::Number {
                    value: 10,
                    width: 8,
                    radix: Radix::Dec
                },
                Token::Diag(DiagCode::FloatingPointOmitted),
            ]
        );
    }

    #[test]
    fn type_aliases_and_fields() {
        let toks = lex("uint v1; v2->field_0x18 = v3.name;");
        assert_eq!(&toks[..4], &[k(Keyword::Unsigned), SP, k(Keyword::Int), SP]);
        assert!(toks.contains(&Token::FieldRef {
            type_id: 0,
            offset: 0x18
        }));
        let name = Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::FileOff(0), b"name");
        assert!(toks.contains(&Token::SymRef(name)));
    }

    #[test]
    fn unknown_bytes_and_non_ascii_never_pass() {
        let toks = lex("x @ ` \\ y; caf\u{e9}_\u{1F600}();");
        for t in &toks {
            assert!(t.validate().is_ok());
        }
        // The non-ASCII identifier is one handle.
        let h = Handle::from_raw_bytes(
            HandleKind::Sym,
            HandleLoc::FileOff(0),
            "caf\u{e9}_\u{1F600}".as_bytes(),
        );
        assert!(toks.contains(&Token::SymRef(h)));
    }

    #[test]
    fn facts_index_resolves_strings_and_imports() {
        let facts = sample_facts();
        let idx = HandleIndex::from_facts(&facts);
        let mut scope = Scope::new(&idx, 0x401000);
        let toks = translate_c_pseudocode_redacted(
            "custom_import(\"hello\\n\"); puts(s_hi_00402010); sub_00403000(); sub_00403008();",
            &mut scope,
        );
        let imp = facts.imps[0].handle;
        assert_eq!(toks[0], Token::SymRef(imp));
        assert!(toks.contains(&Token::StrRef(facts.strs[0].handle)));
        assert_eq!(
            toks.iter()
                .filter(|t| **t == Token::StrRef(facts.strs[0].handle))
                .count(),
            2
        );
        assert!(toks.contains(&Token::SymRef(imp)));
        assert_eq!(toks.iter().filter(|t| **t == safe("puts")).count(), 2);
        assert_eq!(idx.data_token(0x401200), Token::FnRef(0x401200));
    }

    #[test]
    fn handle_facts_index_matches_the_full_facts_index() {
        let facts = sample_facts();
        let slice = lyse_proto::id::SliceSha256::digest(b"slice");
        let full = HandleIndex::from_facts(&facts);
        let compact = HandleIndex::from_handle_facts(&HandleFacts::from_t0t1(slice, &facts));
        let probes = |idx: &HandleIndex| {
            vec![
                idx.fn_token(0x401200),
                idx.fn_token(0x401f00),
                idx.fn_token(0x403000),
                idx.data_token(0x401200),
                idx.data_token(0x402010),
                idx.str_token(b"hello\n", Some(0x402010)),
                idx.str_token(b"hello\n", None),
                idx.sym_token("custom_import", None),
                idx.sym_token("local_helper", None),
                idx.sym_token("puts", None),
                idx.sym_token("other", Some(0x1234)),
            ]
        };
        assert_eq!(probes(&compact), probes(&full));
        assert_eq!(compact.fn_token(0x401200), Token::FnRef(0x401200));
        assert_eq!(
            compact.sym_token("local_helper", None),
            Token::SymRef(facts.syms[0].handle)
        );
    }

    #[test]
    fn facts_index_resolves_stubs_and_defined_symbols() {
        let facts = sample_facts();
        let idx = HandleIndex::from_facts(&facts);
        // A call to the import's PLT / `__stubs` entry is the import.
        assert_eq!(idx.fn_token(0x401f00), Token::SymRef(facts.imps[0].handle));
        // A defined symbol the engine prints by name is the `sym` row handle.
        assert_eq!(
            idx.sym_token("local_helper", None),
            Token::SymRef(facts.syms[0].handle)
        );
        // An allowlisted name still wins, and an unknown name stays `fo:0x0`.
        assert_eq!(idx.sym_token("puts", None), safe("puts"));
        assert_eq!(
            idx.sym_token("other", None),
            Token::SymRef(Handle::from_raw_bytes(
                HandleKind::Sym,
                HandleLoc::FileOff(0),
                b"other"
            ))
        );
    }

    #[test]
    fn record_parts_split_diags_and_find_record_is_exact() {
        let doc = json::parse(
            br#"{"error": "decompilation failed for g", "functions": [
              {"address": "0x10", "code": "int f(void) { return 1; }",
               "warnings": [{"kind": "jumptable"}, {"kind": "tail-call"}]},
              {"address": "0x20", "code": null, "error": "per-function decompile budget exceeded"}
            ]}"#,
        )
        .unwrap();
        let idx = HandleIndex::new();
        let (toks, diags) = translate_kuna_doc_parts(&doc, 0x10, &idx).unwrap();
        assert_eq!(
            diags,
            vec![DiagCode::UnresolvedJumpTable, DiagCode::TailCallDetected]
        );
        assert!(!toks.iter().any(|t| matches!(t, Token::Diag(_))));
        // The single-function form appends the same diagnostics as lines.
        let mut joined = toks.clone();
        append_diags(&mut joined, &diags);
        assert_eq!(translate_kuna_doc(&doc, 0x10, &idx).unwrap(), joined);
        assert_eq!(
            translate_kuna_doc_parts(&doc, 0x20, &idx).unwrap_err().code,
            ErrorCode::Timeout
        );
        assert!(find_record(&doc, 0x10).is_some());
        assert!(find_record(&doc, 0x30).is_none());
        let resolve_error =
            json::parse(br#"{"error": "no function at 0x30", "functions": []}"#).unwrap();
        assert!(find_record(&resolve_error, 0x10).is_none());
    }

    #[test]
    fn kuna_document_end_to_end() {
        let doc = br#"{
          "binary": "./a.out", "language": "c-language", "count": 1, "error": null,
          "functions": [{
            "name": "check_password", "address": 4198400, "address_hex": "0x401000",
            "object_location": null, "size": 64, "error": null, "unstructured_gotos": 1,
            "code": "/* Kuna */\nint check_password(char *pw)\n{\n  int v1;\n  v1 = strcmp(pw, \"secret\");\n  return v1 == 0;\n}\n",
            "warnings": [{"kind": "jumptable", "message": "whatever", "line": 3, "address": 4198410},
                         {"kind": "mystery", "message": "x", "line": 1, "address": null}],
            "variables": [{"name": "v1", "type": "int", "kind": "register", "arg_index": null},
                          {"name": "pw", "type": "char *", "kind": "arg", "arg_index": 0}]
          }],
          "assertions": []
        }"#;
        let idx = HandleIndex::new();
        let toks = translate_kuna_json(doc, 0x401000, &idx).unwrap();
        assert_eq!(toks[0], k(Keyword::Int));
        assert_eq!(toks[2], Token::FnRef(0x401000));
        // pw is the first parameter: slot 0. v1 is slot 1.
        assert_eq!(
            &toks[4..8],
            &[k(Keyword::Char), SP, o(Operator::Deref), Token::Local(0)]
        );
        assert!(toks.contains(&Token::Local(1)));
        assert!(toks.contains(&safe("strcmp")));
        let secret = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(0), b"secret");
        assert!(toks.contains(&Token::StrRef(secret)));
        let tail = &toks[toks.len() - 4..];
        assert_eq!(
            tail,
            &[
                Token::Diag(DiagCode::UnresolvedJumpTable),
                NL,
                Token::Diag(DiagCode::ObfuscatedControlFlow),
                NL
            ]
        );
    }

    #[test]
    fn record_errors_map_to_codes() {
        let idx = HandleIndex::new();
        let budget = br#"{"functions":[{"address":16,"code":null,"error":"per-function decompile budget exceeded (5 s) in heritage"}]}"#;
        assert_eq!(
            translate_kuna_json(budget, 16, &idx).unwrap_err().code,
            ErrorCode::Timeout
        );
        let failed = br#"{"functions":[{"address":16,"code":null,"error":"bad"}]}"#;
        assert_eq!(
            translate_kuna_json(failed, 16, &idx).unwrap_err().code,
            ErrorCode::WorkerFailed
        );
        let empty = br#"{"functions":[],"error":null}"#;
        assert_eq!(
            translate_kuna_json(empty, 16, &idx).unwrap_err().code,
            ErrorCode::NotFound
        );
        let two = br#"{"functions":[{"address":1,"code":""},{"address":2,"code":""}]}"#;
        assert_eq!(
            translate_kuna_json(two, 3, &idx).unwrap_err().code,
            ErrorCode::NotFound
        );
        assert!(translate_kuna_json(two, 2, &idx).is_ok());
        assert_eq!(
            translate_kuna_json(b"not json", 1, &idx).unwrap_err().code,
            ErrorCode::WorkerFailed
        );
    }

    #[test]
    fn pseudocode_field_and_bare_record() {
        let idx = HandleIndex::new();
        let doc = br#"{"name": "f", "pseudocode": "void f(void) { free(v1); }"}"#;
        let toks = translate_kuna_json(doc, 0x10, &idx).unwrap();
        assert!(toks.contains(&Token::FnRef(0x10)));
        assert!(toks.contains(&safe("free")));
    }

    #[test]
    fn structured_ast_form() {
        let facts = sample_facts();
        let idx = HandleIndex::from_facts(&facts);
        let doc = br#"{"functions": [{"name": "parse", "address": "0x401000", "ast": {
            "signature": {"return_type": "int", "params": [{"name": "buf", "type": "char *"}, {"name": "n", "type": "size_t"}]},
            "locals": [{"name": "i", "type": "int", "init": {"expr": "num", "value": 0}}],
            "body": [
              {"stmt": "comment", "text": "ignored"},
              {"stmt": "for", "init": {"expr": "assign", "lhs": {"expr": "local", "name": "i"}, "rhs": {"expr": "num", "value": 0}},
               "cond": {"expr": "binop", "op": "<", "lhs": {"expr": "local", "name": "i"}, "rhs": {"expr": "local", "name": "n"}},
               "step": {"expr": "unop", "op": "++", "operand": {"expr": "local", "name": "i"}, "postfix": true},
               "body": [
                 {"stmt": "if", "cond": {"expr": "binop", "op": "==", "lhs": {"expr": "index", "base": {"expr": "local", "name": "buf"}, "index": {"expr": "local", "name": "i"}}, "rhs": {"expr": "num", "value": 10}},
                  "then": [{"stmt": "goto", "label": "done"}],
                  "else": [{"stmt": "expr", "expr": {"expr": "call", "callee": {"expr": "fn", "addr": "0x403008"}, "args": [{"expr": "str", "value": "hello\n"}]}}]}
               ]},
              {"stmt": "label", "name": "done"},
              {"stmt": "expr", "expr": {"expr": "call", "callee": {"expr": "sym", "name": "custom_import"}, "args": [
                  {"expr": "field", "base": {"expr": "local", "name": "buf"}, "arrow": true, "offset": 8},
                  {"expr": "data", "addr": 4202512}, {"expr": "num", "value": -1, "radix": "hex"},
                  {"expr": "cast", "type": "struct opaque *", "operand": {"expr": "null"}}]}},
              {"stmt": "diag", "kind": "no-return"},
              {"stmt": "return", "value": {"expr": "local", "name": "i"}}
            ]}}]}"#;
        let toks = translate_kuna_json(doc, 0x401000, &idx).unwrap();
        for t in &toks {
            assert!(t.validate().is_ok());
        }
        assert_eq!(&toks[..3], &[k(Keyword::Int), SP, Token::FnRef(0x401000)]);
        // buf=0, n=1, i=2
        assert!(toks.contains(&Token::Local(2)));
        assert_eq!(toks.iter().filter(|t| **t == Token::Label(0)).count(), 2);
        assert!(toks.contains(&safe("puts")));
        assert_eq!(
            toks.iter()
                .filter(|t| **t == Token::StrRef(facts.strs[0].handle))
                .count(),
            2
        );
        assert!(toks.contains(&Token::SymRef(facts.imps[0].handle)));
        assert!(toks.contains(&Token::FieldRef {
            type_id: 0,
            offset: 8
        }));
        assert!(toks.contains(&Token::Diag(DiagCode::NonReturningCall)));
        let opaque = Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::FileOff(0), b"opaque");
        assert!(toks.contains(&Token::SymRef(opaque)));
        let opens = toks.iter().filter(|t| **t == IN).count();
        let closes = toks.iter().filter(|t| **t == DE).count();
        assert_eq!(opens, closes);
    }

    #[test]
    fn safe_token_indexes_are_host_table_entries() {
        for name in ["malloc", "objc_msgSend", "sleep"] {
            let Token::SafeToken(i) = safe(name) else {
                unreachable!()
            };
            assert_eq!(safe_token_name(i), Some(name));
        }
    }

    /// The type and intrinsic words of a token stream, spelled: keywords and safe tokens.
    fn words(toks: &[Token]) -> Vec<&'static str> {
        toks.iter()
            .filter_map(|t| match *t {
                Token::Keyword(k) => Some(k.as_str()),
                Token::SafeToken(i) => safe_token_name(i),
                _ => None,
            })
            .collect()
    }

    fn assert_no_double_sign(toks: &[Token]) {
        let content: Vec<&Token> = toks
            .iter()
            .filter(|t| !matches!(t, Token::Layout(_)))
            .collect();
        for pair in content.windows(2) {
            let sign = |t: &Token| matches!(t, Token::Keyword(Keyword::Signed | Keyword::Unsigned));
            assert!(!(sign(pair[0]) && sign(pair[1])), "doubled sign: {toks:?}");
        }
    }

    #[test]
    fn int128_and_sign_qualified_types_never_double_the_sign() {
        let cases: &[(&str, &[&str])] = &[
            ("unsigned __int128", &["unsigned", "__int128"]),
            ("signed __int128", &["signed", "__int128"]),
            ("__int128", &["__int128"]),
            ("int128_t", &["__int128"]),
            ("uint128_t", &["unsigned", "__int128"]),
            ("__uint128_t", &["unsigned", "__int128"]),
            ("undefined16", &["unsigned", "__int128"]),
            ("unsigned uint128_t", &["unsigned", "__int128"]),
            ("signed uchar", &["signed", "char"]),
            ("unsigned int", &["unsigned", "int"]),
            ("unsigned long", &["unsigned", "long"]),
            ("unsigned long long", &["unsigned", "long", "long"]),
            ("ulonglong", &["unsigned", "long", "long"]),
            ("uint", &["unsigned", "int"]),
        ];
        for (ty, expect) in cases {
            let code = lex(&format!("{ty} *v1;"));
            assert_eq!(words(&code), *expect, "code: {ty}");
            assert_no_double_sign(&code);
            // A pointer declarator after a type word is a `*`, never a multiplication.
            assert!(code.contains(&o(Operator::Deref)), "code: {ty}: {code:?}");

            let idx = HandleIndex::new();
            let mut scope = Scope::new(&idx, 0x401000);
            let ty_toks = lex_inline(&format!("{ty} *"), &mut scope, Mode::Type);
            assert_eq!(words(&ty_toks), *expect, "type: {ty}");
            assert_no_double_sign(&ty_toks);
            assert!(!ty_toks.iter().any(|t| matches!(t, Token::SymRef(_))));
        }
    }

    #[test]
    fn int128_casts_and_ghidra_intrinsics_lex_as_safe_tokens() {
        // The shapes `mirror-simd-mix` decompiles to: 128-bit loads split with SUB16x.
        let toks = lex(concat!(
            "v2 = *(unsigned __int128 *)v1;\n",
            "v3 = SUB164(*(unsigned __int128 *)v1, 4);\n",
            "v4 = SUB168(*(unsigned __int128 *)v1, 8);\n",
            "v5 = CONCAT44(v3, v4);\n",
            "v6 = ZEXT48(v3) + SEXT48(v4);\n",
            "v7 = CARRY4(v3, v4) + SCARRY4(v3, v4) + SBORROW4(v3, v4);\n",
        ));
        assert!(
            !toks
                .iter()
                .any(|t| matches!(t, Token::SymRef(_) | Token::Diag(_))),
            "{toks:?}"
        );
        assert_no_double_sign(&toks);
        let w = words(&toks);
        for name in [
            "SUB164", "SUB168", "CONCAT44", "ZEXT48", "SEXT48", "CARRY4", "SCARRY4", "SBORROW4",
        ] {
            assert!(toks.contains(&safe(name)), "{name} is not a safe token");
        }
        assert_eq!(w.iter().filter(|&&x| x == "__int128").count(), 3, "{w:?}");
        // `v2 = *(unsigned __int128 *)v1`: a dereference of a pointer cast, both `*` unary.
        let first_local = toks
            .iter()
            .position(|t| matches!(t, Token::Local(_)))
            .unwrap();
        let start = &toks[first_local + 4..];
        assert_eq!(
            &start[..8],
            &[
                o(Operator::Deref),
                p(Punct::LParen),
                k(Keyword::Unsigned),
                SP,
                safe("__int128"),
                SP,
                o(Operator::Deref),
                p(Punct::RParen),
            ]
        );
    }
}
