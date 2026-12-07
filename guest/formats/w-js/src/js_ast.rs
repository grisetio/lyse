#![forbid(unsafe_code)]

//! Static JS/TS lexer and shallow syntax summary, emitted as closed tokens.
//!
//! This module never evaluates target code. It splits source text into
//! lexemes, then maps them onto the `lyse-proto` Token IR:
//!
//! - identifiers and private names become `SymRef(sym@ro:<off>#<hash>)`;
//! - string, template, and regex literals become `StrRef(str@ro:<off>#...)`;
//! - comments and hashbangs are dropped (INV-RED-2);
//! - keywords map to `Keyword`, to an allowlisted `SafeToken`, or else to a
//!   `SymRef` handle, and their exact counts go to the closed [`JsKeyword`]
//!   histogram;
//! - operators and punctuation map to the closest `Operator` or `Punct`; the
//!   exact JS operator is kept in the closed [`JsOp`] histogram.
//!
//! The lexer handles template nesting, the regex-or-divide ambiguity, numeric
//! separators, BigInt suffixes, and `sourceMappingURL` comments. Malformed
//! input never fails: an unterminated literal ends at end of input and bumps a
//! diagnostic counter.

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::token::{
    DiagCode, Keyword, Layout, Operator, Punct, Radix, Token, lookup_safe_token,
};

use crate::out::JsonOut;

/// Maximum source size the lexer accepts.
pub const MAX_SOURCE: usize = 64 << 20;
/// Maximum number of tokens kept in a token stream.
pub const MAX_TOKENS: usize = 4_000_000;

macro_rules! closed_enum {
    ($(#[$m:meta])* $name:ident { $($var:ident => $text:literal),* $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name { $($var),* }
        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$var),*];
            pub const fn as_str(self) -> &'static str {
                match self { $($name::$var => $text),* }
            }
            pub fn from_bytes(b: &[u8]) -> Option<Self> {
                match b { $(x if x == $text.as_bytes() => Some($name::$var),)* _ => None }
            }
            pub const fn index(self) -> usize { self as usize }
        }
    };
}

closed_enum!(
    /// Reserved words and contextual keywords of JS and TS.
    JsKeyword {
        Await => "await", Break => "break", Case => "case", Catch => "catch", Class => "class",
        Const => "const", Continue => "continue", Debugger => "debugger", Default => "default",
        Delete => "delete", Do => "do", Else => "else", Enum => "enum", Export => "export",
        Extends => "extends", False => "false", Finally => "finally", For => "for",
        Function => "function", If => "if", Import => "import", In => "in",
        Instanceof => "instanceof", New => "new", Null => "null", Return => "return",
        Super => "super", Switch => "switch", This => "this", Throw => "throw", True => "true",
        Try => "try", Typeof => "typeof", Var => "var", Void => "void", While => "while",
        With => "with", Yield => "yield", Let => "let", Static => "static", Async => "async",
        Of => "of", Get => "get", Set => "set", Interface => "interface", Type => "type",
        Implements => "implements", Namespace => "namespace", Declare => "declare",
        Abstract => "abstract", Readonly => "readonly", As => "as", Satisfies => "satisfies",
        Keyof => "keyof", Private => "private", Protected => "protected", Public => "public",
        Undefined => "undefined",
    }
);

closed_enum!(
    /// Every JS operator and punctuator.
    JsOp {
        Shr3Assign => ">>>=", Ellipsis => "...", StrictEq => "===", StrictNe => "!==",
        PowAssign => "**=", ShlAssign => "<<=", ShrAssign => ">>=", Shr3 => ">>>",
        AndAssign => "&&=", OrAssign => "||=", NullishAssign => "??=",
        Arrow => "=>", Eq => "==", Ne => "!=", Le => "<=", Ge => ">=", AddAssign => "+=",
        SubAssign => "-=", MulAssign => "*=", DivAssign => "/=", ModAssign => "%=",
        BitAndAssign => "&=", BitOrAssign => "|=", BitXorAssign => "^=", Inc => "++",
        Dec => "--", Shl => "<<", Shr => ">>", LogAnd => "&&", LogOr => "||", Pow => "**",
        Nullish => "??", OptChain => "?.",
        Assign => "=", Add => "+", Sub => "-", Mul => "*", Div => "/", Mod => "%",
        BitAnd => "&", BitOr => "|", BitXor => "^", BitNot => "~", Not => "!", Lt => "<",
        Gt => ">", Question => "?", Dot => ".", Colon => ":", Semi => ";", Comma => ",",
        LParen => "(", RParen => ")", LBracket => "[", RBracket => "]", LBrace => "{",
        RBrace => "}", At => "@", Hash => "#",
    }
);

/// Lexeme kinds. Spans are byte offsets into the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lex {
    Ident,
    PrivateName,
    Keyword(JsKeyword),
    Str,
    /// One chunk of a template literal (between backtick, `${`, and `}`).
    Template,
    Regex,
    Number {
        value: Option<u64>,
        radix: Radix,
        bigint: bool,
    },
    Op(JsOp),
    Newline,
    Comment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lexeme {
    pub kind: Lex,
    pub start: u32,
    pub end: u32,
}

/// Lexer diagnostics, all numeric.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LexDiag {
    pub unterminated_string: u32,
    pub unterminated_template: u32,
    pub unterminated_regex: u32,
    pub unterminated_comment: u32,
    pub stray_bytes: u32,
    pub unbalanced_braces: u32,
    pub truncated: bool,
}

fn is_id_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'$' || c == b'_' || c >= 0x80 || c == b'\\'
}

fn is_id_part(c: u8) -> bool {
    is_id_start(c) || c.is_ascii_digit()
}

/// Tokenize `src` into lexemes.
pub fn lex(src: &[u8]) -> (Vec<Lexeme>, LexDiag) {
    let src = &src[..src.len().min(MAX_SOURCE)];
    let mut l = Lexer {
        src,
        pos: 0,
        out: Vec::new(),
        diag: LexDiag::default(),
        braces: Vec::new(),
    };
    l.run();
    (l.out, l.diag)
}

struct Lexer<'a> {
    src: &'a [u8],
    pos: usize,
    out: Vec<Lexeme>,
    diag: LexDiag,
    /// Open braces; `true` marks a template substitution `${`.
    braces: Vec<bool>,
}

impl Lexer<'_> {
    fn at(&self, off: usize) -> Option<u8> {
        self.src.get(self.pos + off).copied()
    }

    fn push(&mut self, kind: Lex, start: usize) {
        if self.out.len() >= MAX_TOKENS {
            self.diag.truncated = true;
            return;
        }
        self.out.push(Lexeme {
            kind,
            start: start as u32,
            end: self.pos as u32,
        });
    }

    /// Whether a `/` here starts a regex rather than a division.
    fn regex_allowed(&self) -> bool {
        let prev = self
            .out
            .iter()
            .rev()
            .find(|l| !matches!(l.kind, Lex::Newline | Lex::Comment));
        match prev.map(|l| l.kind) {
            None => true,
            Some(
                Lex::Ident
                | Lex::PrivateName
                | Lex::Str
                | Lex::Template
                | Lex::Regex
                | Lex::Number { .. },
            ) => false,
            Some(Lex::Op(op)) => {
                !matches!(op, JsOp::RParen | JsOp::RBracket | JsOp::Inc | JsOp::Dec)
            }
            Some(Lex::Keyword(k)) => !matches!(
                k,
                JsKeyword::This
                    | JsKeyword::Super
                    | JsKeyword::True
                    | JsKeyword::False
                    | JsKeyword::Null
                    | JsKeyword::Undefined
            ),
            Some(Lex::Newline | Lex::Comment) => true,
        }
    }

    fn run(&mut self) {
        if self.src.starts_with(b"#!") {
            let start = self.pos;
            while self.at(0).is_some_and(|c| c != b'\n') {
                self.pos += 1;
            }
            self.push(Lex::Comment, start);
        }
        while let Some(c) = self.at(0) {
            if self.diag.truncated {
                return;
            }
            let start = self.pos;
            match c {
                b'\n' => {
                    self.pos += 1;
                    if !matches!(self.out.last().map(|l| l.kind), Some(Lex::Newline)) {
                        self.push(Lex::Newline, start);
                    }
                }
                b' ' | b'\t' | b'\r' | 0x0b | 0x0c => self.pos += 1,
                b'/' if self.at(1) == Some(b'/') => {
                    while self.at(0).is_some_and(|c| c != b'\n') {
                        self.pos += 1;
                    }
                    self.push(Lex::Comment, start);
                }
                b'/' if self.at(1) == Some(b'*') => {
                    self.pos += 2;
                    loop {
                        match self.at(0) {
                            None => {
                                self.diag.unterminated_comment += 1;
                                break;
                            }
                            Some(b'*') if self.at(1) == Some(b'/') => {
                                self.pos += 2;
                                break;
                            }
                            Some(_) => self.pos += 1,
                        }
                    }
                    self.push(Lex::Comment, start);
                }
                b'/' if self.regex_allowed() => self.regex(start),
                b'"' | b'\'' => self.string(c, start),
                b'`' => {
                    self.pos += 1;
                    self.template(start);
                }
                b'}' if self.braces.last() == Some(&true) => {
                    self.braces.pop();
                    self.pos += 1;
                    self.template(start);
                }
                b'0'..=b'9' => self.number(start),
                b'.' if self.at(1).is_some_and(|d| d.is_ascii_digit()) => self.number(start),
                b'#' if self.at(1).is_some_and(is_id_start) => {
                    self.pos += 1;
                    self.ident_tail();
                    self.push(Lex::PrivateName, start);
                }
                c if is_id_start(c) => {
                    self.ident_tail();
                    let text = &self.src[start..self.pos];
                    let kind = JsKeyword::from_bytes(text).map_or(Lex::Ident, Lex::Keyword);
                    self.push(kind, start);
                }
                _ => self.punct(start),
            }
        }
        self.diag.unbalanced_braces += self.braces.len() as u32;
    }

    fn ident_tail(&mut self) {
        while let Some(c) = self.at(0) {
            if c == b'\\' {
                // `\uXXXX` or `\u{...}` escape inside an identifier.
                self.pos += 1;
                if self.at(0) == Some(b'u') {
                    self.pos += 1;
                }
            } else if is_id_part(c) {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn string(&mut self, quote: u8, start: usize) {
        self.pos += 1;
        loop {
            match self.at(0) {
                None | Some(b'\n') => {
                    self.diag.unterminated_string += 1;
                    break;
                }
                Some(b'\\') => self.pos += 2,
                Some(c) if c == quote => {
                    self.pos += 1;
                    break;
                }
                Some(_) => self.pos += 1,
            }
        }
        self.pos = self.pos.min(self.src.len());
        self.push(Lex::Str, start);
    }

    /// Scan a template chunk after a backtick or a closing substitution brace.
    fn template(&mut self, start: usize) {
        loop {
            match self.at(0) {
                None => {
                    self.diag.unterminated_template += 1;
                    break;
                }
                Some(b'\\') => self.pos += 2,
                Some(b'`') => {
                    self.pos += 1;
                    break;
                }
                Some(b'$') if self.at(1) == Some(b'{') => {
                    self.pos += 2;
                    self.braces.push(true);
                    break;
                }
                Some(_) => self.pos += 1,
            }
        }
        self.pos = self.pos.min(self.src.len());
        self.push(Lex::Template, start);
    }

    fn regex(&mut self, start: usize) {
        self.pos += 1;
        let mut class = false;
        loop {
            match self.at(0) {
                None | Some(b'\n') => {
                    self.diag.unterminated_regex += 1;
                    break;
                }
                Some(b'\\') => self.pos += 2,
                Some(b'[') => {
                    class = true;
                    self.pos += 1;
                }
                Some(b']') => {
                    class = false;
                    self.pos += 1;
                }
                Some(b'/') if !class => {
                    self.pos += 1;
                    while self.at(0).is_some_and(|c| c.is_ascii_alphabetic()) {
                        self.pos += 1;
                    }
                    break;
                }
                Some(_) => self.pos += 1,
            }
        }
        self.pos = self.pos.min(self.src.len());
        self.push(Lex::Regex, start);
    }

    fn number(&mut self, start: usize) {
        let (radix, base, skip) = match (self.at(0), self.at(1).map(|c| c.to_ascii_lowercase())) {
            (Some(b'0'), Some(b'x')) => (Radix::Hex, 16, 2),
            (Some(b'0'), Some(b'o')) => (Radix::Oct, 8, 2),
            (Some(b'0'), Some(b'b')) => (Radix::Bin, 2, 2),
            _ => (Radix::Dec, 10, 0),
        };
        self.pos += skip;
        let mut value: Option<u64> = Some(0);
        let mut integral = true;
        while let Some(c) = self.at(0) {
            if c == b'_' {
                self.pos += 1;
                continue;
            }
            if let Some(d) = (c as char).to_digit(base) {
                value = value
                    .and_then(|v| v.checked_mul(u64::from(base)))
                    .and_then(|v| v.checked_add(u64::from(d)));
                self.pos += 1;
            } else if base == 10 && (c == b'.' || c == b'e' || c == b'E') {
                integral = false;
                self.pos += 1;
                if matches!(c, b'e' | b'E') && matches!(self.at(0), Some(b'+' | b'-')) {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
        let bigint = self.at(0) == Some(b'n');
        if bigint {
            self.pos += 1;
        }
        // An identifier glued to a number (`3in`) is a syntax error; consume it.
        while self.at(0).is_some_and(is_id_part) {
            self.pos += 1;
            self.diag.stray_bytes += 1;
        }
        let value = if integral { value } else { None };
        self.push(
            Lex::Number {
                value,
                radix,
                bigint,
            },
            start,
        );
    }

    fn punct(&mut self, start: usize) {
        for len in [4usize, 3, 2, 1] {
            let Some(text) = self.src.get(self.pos..self.pos + len) else {
                continue;
            };
            if let Some(op) = JsOp::from_bytes(text) {
                // `?.5` is a conditional followed by a number, not optional chaining.
                if op == JsOp::OptChain && self.at(2).is_some_and(|d| d.is_ascii_digit()) {
                    continue;
                }
                self.pos += len;
                match op {
                    JsOp::LBrace => self.braces.push(false),
                    JsOp::RBrace if self.braces.pop().is_none() => {
                        self.diag.unbalanced_braces += 1;
                    }
                    _ => {}
                }
                self.push(Lex::Op(op), start);
                return;
            }
        }
        // Unknown byte (for example a stray backslash or control byte).
        self.pos += 1;
        self.diag.stray_bytes += 1;
    }
}

/// Map a JS operator to the closest closed Token IR element. Decorator `@`
/// has no Token IR element and is kept only in the histogram.
fn map_op(op: JsOp) -> Option<Token> {
    use Operator as O;
    use Punct as P;
    Some(match op {
        JsOp::Shr3Assign | JsOp::ShrAssign => Token::Operator(O::ShrAssign),
        JsOp::Ellipsis => Token::Punct(P::Ellipsis),
        JsOp::StrictEq | JsOp::Eq => Token::Operator(O::Eq),
        JsOp::StrictNe | JsOp::Ne => Token::Operator(O::Ne),
        JsOp::PowAssign | JsOp::MulAssign => Token::Operator(O::MulAssign),
        JsOp::ShlAssign => Token::Operator(O::ShlAssign),
        JsOp::Shr3 | JsOp::Shr => Token::Operator(O::Shr),
        JsOp::AndAssign => Token::Operator(O::BitAndAssign),
        JsOp::OrAssign | JsOp::NullishAssign => Token::Operator(O::BitOrAssign),
        JsOp::Arrow => Token::Operator(O::Arrow),
        JsOp::Le => Token::Operator(O::Le),
        JsOp::Ge => Token::Operator(O::Ge),
        JsOp::AddAssign => Token::Operator(O::AddAssign),
        JsOp::SubAssign => Token::Operator(O::SubAssign),
        JsOp::DivAssign => Token::Operator(O::DivAssign),
        JsOp::ModAssign => Token::Operator(O::ModAssign),
        JsOp::BitAndAssign => Token::Operator(O::BitAndAssign),
        JsOp::BitOrAssign => Token::Operator(O::BitOrAssign),
        JsOp::BitXorAssign => Token::Operator(O::BitXorAssign),
        JsOp::Inc => Token::Operator(O::Inc),
        JsOp::Dec => Token::Operator(O::Dec),
        JsOp::Shl => Token::Operator(O::Shl),
        JsOp::LogAnd => Token::Operator(O::LogAnd),
        JsOp::LogOr | JsOp::Nullish => Token::Operator(O::LogOr),
        JsOp::Pow | JsOp::Mul => Token::Operator(O::Mul),
        JsOp::OptChain | JsOp::Dot => Token::Operator(O::Dot),
        JsOp::Assign => Token::Operator(O::Assign),
        JsOp::Add => Token::Operator(O::Add),
        JsOp::Sub => Token::Operator(O::Sub),
        JsOp::Div => Token::Operator(O::Div),
        JsOp::Mod => Token::Operator(O::Mod),
        JsOp::BitAnd => Token::Operator(O::BitAnd),
        JsOp::BitOr => Token::Operator(O::BitOr),
        JsOp::BitXor => Token::Operator(O::BitXor),
        JsOp::BitNot => Token::Operator(O::BitNot),
        JsOp::Not => Token::Operator(O::LogNot),
        JsOp::Lt => Token::Operator(O::Lt),
        JsOp::Gt => Token::Operator(O::Gt),
        JsOp::Question => Token::Operator(O::Question),
        JsOp::Colon => Token::Punct(P::Colon),
        JsOp::Semi => Token::Punct(P::Semi),
        JsOp::Comma => Token::Punct(P::Comma),
        JsOp::LParen => Token::Punct(P::LParen),
        JsOp::RParen => Token::Punct(P::RParen),
        JsOp::LBracket => Token::Punct(P::LBracket),
        JsOp::RBracket => Token::Punct(P::RBracket),
        JsOp::LBrace => Token::Punct(P::LBrace),
        JsOp::RBrace => Token::Punct(P::RBrace),
        JsOp::Hash => Token::Punct(P::Hash),
        JsOp::At => return None,
    })
}

fn map_keyword(k: JsKeyword) -> Option<Token> {
    let kw = match k {
        JsKeyword::If => Keyword::If,
        JsKeyword::Else => Keyword::Else,
        JsKeyword::While => Keyword::While,
        JsKeyword::For => Keyword::For,
        JsKeyword::Do => Keyword::Do,
        JsKeyword::Switch => Keyword::Switch,
        JsKeyword::Case => Keyword::Case,
        JsKeyword::Default => Keyword::Default,
        JsKeyword::Break => Keyword::Break,
        JsKeyword::Continue => Keyword::Continue,
        JsKeyword::Return => Keyword::Return,
        JsKeyword::Const => Keyword::Const,
        JsKeyword::Static => Keyword::Static,
        JsKeyword::Enum => Keyword::Enum,
        JsKeyword::Void => Keyword::Void,
        JsKeyword::True => Keyword::True,
        JsKeyword::False => Keyword::False,
        JsKeyword::Null => Keyword::Null,
        _ => return lookup_safe_token(k.as_str()).map(Token::SafeToken),
    };
    Some(Token::Keyword(kw))
}

/// Map lexemes to the closed Token IR. `base` is added to every `ro:` offset,
/// so tokens of an embedded script point into the enclosing file.
pub fn to_tokens(src: &[u8], lexemes: &[Lexeme], base: u64) -> Vec<Token> {
    let handle = |kind, l: &Lexeme| {
        Handle::from_raw_bytes(
            kind,
            HandleLoc::RoData(base + u64::from(l.start)),
            &src[l.start as usize..l.end as usize],
        )
    };
    let mut out = Vec::with_capacity(lexemes.len());
    for l in lexemes {
        let t = match l.kind {
            Lex::Comment => continue,
            Lex::Newline => Token::Layout(Layout::Newline),
            Lex::Ident | Lex::PrivateName => Token::SymRef(handle(HandleKind::Sym, l)),
            Lex::Str | Lex::Template | Lex::Regex => Token::StrRef(handle(HandleKind::Str, l)),
            Lex::Keyword(k) => {
                map_keyword(k).unwrap_or_else(|| Token::SymRef(handle(HandleKind::Sym, l)))
            }
            Lex::Number {
                value: Some(v),
                radix,
                ..
            } => Token::Number {
                value: v,
                width: 64,
                radix,
            },
            Lex::Number { value: None, .. } => Token::Diag(DiagCode::FloatingPointOmitted),
            Lex::Op(op) => match map_op(op) {
                Some(t) => t,
                None => continue,
            },
        };
        out.push(t);
    }
    out
}

/// Shallow syntax summary. Every field is a count or a flag.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    pub bytes: u64,
    pub lines: u64,
    pub tokens: u64,
    pub identifiers: u64,
    pub unique_identifiers: u64,
    pub private_names: u64,
    pub strings: u64,
    pub templates: u64,
    pub regexes: u64,
    pub numbers: u64,
    pub comments: u64,
    pub functions: u64,
    pub arrows: u64,
    pub classes: u64,
    pub static_imports: u64,
    pub dynamic_imports: u64,
    pub exports: u64,
    pub require_calls: u64,
    pub eval_sites: u64,
    pub function_constructor_sites: u64,
    pub with_statements: u64,
    pub max_brace_depth: u64,
    pub max_paren_depth: u64,
    pub typescript_syntax: bool,
    pub source_mapping_urls: u64,
    pub inline_source_maps: u64,
    pub keywords: Vec<(JsKeyword, u64)>,
    pub ops: Vec<(JsOp, u64)>,
    pub diag: LexDiag,
}

/// Locations of `sourceMappingURL` comments: `(payload offset, payload len, inline base64)`.
pub fn source_mapping_urls(src: &[u8], lexemes: &[Lexeme]) -> Vec<(usize, usize, bool)> {
    let mut out = Vec::new();
    for l in lexemes.iter().filter(|l| l.kind == Lex::Comment) {
        let text = &src[l.start as usize..l.end as usize];
        for pat in [&b"# sourceMappingURL="[..], b"@ sourceMappingURL="] {
            if let Some(p) = text.windows(pat.len()).position(|w| w == pat) {
                let s = p + pat.len();
                let e = text[s..]
                    .iter()
                    .position(|c| c.is_ascii_whitespace() || *c == b'*')
                    .map_or(text.len(), |n| s + n);
                let inline = text[s..e].starts_with(b"data:")
                    && text[s..e].windows(7).any(|w| w == b"base64,");
                out.push((l.start as usize + s, e - s, inline));
                break;
            }
        }
    }
    out
}

pub fn summarize(src: &[u8], lexemes: &[Lexeme], diag: LexDiag) -> Summary {
    let mut s = Summary {
        bytes: src.len() as u64,
        lines: src.iter().filter(|&&c| c == b'\n').count() as u64 + u64::from(!src.is_empty()),
        tokens: lexemes.len() as u64,
        diag,
        ..Summary::default()
    };
    let mut kw = vec![0u64; JsKeyword::ALL.len()];
    let mut ops = vec![0u64; JsOp::ALL.len()];
    let mut seen = std::collections::HashSet::new();
    let (mut brace, mut paren) = (0u64, 0u64);
    let sig: Vec<&Lexeme> = lexemes
        .iter()
        .filter(|l| !matches!(l.kind, Lex::Newline | Lex::Comment))
        .collect();
    let text = |l: &Lexeme| &src[l.start as usize..l.end as usize];
    for (i, l) in sig.iter().enumerate() {
        let next = sig.get(i + 1).map(|n| n.kind);
        let prev = i.checked_sub(1).map(|p| sig[p].kind);
        match l.kind {
            Lex::Ident => {
                s.identifiers += 1;
                seen.insert(lyse_proto::hash::sha256(text(l)));
                let call = next == Some(Lex::Op(JsOp::LParen));
                let member = prev == Some(Lex::Op(JsOp::Dot));
                match text(l) {
                    b"require" if call && !member => s.require_calls += 1,
                    b"eval" if call => s.eval_sites += 1,
                    b"Function" if call || prev == Some(Lex::Keyword(JsKeyword::New)) => {
                        s.function_constructor_sites += 1;
                    }
                    _ => {}
                }
            }
            Lex::PrivateName => s.private_names += 1,
            Lex::Str => s.strings += 1,
            Lex::Template => s.templates += 1,
            Lex::Regex => s.regexes += 1,
            Lex::Number { .. } => s.numbers += 1,
            Lex::Keyword(k) => {
                kw[k.index()] += 1;
                match k {
                    JsKeyword::Function => s.functions += 1,
                    JsKeyword::Class => s.classes += 1,
                    JsKeyword::Export => s.exports += 1,
                    JsKeyword::With if next == Some(Lex::Op(JsOp::LParen)) => {
                        s.with_statements += 1
                    }
                    JsKeyword::Import => match next {
                        Some(Lex::Op(JsOp::LParen)) => s.dynamic_imports += 1,
                        Some(Lex::Op(JsOp::Dot)) => {}
                        _ => s.static_imports += 1,
                    },
                    JsKeyword::Interface
                    | JsKeyword::Namespace
                    | JsKeyword::Declare
                    | JsKeyword::Implements => {
                        s.typescript_syntax = true;
                    }
                    JsKeyword::Type if matches!(next, Some(Lex::Ident)) => {
                        s.typescript_syntax = true
                    }
                    _ => {}
                }
            }
            Lex::Op(op) => {
                ops[op.index()] += 1;
                match op {
                    JsOp::Arrow => s.arrows += 1,
                    JsOp::LBrace => {
                        brace += 1;
                        s.max_brace_depth = s.max_brace_depth.max(brace);
                    }
                    JsOp::RBrace => brace = brace.saturating_sub(1),
                    JsOp::LParen => {
                        paren += 1;
                        s.max_paren_depth = s.max_paren_depth.max(paren);
                    }
                    JsOp::RParen => paren = paren.saturating_sub(1),
                    _ => {}
                }
            }
            Lex::Newline | Lex::Comment => {}
        }
    }
    s.comments = lexemes.iter().filter(|l| l.kind == Lex::Comment).count() as u64;
    let urls = source_mapping_urls(src, lexemes);
    s.source_mapping_urls = urls.len() as u64;
    s.inline_source_maps = urls.iter().filter(|u| u.2).count() as u64;
    s.unique_identifiers = seen.len() as u64;
    s.keywords = JsKeyword::ALL
        .iter()
        .filter(|k| kw[k.index()] > 0)
        .map(|&k| (k, kw[k.index()]))
        .collect();
    s.ops = JsOp::ALL
        .iter()
        .filter(|o| ops[o.index()] > 0)
        .map(|&o| (o, ops[o.index()]))
        .collect();
    s
}

impl Summary {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        for (k, v) in [
            ("bytes", self.bytes),
            ("lines", self.lines),
            ("lexemes", self.tokens),
            ("identifiers", self.identifiers),
            ("unique_identifiers", self.unique_identifiers),
            ("private_names", self.private_names),
            ("strings", self.strings),
            ("templates", self.templates),
            ("regexes", self.regexes),
            ("numbers", self.numbers),
            ("comments_dropped", self.comments),
            ("functions", self.functions),
            ("arrows", self.arrows),
            ("classes", self.classes),
            ("static_imports", self.static_imports),
            ("dynamic_imports", self.dynamic_imports),
            ("exports", self.exports),
            ("require_calls", self.require_calls),
            ("eval_sites", self.eval_sites),
            (
                "function_constructor_sites",
                self.function_constructor_sites,
            ),
            ("with_statements", self.with_statements),
            ("max_brace_depth", self.max_brace_depth),
            ("max_paren_depth", self.max_paren_depth),
            ("source_mapping_urls", self.source_mapping_urls),
            ("inline_source_maps", self.inline_source_maps),
        ] {
            j.field_u64(k, v);
        }
        j.field_bool("typescript_syntax", self.typescript_syntax);
        j.key("keywords");
        j.begin_obj();
        for (k, n) in &self.keywords {
            j.field_u64(k.as_str(), *n);
        }
        j.end_obj();
        j.key("ops");
        j.begin_arr();
        for (o, n) in &self.ops {
            j.begin_arr();
            j.u64(o.index() as u64);
            j.u64(*n);
            j.end_arr();
        }
        j.end_arr();
        let d = &self.diag;
        j.key("diag");
        j.begin_obj();
        j.field_u64("unterminated_string", u64::from(d.unterminated_string));
        j.field_u64("unterminated_template", u64::from(d.unterminated_template));
        j.field_u64("unterminated_regex", u64::from(d.unterminated_regex));
        j.field_u64("unterminated_comment", u64::from(d.unterminated_comment));
        j.field_u64("stray_bytes", u64::from(d.stray_bytes));
        j.field_u64("unbalanced_braces", u64::from(d.unbalanced_braces));
        j.field_bool("truncated", d.truncated);
        j.end_obj();
        j.end_obj();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(src: &str) -> Vec<Lex> {
        lex(src.as_bytes())
            .0
            .into_iter()
            .map(|l| l.kind)
            .filter(|k| !matches!(k, Lex::Newline))
            .collect()
    }

    #[test]
    fn lexes_core_constructs() {
        let k = kinds("const a = 0x1f_ff + 1.5 / b; // c\nlet r = /x[/]y/gi;");
        assert_eq!(k[0], Lex::Keyword(JsKeyword::Const));
        assert_eq!(k[1], Lex::Ident);
        assert_eq!(k[2], Lex::Op(JsOp::Assign));
        assert_eq!(
            k[3],
            Lex::Number {
                value: Some(0x1fff),
                radix: Radix::Hex,
                bigint: false
            }
        );
        assert_eq!(
            k[5],
            Lex::Number {
                value: None,
                radix: Radix::Dec,
                bigint: false
            }
        );
        assert_eq!(k[6], Lex::Op(JsOp::Div));
        assert!(k.contains(&Lex::Comment));
        assert!(k.contains(&Lex::Regex));
    }

    #[test]
    fn nested_templates_and_braces() {
        let src = "x = `a${ {b: `c${d}e`}.b }f`; y = 10n >>>= 2";
        let (lx, d) = lex(src.as_bytes());
        assert_eq!(d, LexDiag::default());
        let t: Vec<_> = lx.iter().filter(|l| l.kind == Lex::Template).collect();
        assert_eq!(t.len(), 4);
        assert!(lx.iter().any(|l| l.kind
            == Lex::Number {
                value: Some(10),
                radix: Radix::Dec,
                bigint: true
            }));
        assert!(lx.iter().any(|l| l.kind == Lex::Op(JsOp::Shr3Assign)));
    }

    #[test]
    fn malformed_input_is_counted_not_fatal() {
        let (_, d) = lex(b"'abc\n`tpl ${ /* x");
        assert_eq!(d.unterminated_string, 1);
        assert_eq!(d.unterminated_comment, 1);
        assert_eq!(d.unbalanced_braces, 1);
    }

    #[test]
    fn tokens_redact_names_and_literals() {
        let src = b"function secretFn(a) { return eval('payload') + this.#qzPrivX; }";
        let (lx, d) = lex(src);
        let toks = to_tokens(src, &lx, 0x100);
        assert!(toks.iter().all(|t| t.validate().is_ok()));
        assert!(toks.contains(&Token::Keyword(Keyword::Return)));
        let sym =
            Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::RoData(0x100 + 9), b"secretFn");
        assert!(toks.contains(&Token::SymRef(sym)));
        let s = summarize(src, &lx, d);
        assert_eq!(s.functions, 1);
        assert_eq!(s.eval_sites, 1);
        assert_eq!(s.private_names, 1);
        let mut j = JsonOut::new();
        s.write_json(&mut j);
        for t in &toks {
            j.token(t);
        }
        let out = j.into_string();
        assert!(!out.contains("secretFn") && !out.contains("payload") && !out.contains("qzPrivX"));
    }

    #[test]
    fn summary_counts_modules_and_ts() {
        let src = b"import x from 'y';\nexport const z = await import('w');\nconst q = require('r');\ninterface I {}\n//# sourceMappingURL=data:application/json;base64,e30=\n";
        let (lx, d) = lex(src);
        let s = summarize(src, &lx, d);
        assert_eq!(
            (
                s.static_imports,
                s.dynamic_imports,
                s.exports,
                s.require_calls
            ),
            (1, 1, 1, 1)
        );
        assert!(s.typescript_syntax);
        assert_eq!((s.source_mapping_urls, s.inline_source_maps), (1, 1));
    }
}
