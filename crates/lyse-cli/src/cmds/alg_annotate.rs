#![forbid(unsafe_code)]

//! Deterministic algebraic annotations for cached C pseudocode (`view --c`, `dossier`).
//!
//! Appends at most one compact trailing `/* ... */` comment to a line, and only when the
//! line contains one of these idioms:
//!
//! - **Negative hex constants** (`x + -0x61c88647`): the two's-complement value that the
//!   machine actually adds (`u32=0x9e3779b9 [tea]`), tagged with a known algorithm
//!   constant when [`algo_for_imm`] recognizes it.
//! - **Modular range checks** (`v30 - 0x41 < 0xffffffffffffffc0ULL`,
//!   `(uint32_t)(x - 1) <= 63`): `-O2` folds `x == 0 || x > 64` into one unsigned compare.
//!   The compare is solved exactly modulo 2^W into the set of `x` values that make it
//!   true (`true: 0, >=65; false: 1..=64 (u64)`).
//!
//! Line count and every original token stay unchanged. Comments only hold numbers derived
//! from the line itself and closed algorithm tags, never other target text.

use std::collections::HashMap;

use crate::cmds::semantics::algo_for_imm;

/// Byte cap of the comment appended to one line, including ` /* ` and ` */`.
const MAX_COMMENT_LEN: usize = 96;
/// Distinct negative-hex annotations per line.
const MAX_NEG_HEX: usize = 2;
/// Range-check annotations per line.
const MAX_RANGE: usize = 2;
/// `x - A <op> B` with small `A`, `B` counts as a range idiom only when `A + B` is at most this.
const SMALL_SUB_MAX: u64 = 1_000_000;
/// Values below this print in decimal, the rest in hex.
const DECIMAL_BELOW: u64 = 0x1_0000;

/// Annotate every line of rendered C `text`; the result has the same lines in the same order.
pub fn annotate_c_lines(text: &str) -> String {
    let vars = collect_var_types(text);
    let mut out = String::with_capacity(text.len() + 64);
    let ends_nl = text.ends_with('\n');
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        out.push_str(line);
        if let Some(comment) = line_comment(line, &vars) {
            out.push_str(&comment);
        }
        if lines.peek().is_some() || ends_nl {
            out.push('\n');
        }
    }
    out
}

/// The ` /* ... */` comment for one line, or `None` when nothing applies.
fn line_comment(line: &str, vars: &HashMap<&str, VarTy>) -> Option<String> {
    let trimmed = line.trim_start();
    if trimmed.starts_with("//") || trimmed.starts_with('#') {
        return None;
    }
    let has_hex_neg = line.contains('-') && (line.contains("0x") || line.contains("0X"));
    let has_cmp = line.as_bytes().iter().any(|&c| c == b'<' || c == b'>');
    if !has_hex_neg && !has_cmp {
        return None;
    }
    let toks = tokenize(line);
    let mut items = neg_hex_items(&toks);
    items.extend(range_items(&toks, vars));
    if items.is_empty() {
        return None;
    }
    let mut body = String::new();
    for item in items {
        let sep = if body.is_empty() { "" } else { " | " };
        if " /* ".len() + body.len() + sep.len() + item.len() + " */".len() <= MAX_COMMENT_LEN {
            body.push_str(sep);
            body.push_str(&item);
        }
    }
    (!body.is_empty()).then(|| format!(" /* {body} */"))
}

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

/// An integer literal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Lit {
    val: u64,
    /// Hex digits as written (`0x` excluded), `None` for decimal.
    hex_digits: Option<usize>,
    /// The suffix has `l`/`L` (`long`, `long long`).
    long: bool,
    /// The suffix has `u`/`U` (`unsigned`).
    unsigned: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok<'a> {
    Ident(&'a str),
    Num(Lit),
    Punct(&'static str),
    /// String or char literal, handle, float, octal, or any other opaque run.
    Other,
}

/// Longest match first.
const PUNCTS: &[&str] = &[
    "<<=", ">>=", "...", "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "+=",
    "-=", "*=", "/=", "%=", "&=", "|=", "^=", "(", ")", "[", "]", "{", "}", "<", ">", "+", "-",
    "*", "/", "%", "&", "|", "^", "!", "~", "?", ":", ";", ",", "=", ".",
];

/// Split one C line into tokens, dropping comments and making string literals opaque.
///
/// Only ASCII ranges are ever sliced, so any UTF-8 input is safe.
fn tokenize(line: &str) -> Vec<Tok<'_>> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'/' && b.get(i + 1) == Some(&b'/') {
            break;
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            match line[i + 2..].find("*/") {
                Some(p) => i += 2 + p + 2,
                None => break,
            }
        } else if c == b'"' || c == b'\'' {
            let mut j = i + 1;
            while j < b.len() && b[j] != c {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            if j >= b.len() {
                break;
            }
            out.push(Tok::Other);
            i = j + 1;
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            if i < b.len() && matches!(b[i], b'@' | b'#' | b'$') {
                // `sym@...`/`str@...#...` handles: one opaque token.
                while i < b.len()
                    && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'_' | b'@' | b'#' | b':'))
                {
                    i += 1;
                }
                out.push(Tok::Other);
            } else {
                out.push(Tok::Ident(&line[start..i]));
            }
        } else if c.is_ascii_digit() {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'.') {
                i += 1;
            }
            out.push(parse_lit(&line[start..i]).map_or(Tok::Other, Tok::Num));
        } else if let Some(p) = PUNCTS
            .iter()
            .copied()
            .find(|p| b[i..].starts_with(p.as_bytes()))
        {
            out.push(Tok::Punct(p));
            i += p.len();
        } else {
            out.push(Tok::Other);
            i += 1;
        }
    }
    out
}

/// Parse a decimal or hex integer literal with an optional `u`/`l` suffix. Octal,
/// floats, and values above `u64::MAX` are not literals here.
fn parse_lit(s: &str) -> Option<Lit> {
    let (digits, radix, hex) = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(rest) => (rest, 16, true),
        None => (s, 10, false),
    };
    let n = digits
        .bytes()
        .take_while(|c| {
            if hex {
                c.is_ascii_hexdigit()
            } else {
                c.is_ascii_digit()
            }
        })
        .count();
    let (num, suffix) = digits.split_at(n);
    if num.is_empty()
        || suffix.len() > 3
        || !suffix
            .bytes()
            .all(|c| matches!(c, b'u' | b'U' | b'l' | b'L'))
        || (!hex && num.len() > 1 && num.starts_with('0'))
    {
        return None;
    }
    Some(Lit {
        val: u64::from_str_radix(num, radix).ok()?,
        hex_digits: hex.then_some(n),
        long: suffix.bytes().any(|c| c == b'l' || c == b'L'),
        unsigned: suffix.bytes().any(|c| c == b'u' || c == b'U'),
    })
}

// ---------------------------------------------------------------------------
// Rule A: negative hex constants
// ---------------------------------------------------------------------------

fn algo_suffix(v: u64) -> String {
    algo_for_imm(v).map_or_else(String::new, |t| format!(" [{}]", t.as_str()))
}

/// `u64=0x...`/`u32=0x...` for each negated hex constant with magnitude `>= 0x0100_0000`.
fn neg_hex_items(toks: &[Tok<'_>]) -> Vec<String> {
    let mut items: Vec<String> = Vec::new();
    for i in 0..toks.len().saturating_sub(1) {
        let (Tok::Punct("-"), Tok::Num(lit)) = (&toks[i], &toks[i + 1]) else {
            continue;
        };
        if lit.hex_digits.is_none() {
            continue;
        }
        // In `a - 0x61c88647 / 2` (or `*`, `%`), the multiplicative op binds tighter than
        // binary `-`, so the literal is positive rather than negated.
        let binary_minus = i > 0
            && match toks[i - 1] {
                Tok::Num(_) | Tok::Other | Tok::Punct(")" | "]" | "++" | "--") => true,
                Tok::Ident(w) => !matches!(w, "return" | "case" | "else" | "do" | "sizeof"),
                _ => false,
            };
        if binary_minus && matches!(toks.get(i + 2), Some(Tok::Punct("*" | "/" | "%"))) {
            continue;
        }
        let v = lit.val;
        let item = if v > u64::from(u32::MAX) || (lit.long && v >= 0x0100_0000) {
            let u = v.wrapping_neg();
            format!("u64=0x{u:x}{}", algo_suffix(u))
        } else if !lit.long && (0x0100_0000..=0x8000_0000).contains(&v) {
            let u = (v as u32).wrapping_neg();
            format!("u32=0x{u:x}{}", algo_suffix(u64::from(u)))
        } else {
            continue;
        };
        if !items.contains(&item) {
            items.push(item);
            if items.len() == MAX_NEG_HEX {
                break;
            }
        }
    }
    items
}

// ---------------------------------------------------------------------------
// Rule B: modular unsigned range checks
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rel {
    Lt,
    Le,
    Gt,
    Ge,
}

impl Rel {
    fn of(t: &Tok<'_>) -> Option<Self> {
        match t {
            Tok::Punct("<") => Some(Self::Lt),
            Tok::Punct("<=") => Some(Self::Le),
            Tok::Punct(">") => Some(Self::Gt),
            Tok::Punct(">=") => Some(Self::Ge),
            _ => None,
        }
    }

    /// `B op r` as `r flip(op) B`.
    fn flip(self) -> Self {
        match self {
            Self::Lt => Self::Gt,
            Self::Le => Self::Ge,
            Self::Gt => Self::Lt,
            Self::Ge => Self::Le,
        }
    }
}

/// Exact solution set of a range check over `x` modulo 2^W.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sol {
    Never,
    Always,
    /// Circular interval: `lo..=hi`, or `x >= lo || x <= hi` when `lo > hi`.
    Range {
        lo: u64,
        hi: u64,
    },
}

impl Sol {
    #[cfg(test)]
    fn contains(self, x: u64) -> bool {
        match self {
            Self::Never => false,
            Self::Always => true,
            Self::Range { lo, hi } if lo <= hi => lo <= x && x <= hi,
            Self::Range { lo, hi } => x >= lo || x <= hi,
        }
    }
}

/// One parsed `x +/- A <op> B` (or reversed) range check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RangeCheck {
    width: u32,
    sol: Sol,
}

fn mask_of(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

/// Solve `((x + delta) mod 2^W) <op> b` for `x` in `0..2^W`. `b` is compared at full
/// width, as C does when the constant is wider than the arithmetic.
fn solve(width: u32, delta: u64, op: Rel, b: u64) -> Sol {
    let mask = mask_of(width);
    // Set of results `r` that satisfy the compare, as `rlo..=rhi` within `0..=mask`.
    let r = match op {
        Rel::Lt => (b > 0).then(|| (0, (b - 1).min(mask))),
        Rel::Le => Some((0, b.min(mask))),
        Rel::Gt => (b < mask).then(|| (b + 1, mask)),
        Rel::Ge => (b <= mask).then_some((b, mask)),
    };
    match r {
        None => Sol::Never,
        Some((0, hi)) if hi == mask => Sol::Always,
        Some((rlo, rhi)) => Sol::Range {
            lo: rlo.wrapping_sub(delta) & mask,
            hi: rhi.wrapping_sub(delta) & mask,
        },
    }
}

fn fmt_num(v: u64) -> String {
    if v < DECIMAL_BELOW {
        v.to_string()
    } else {
        format!("0x{v:x}")
    }
}

/// `lo..=hi`, or one value.
fn fmt_span(lo: u64, hi: u64) -> String {
    if lo == hi {
        fmt_num(lo)
    } else {
        format!("{}..={}", fmt_num(lo), fmt_num(hi))
    }
}

fn fmt_check(c: RangeCheck) -> String {
    let w = c.width;
    let mask = mask_of(w);
    match c.sol {
        Sol::Never => format!("always false (u{w})"),
        Sol::Always => format!("always true (u{w})"),
        Sol::Range { lo, hi } if lo <= hi && hi == mask && lo > 0 => {
            format!(
                "true: >={}; false: {} (u{w})",
                fmt_num(lo),
                fmt_span(0, lo - 1)
            )
        }
        Sol::Range { lo, hi } if lo <= hi => format!("true: {} (u{w})", fmt_span(lo, hi)),
        Sol::Range { lo, hi } => {
            let low = if hi == 0 {
                "0".to_string()
            } else {
                format!("<={}", fmt_num(hi))
            };
            format!(
                "true: {low}, >={}; false: {} (u{w})",
                fmt_num(lo),
                fmt_span(hi + 1, lo - 1)
            )
        }
    }
}

/// Tokens that end an operand of a relational operator: every operator of lower
/// precedence, statement punctuation, and keywords that start an expression.
fn is_delim(t: &Tok<'_>) -> bool {
    match t {
        Tok::Punct(p) => matches!(
            *p,
            "&&" | "||"
                | "?"
                | ":"
                | ","
                | ";"
                | "{"
                | "}"
                | "=="
                | "!="
                | "|"
                | "^"
                | "="
                | "+="
                | "-="
                | "*="
                | "/="
                | "%="
                | "&="
                | "|="
                | "^="
                | "<<="
                | ">>="
        ),
        Tok::Ident(s) => matches!(*s, "return" | "case" | "else" | "do"),
        _ => false,
    }
}

/// Relational and shift operators: a neighbour of either kind changes how the compare
/// groups, so the check is skipped.
fn is_rel_or_shift(t: &Tok<'_>) -> bool {
    matches!(t, Tok::Punct("<" | "<=" | ">" | ">=" | "<<" | ">>"))
}

/// The token can end an operand, so a `&` after it is binary (lower precedence than `<`).
fn ends_operand(t: &Tok<'_>) -> bool {
    match t {
        Tok::Ident(s) => !is_delim(t) && !matches!(*s, "sizeof"),
        Tok::Num(_) | Tok::Other | Tok::Punct(")" | "]") => true,
        _ => false,
    }
}

/// Start index of the left operand of the relational operator at `i`.
fn left_span(toks: &[Tok<'_>], i: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut j = i;
    while j > 0 {
        let t = &toks[j - 1];
        match t {
            Tok::Punct(")" | "]") => depth += 1,
            Tok::Punct("(" | "[") => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
            }
            Tok::Punct("&") if depth == 0 => {
                // Binary `&` binds looser than `<`; unary `&` makes the operand an address.
                if j >= 2 && ends_operand(&toks[j - 2]) {
                    break;
                }
                return None;
            }
            _ if depth == 0 && is_delim(t) => break,
            _ if depth == 0 && is_rel_or_shift(t) => return None,
            _ => {}
        }
        j -= 1;
    }
    Some(j)
}

/// End index (exclusive) of the right operand of the relational operator at `i`.
fn right_span(toks: &[Tok<'_>], i: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut j = i + 1;
    while j < toks.len() {
        let t = &toks[j];
        match t {
            Tok::Punct("(" | "[") => depth += 1,
            Tok::Punct(")" | "]") => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
            }
            Tok::Punct("&") if depth == 0 => {
                if j > i + 1 && ends_operand(&toks[j - 1]) {
                    break;
                }
                return None;
            }
            _ if depth == 0 && is_delim(t) => break,
            _ if depth == 0 && is_rel_or_shift(t) => return None,
            _ => {}
        }
        j += 1;
    }
    Some(j)
}

enum Cast {
    /// No cast at the start.
    None,
    /// An unsigned cast of this width spanning this many tokens.
    Unsigned(u32, usize),
    /// A signed or unknown-width cast: the compare is not modular.
    Other,
}

const TYPE_WORDS: &[&str] = &[
    "void",
    "float",
    "double",
    "unsigned",
    "signed",
    "int",
    "long",
    "short",
    "char",
    "bool",
    "_Bool",
    "__int64",
    "__int32",
    "__int16",
    "__int8",
    "uint8_t",
    "uint16_t",
    "uint32_t",
    "uint64_t",
    "int8_t",
    "int16_t",
    "int32_t",
    "int64_t",
    "size_t",
    "ssize_t",
    "uintptr_t",
    "intptr_t",
    "ulong",
    "ulonglong",
    "longlong",
    "uint",
    "ushort",
    "uchar",
    "byte",
    "u8",
    "u16",
    "u32",
    "u64",
    "i8",
    "i16",
    "i32",
    "i64",
    "undefined",
    "undefined1",
    "undefined2",
    "undefined4",
    "undefined8",
    "_BYTE",
    "_WORD",
    "_DWORD",
    "_QWORD",
];

/// Declared type of an identifier for C integer promotion / signedness tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VarTy {
    /// 32- or 64-bit unsigned integer (stays unsigned under C integer promotions).
    Unsigned(u32),
    /// Signed `<= 32`-bit or narrow unsigned (`uint8_t`/`uint16_t`), which promotes to signed `int`.
    Signed32OrNarrow,
    /// Signed 64-bit (`int64_t`/`long`), pointer, array, or conflicting declarations.
    Other,
}

fn classify_type_words(words: &[&str]) -> VarTy {
    match words {
        ["unsigned", "long"]
        | ["unsigned", "long", "long"]
        | ["unsigned", "long", "int"]
        | ["unsigned", "long", "long", "int"]
        | ["unsigned", "__int64"]
        | ["uint64_t" | "ulong" | "ulonglong" | "u64" | "size_t" | "uintptr_t"]
        | ["undefined8" | "_QWORD"] => VarTy::Unsigned(64),
        ["unsigned"]
        | ["unsigned", "int"]
        | ["unsigned", "__int32"]
        | ["uint32_t" | "uint" | "u32" | "undefined4" | "_DWORD"] => VarTy::Unsigned(32),
        ["int" | "signed" | "int32_t" | "i32" | "__int32"]
        | ["signed", "int"]
        | ["short" | "ushort" | "int16_t" | "uint16_t" | "i16" | "u16" | "__int16"]
        | ["short", "int"]
        | ["signed", "short"]
        | ["signed", "short", "int"]
        | ["unsigned", "short"]
        | ["unsigned", "short", "int"]
        | ["char" | "uchar" | "byte" | "int8_t" | "uint8_t" | "i8" | "u8" | "__int8"]
        | ["signed", "char"]
        | ["unsigned", "char"]
        | ["undefined" | "undefined1" | "undefined2" | "_BYTE" | "_WORD"] => {
            VarTy::Signed32OrNarrow
        }
        _ => VarTy::Other,
    }
}

fn is_decl_qual(w: &str) -> bool {
    matches!(
        w,
        "const" | "volatile" | "static" | "register" | "extern" | "inline" | "restrict"
    )
}

fn record_var<'a>(vars: &mut HashMap<&'a str, VarTy>, name: &'a str, ty: VarTy) {
    vars.entry(name)
        .and_modify(|prev| {
            if *prev != ty {
                *prev = VarTy::Other;
            }
        })
        .or_insert(ty);
}

/// Collect leading type words (ignoring qualifiers) from `toks`; returns `(words, next_idx)`.
fn consume_type_words<'a>(toks: &[Tok<'a>]) -> (Vec<&'a str>, usize) {
    let mut words: Vec<&'a str> = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        match toks[i] {
            Tok::Ident(w) if is_decl_qual(w) => i += 1,
            Tok::Ident(w) if TYPE_WORDS.contains(&w) => {
                words.push(w);
                i += 1;
            }
            _ => break,
        }
    }
    (words, i)
}

/// Scan parameter list tokens inside `(...)` for `type name` declarations.
fn scan_params<'a>(inner: &[Tok<'a>], vars: &mut HashMap<&'a str, VarTy>) {
    let mut start = 0;
    let mut depth = 0usize;
    for i in 0..=inner.len() {
        let at_split = i == inner.len() || (depth == 0 && inner[i] == Tok::Punct(","));
        if !at_split {
            match inner[i] {
                Tok::Punct("(" | "[" | "{") => depth += 1,
                Tok::Punct(")" | "]" | "}") => depth = depth.saturating_sub(1),
                _ => {}
            }
            continue;
        }
        let clause = &inner[start..i];
        start = i + 1;
        let (words, mut k) = consume_type_words(clause);
        if words.is_empty() {
            continue;
        }
        let base_ty = classify_type_words(&words);
        let mut ptr_or_arr = false;
        let mut name: Option<&'a str> = None;
        while k < clause.len() {
            match clause[k] {
                Tok::Punct("*" | "[") => ptr_or_arr = true,
                Tok::Ident(w) if is_decl_qual(w) => {}
                Tok::Ident(w) if name.is_none() && !TYPE_WORDS.contains(&w) => name = Some(w),
                _ => {}
            }
            k += 1;
        }
        if let Some(n) = name {
            record_var(vars, n, if ptr_or_arr { VarTy::Other } else { base_ty });
        }
    }
}

/// Scan a comma-separated list of declarators up to `;` for `type [init,] ...;`.
fn scan_declarators<'a>(rest: &[Tok<'a>], base_ty: VarTy, vars: &mut HashMap<&'a str, VarTy>) {
    let mut i = 0;
    while i < rest.len() && rest[i] != Tok::Punct(";") {
        let mut ptr_or_arr = false;
        let mut name: Option<&'a str> = None;
        let mut in_init = false;
        let mut depth = 0usize;
        while i < rest.len() {
            if depth == 0 && matches!(rest[i], Tok::Punct("," | ";")) {
                break;
            }
            match rest[i] {
                Tok::Punct("(" | "[" | "{") => {
                    if !in_init && depth == 0 && rest[i] == Tok::Punct("[") {
                        ptr_or_arr = true;
                    }
                    depth += 1;
                }
                Tok::Punct(")" | "]" | "}") => depth = depth.saturating_sub(1),
                Tok::Punct("=") if depth == 0 => in_init = true,
                Tok::Punct("*") if !in_init && depth == 0 => ptr_or_arr = true,
                Tok::Ident(w)
                    if !in_init
                        && depth == 0
                        && !is_decl_qual(w)
                        && name.is_none()
                        && !TYPE_WORDS.contains(&w)
                        && !is_delim(&Tok::Ident(w)) =>
                {
                    name = Some(w);
                }
                _ => {}
            }
            i += 1;
        }
        if let Some(n) = name {
            record_var(vars, n, if ptr_or_arr { VarTy::Other } else { base_ty });
        }
        if i < rest.len() && rest[i] == Tok::Punct(",") {
            i += 1;
        }
    }
}

/// If `toks` looks like a function header or prototype (`<ret-type...> ident ( <params> ) [{|;]`),
/// return the token slice inside `(...)`. Handles `void`, `struct`, typedef, and calling-convention
/// return prefixes as well as built-in `TYPE_WORDS`.
fn fn_header_params<'a, 's>(toks: &'s [Tok<'a>]) -> Option<&'s [Tok<'a>]> {
    if matches!(
        toks.first(),
        Some(Tok::Ident(
            "if" | "while" | "for" | "switch" | "return" | "else" | "do" | "case" | "goto"
        ))
    ) {
        return None;
    }
    let open = toks.iter().position(|t| *t == Tok::Punct("("))?;
    if open < 2 {
        return None;
    }
    let Tok::Ident(fn_name) = toks[open - 1] else {
        return None;
    };
    if is_delim(&Tok::Ident(fn_name)) {
        return None;
    }
    if toks[..open].iter().any(|t| {
        matches!(
            t,
            Tok::Punct(";" | "=" | "{" | "}" | "?" | ":" | "," | "(" | ")" | "[" | "]")
        )
    }) {
        return None;
    }
    let mut depth = 0usize;
    let mut close = None;
    for (j, t) in toks.iter().enumerate().skip(open) {
        match t {
            Tok::Punct("(") => depth += 1,
            Tok::Punct(")") => {
                depth -= 1;
                if depth == 0 {
                    close = Some(j);
                    break;
                }
            }
            _ => {}
        }
    }
    let c = close?;
    if matches!(toks.get(c + 1), None | Some(Tok::Punct("{" | ";"))) {
        Some(&toks[open + 1..c])
    } else {
        None
    }
}

/// Scan function parameters and local declarations in `text` to map each identifier to
/// its declared signedness and width (fail-closed on conflicting declarations).
fn collect_var_types(text: &str) -> HashMap<&str, VarTy> {
    let mut vars: HashMap<&str, VarTy> = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        let toks = tokenize(line);
        if let Some(params) = fn_header_params(&toks) {
            scan_params(params, &mut vars);
            continue;
        }
        let slice = match toks.as_slice() {
            [Tok::Ident("for"), Tok::Punct("("), rest @ ..] => rest,
            s => s,
        };
        let (words, pos) = consume_type_words(slice);
        if words.is_empty() || pos >= slice.len() {
            continue;
        }
        let base_ty = classify_type_words(&words);
        scan_declarators(&slice[pos..], base_ty, &mut vars);
    }
    vars
}

/// Classify a leading `(type)` cast.
fn cast_prefix(s: &[Tok<'_>]) -> Cast {
    if s.first() != Some(&Tok::Punct("(")) {
        return Cast::None;
    }
    let mut words: Vec<&str> = Vec::new();
    for (k, t) in s.iter().enumerate().skip(1) {
        match t {
            Tok::Ident(w) if TYPE_WORDS.contains(w) => words.push(w),
            Tok::Punct(")") if !words.is_empty() => {
                return match classify_type_words(&words) {
                    VarTy::Unsigned(width) => Cast::Unsigned(width, k + 1),
                    VarTy::Signed32OrNarrow | VarTy::Other => Cast::Other,
                };
            }
            _ => return Cast::None,
        }
    }
    Cast::None
}

/// `s` is one parenthesized group: `( ... )` with the first `(` closed by the last `)`.
fn is_wrapped(s: &[Tok<'_>]) -> bool {
    if s.len() < 2 || s[0] != Tok::Punct("(") || s[s.len() - 1] != Tok::Punct(")") {
        return false;
    }
    let mut depth = 0usize;
    for (k, t) in s.iter().enumerate() {
        match t {
            Tok::Punct("(") => depth += 1,
            Tok::Punct(")") => {
                depth -= 1;
                if depth == 0 && k != s.len() - 1 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

/// Peel parentheses and unsigned casts that wrap all of `s`. Returns the inner tokens
/// and the narrowest cast width, or `None` on a signed or unknown cast.
fn peel<'s, 'a>(mut s: &'s [Tok<'a>]) -> Option<(&'s [Tok<'a>], Option<u32>)> {
    let mut cast: Option<u32> = None;
    loop {
        if is_wrapped(s) {
            s = &s[1..s.len() - 1];
            continue;
        }
        match cast_prefix(s) {
            Cast::Unsigned(w, n) if is_wrapped(&s[n..]) || s.len() == n + 1 => {
                cast = Some(cast.map_or(w, |c| c.min(w)));
                s = &s[n..];
            }
            Cast::Other => return None,
            _ => return Some((s, cast)),
        }
    }
}

/// A constant operand: a literal, maybe parenthesized or cast unsigned. Returns the
/// value (truncated by its cast), the literal, and any unsigned cast width.
fn parse_const(s: &[Tok<'_>]) -> Option<(u64, Lit, Option<u32>)> {
    let (s, cast) = peel(s)?;
    let [Tok::Num(lit)] = s else {
        return None;
    };
    Some((lit.val & mask_of(cast.unwrap_or(64)), *lit, cast))
}

/// `x +/- A`: the variable is one identifier.
struct Linear<'a> {
    var: &'a str,
    /// The arithmetic subtracts `A` (`x - A`, `x + -A`, `x + (-A)`).
    sub: bool,
    a: Lit,
    /// Unsigned cast around the whole `x +/- A`.
    outer_cast: Option<u32>,
    /// Unsigned cast on `x` alone.
    var_cast: Option<u32>,
}

fn parse_linear<'a>(s: &[Tok<'a>]) -> Option<Linear<'a>> {
    let (s, outer_cast) = peel(s)?;
    let (var_cast, s) = match cast_prefix(s) {
        Cast::None => (None, s),
        Cast::Unsigned(w, n) => (Some(w), &s[n..]),
        Cast::Other => return None,
    };
    let [Tok::Ident(var), Tok::Punct(op @ ("+" | "-")), rest @ ..] = s else {
        return None;
    };
    if is_delim(&Tok::Ident(var)) || TYPE_WORDS.contains(var) || *var == "sizeof" {
        return None;
    }
    let (neg, a) = match rest {
        [Tok::Num(a)] => (false, *a),
        [Tok::Punct("-"), Tok::Num(a)] => (true, *a),
        [Tok::Punct("("), Tok::Num(a), Tok::Punct(")")] => (false, *a),
        [
            Tok::Punct("("),
            Tok::Punct("-"),
            Tok::Num(a),
            Tok::Punct(")"),
        ] => (true, *a),
        _ => return None,
    };
    Some(Linear {
        var,
        sub: (*op == "-") != neg,
        a,
        outer_cast,
        var_cast,
    })
}

/// C17 LP64: literal has unsigned 64-bit type (`UL`/`ULL`, or value above `i64::MAX`).
fn lit_is_u64(l: &Lit) -> bool {
    l.val > i64::MAX as u64 || (l.long && l.unsigned)
}

/// C17 LP64: literal has signed 64-bit type (`L`/`LL` without `U`, value in `(u32::MAX, i64::MAX]`,
/// or unsuffixed decimal in `(i32::MAX, i64::MAX]`).
fn lit_is_s64(l: &Lit) -> bool {
    !lit_is_u64(l)
        && (l.long
            || l.val > u64::from(u32::MAX)
            || (l.hex_digits.is_none() && !l.unsigned && l.val > i32::MAX as u64))
}

/// C17 LP64: literal has unsigned 32-bit type (`u`/`U` without `L`, or hex in `[2^31, 2^32)`).
fn lit_is_u32(l: &Lit) -> bool {
    !l.long
        && l.val <= u64::from(u32::MAX)
        && (l.unsigned || (l.hex_digits.is_some() && l.val >= 0x8000_0000))
}

/// Width W of the `x +/- A` arithmetic and whether there is positive unsigned evidence
/// (an unsigned cast, an explicit `u`/`U` suffix, or a declared 32/64-bit unsigned `var`).
/// Returns `None` when LP64 usual arithmetic conversions widen a 32-bit unsigned `x` to signed `long`.
fn arith_width_and_unsigned(
    lin: &Linear<'_>,
    b: &Lit,
    b_cast: Option<u32>,
    vars: &HashMap<&str, VarTy>,
) -> Option<(u32, bool)> {
    if let Some(w) = lin.outer_cast {
        return Some((w, true));
    }
    if let Some(vw) = lin.var_cast {
        if vw == 32 {
            if lit_is_s64(&lin.a) {
                return None;
            }
            return Some((if lit_is_u64(&lin.a) { 64 } else { 32 }, true));
        }
        return Some((64, true));
    }
    let b_u64 = b_cast == Some(64) || lit_is_u64(b);
    let b_u32 = b_cast == Some(32) || (b_cast.is_none() && lit_is_u32(b));
    let b_explicit_u = b_cast.is_some() || b.unsigned;
    match vars.get(lin.var).copied() {
        Some(VarTy::Unsigned(32)) => {
            if lit_is_s64(&lin.a) {
                return None;
            }
            Some((if lit_is_u64(&lin.a) { 64 } else { 32 }, true))
        }
        Some(VarTy::Unsigned(w)) => Some((w, true)),
        Some(VarTy::Signed32OrNarrow) => {
            if lit_is_u64(&lin.a) {
                Some((64, lin.a.unsigned))
            } else if lit_is_u32(&lin.a) {
                Some((32, lin.a.unsigned))
            } else if b_u64 {
                Some((64, b_explicit_u))
            } else if b_u32 && !lit_is_s64(&lin.a) {
                Some((32, b_explicit_u))
            } else {
                Some((64, false))
            }
        }
        Some(VarTy::Other) => {
            // `int64_t - 1u` widens `1u` to signed `int64_t`: only a 64-bit unsigned operand makes it unsigned.
            if lit_is_u64(&lin.a) || b_u64 {
                Some((64, lin.a.unsigned || b_explicit_u))
            } else {
                Some((64, false))
            }
        }
        None => {
            if lit_is_u32(&lin.a) && (b_u64 || lit_is_s64(b)) {
                // Unknown width of `x`: `int - 0x41u` wraps in u32 while `uint64_t - 0x41u` wraps in u64.
                return None;
            }
            if lit_is_u64(&lin.a) || b_u64 {
                Some((64, lin.a.unsigned || b_explicit_u))
            } else if lit_is_u32(&lin.a) || (b_u32 && !lit_is_s64(&lin.a)) {
                Some((32, lin.a.unsigned || b_explicit_u))
            } else {
                Some((64, false))
            }
        }
    }
}

/// Analyze the compare `lhs <op> rhs`, where one side is linear and the other constant.
fn analyze_cmp(
    lhs: &[Tok<'_>],
    op: Rel,
    rhs: &[Tok<'_>],
    vars: &HashMap<&str, VarTy>,
) -> Option<RangeCheck> {
    let (lin, (bval, blit, b_cast), op) = match (parse_linear(lhs), parse_const(rhs)) {
        (Some(lin), Some(b)) => (lin, b, op),
        _ => (parse_linear(rhs)?, parse_const(lhs)?, op.flip()),
    };
    let (width, unsigned_ok) = arith_width_and_unsigned(&lin, &blit, b_cast, vars)?;
    let mask = mask_of(width);
    let half = 1u64 << (width - 1);
    let a = lin.a.val & mask;
    let small_sub = unsigned_ok
        && lin.sub
        && a >= 1
        && bval >= 1
        && a.checked_add(bval).is_some_and(|s| s <= SMALL_SUB_MAX);
    if !(bval >= half || a >= half || small_sub) {
        return None;
    }
    let delta = if lin.sub { a.wrapping_neg() & mask } else { a };
    Some(RangeCheck {
        width,
        sol: solve(width, delta, op, bval),
    })
}

/// Every modular range check on the line, in order.
fn range_checks(toks: &[Tok<'_>], vars: &HashMap<&str, VarTy>) -> Vec<RangeCheck> {
    let mut out = Vec::new();
    for (i, t) in toks.iter().enumerate() {
        let Some(op) = Rel::of(t) else {
            continue;
        };
        let (Some(lo), Some(hi)) = (left_span(toks, i), right_span(toks, i)) else {
            continue;
        };
        if let Some(c) = analyze_cmp(&toks[lo..i], op, &toks[i + 1..hi], vars) {
            out.push(c);
        }
    }
    out
}

fn range_items(toks: &[Tok<'_>], vars: &HashMap<&str, VarTy>) -> Vec<String> {
    let mut items: Vec<String> = Vec::new();
    for c in range_checks(toks, vars) {
        let item = fmt_check(c);
        if !items.contains(&item) {
            items.push(item);
            if items.len() == MAX_RANGE {
                break;
            }
        }
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checks(line: &str) -> Vec<RangeCheck> {
        range_checks(&tokenize(line), &HashMap::new())
    }

    fn ann(line: &str) -> String {
        annotate_c_lines(line)
    }

    #[test]
    fn len_zero_or_above_64_idiom_is_solved_exactly() {
        assert_eq!(
            ann("    if (v30 - 0x41 < 0xffffffffffffffc0ULL) {"),
            "    if (v30 - 0x41 < 0xffffffffffffffc0ULL) { /* true: 0, >=65; false: 1..=64 (u64) */"
        );
        let [c] = checks("if (v30 - 0x41 < 0xffffffffffffffc0ULL)")[..] else {
            panic!("one check");
        };
        assert_eq!(c.width, 64);
        for (x, want) in [
            (0, true),
            (1, false),
            (64, false),
            (65, true),
            (u64::MAX, true),
        ] {
            assert_eq!(c.sol.contains(x), want, "x={x}");
        }
    }

    #[test]
    fn common_forms_render_compactly() {
        let cases = [
            ("if ((x + 0xffffffffffffffff) < 0x40)", "true: 1..=64 (u64)"),
            ("if ((uint32_t)(x - 1) <= 63)", "true: 1..=64 (u32)"),
            ("if ((unsigned int)(x - 1) <= 63)", "true: 1..=64 (u32)"),
            ("if ((unsigned long)(x - 1) < 0x40)", "true: 1..=64 (u64)"),
            (
                "if (x + -0x41 < 0xffffffffffffffc0)",
                "true: 0, >=65; false: 1..=64 (u64)",
            ),
            (
                "if (x + (-0x41) < 0xffffffc0)",
                "true: 0, >=65; false: 1..=64 (u32)",
            ),
            ("if (0x40 > (x + 0xffffffffffffffff))", "true: 1..=64 (u64)"),
            ("if (x - 0x30u < 10)", "true: 48..=57 (u32)"),
            (
                "if (x - 0x30ULL > 9)",
                "true: <=47, >=58; false: 48..=57 (u64)",
            ),
            (
                "if ((uint32_t)(c - 0x61) >= 0x1a)",
                "true: <=96, >=123; false: 97..=122 (u32)",
            ),
            ("while (x + 0xffffffff < 0x40)", "true: 1..=64 (u32)"),
            ("if (x - 1 <= 0xffffffffffffffff)", "always true (u64)"),
            ("if (x - 1 > 0xffffffffffffffff)", "always false (u64)"),
            (
                "if (x - 1 < 0xffffffffffffffffULL)",
                "true: >=1; false: 0 (u64)",
            ),
            ("if (x - 1 >= 0xffffffffffffffff)", "true: 0 (u64)"),
            (
                "if (x + 0x8000000000000000 >= 0x8000000000000000)",
                "true: 0..=0x7fffffffffffffff (u64)",
            ),
        ];
        for (line, want) in cases {
            let out = ann(line);
            assert_eq!(out, format!("{line} /* {want} */"), "{line}");
        }
    }

    #[test]
    fn non_idioms_and_signed_or_ambiguous_compares_are_left_alone() {
        for line in [
            "if (x < 5)",
            "if (x + 5 < 10)",
            "if (i - 1 < n)",
            "if ((int)(x - 1) < 63)",
            "if ((long)(x - 1) < 63)",
            "if (a * x - 1 < 5)",
            "if (-x - 1 < 5)",
            "if (&x - 1 < 5)",
            "if (*p - 1 < 5)",
            "if (f(x) - 1 < 5)",
            "if (x - 1 < 5 + y)",
            "if (a < x - 1 < 5)",
            "if (x - 1 < 5 << 2)",
            "if (x - 1 < 5 * 2)",
            "if (x - 1.5 < 2.0)",
            "if (x - 017 < 3)",
            "y = a << x - 1 < 5;",
            "// if (v30 - 0x41 < 0xffffffffffffffc0ULL)",
            "#include <stdint.h>",
            "puts(\"v - 0x41 < 0xffffffffffffffc0 -0x61c88647\");",
            "x = 1; /* v - 0x41 < 0xffffffffffffffc0 */",
            "p->len - 1 < 64",
        ] {
            assert_eq!(ann(line), line, "{line}");
        }
    }

    #[test]
    fn delimiters_bound_operands() {
        assert_eq!(checks("if (a && x - 1u < 64 || b)").len(), 1);
        assert_eq!(checks("r = flag & x - 1u < 64;").len(), 1);
        assert_eq!(checks("return x - 1u < 64 ? a : b;").len(), 1);
        assert_eq!(checks("ok = (x - 1u < 64) == y;").len(), 1);
        assert_eq!(
            ann("if (x - 1ULL < 64 && y - 0x41 < 0xffffffffffffffc0)"),
            "if (x - 1ULL < 64 && y - 0x41 < 0xffffffffffffffc0) /* true: 1..=64 (u64) | true: 0, >=65; false: 1..=64 (u64) */"
        );
    }

    #[test]
    fn small_sub_requires_positive_unsigned_evidence_and_respects_declarations() {
        // Without unsigned evidence, bare `x - A < B` could be signed and must stay quiet.
        assert_eq!(ann("if (n - 1 < 64)"), "if (n - 1 < 64)");
        assert_eq!(ann("if (n - 0x30 > 9)"), "if (n - 0x30 > 9)");

        // Signed and narrow unsigned types (which promote to signed `int`) must stay quiet.
        for decl in [
            "int n;",
            "int32_t n;",
            "int64_t n;",
            "long n;",
            "uint8_t n;",
            "uint16_t n;",
            "unsigned char n;",
            "unsigned short n;",
            "uint64_t *n;",
        ] {
            let src = format!("{decl}\nif (n - 1 < 64)\nif (n - 0x30 > 9)");
            assert_eq!(annotate_c_lines(&src), src, "decl={decl}");
        }

        // LP64 trap: `(uint32_t)x - 1L < 64` widens `(uint32_t)x` to signed `long`.
        assert_eq!(
            ann("if ((uint32_t)x - 1L < 64)"),
            "if ((uint32_t)x - 1L < 64)"
        );
        let u32_long = "uint32_t n;\nif (n - 1L < 64)";
        assert_eq!(annotate_c_lines(u32_long), u32_long);

        // `int64_t n; n - 1u < 64` widens `1u` to signed `int64_t`.
        let i64_u32 = "int64_t n;\nif (n - 1u < 64)";
        assert_eq!(annotate_c_lines(i64_u32), i64_u32);

        // Declared 32-bit and 64-bit unsigned parameters and locals annotate at their width.
        let fn_src = "int f(uint32_t a, uint64_t b, int s) {\n\
            \x20   if (a - 1 < 64) return 1;\n\
            \x20   if (b - 0x30 > 9) return 2;\n\
            \x20   if (s - 1 < 64) return 3;\n\
            }";
        let out = annotate_c_lines(fn_src);
        let lines: Vec<&str> = out.lines().collect();
        assert!(
            lines[1].ends_with("/* true: 1..=64 (u32) */"),
            "{}",
            lines[1]
        );
        assert!(
            lines[2].ends_with("/* true: <=47, >=58; false: 48..=57 (u64) */"),
            "{}",
            lines[2]
        );
        assert_eq!(lines[3], "    if (s - 1 < 64) return 3;");

        // Conflicting declarations fail closed.
        let conflict = "uint64_t n;\nint n;\nif (n - 1 < 64)";
        assert_eq!(annotate_c_lines(conflict), conflict);

        // `void`, `void *`, `float`, `double`, typedef, and calling-convention function headers
        // must all register their parameters.
        let void_signed = "void f(int64_t n) {\n\
            \x20   if (n - 1u < 64) return;\n\
            \x20   if (n - 0x41 < 0xffffffc0) return;\n\
            }";
        assert_eq!(annotate_c_lines(void_signed), void_signed);
        let void_u64 = "void * __fastcall f(uint64_t a) {\n\
            \x20   if (a - 1 < 64) return 0;\n\
            }";
        assert!(
            annotate_c_lines(void_u64)
                .lines()
                .nth(1)
                .unwrap()
                .ends_with("/* true: 1..=64 (u64) */")
        );
        let typedef_hdr = "my_ret_t f(int64_t n, uint32_t u) {\n\
            \x20   if (n - 1u < 64) return 0;\n\
            \x20   if (u - 1 < 64) return 1;\n\
            }";
        let typedef_out: Vec<String> = annotate_c_lines(typedef_hdr)
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(typedef_out[1], "    if (n - 1u < 64) return 0;");
        assert!(typedef_out[2].ends_with("/* true: 1..=64 (u32) */"));
        for fp_decl in ["float n;", "double n;"] {
            let src = format!("{fp_decl}\nif (n - 1u < 64)");
            assert_eq!(annotate_c_lines(&src), src, "decl={fp_decl}");
        }

        // Undeclared `x` with signed-64 `a` (`1L`) and 32-bit unsigned `b` (`64u`, `0xffffffc0`)
        // promotes `b` to signed `long` under LP64 and must stay quiet.
        assert_eq!(ann("if (x - 1L < 64u)"), "if (x - 1L < 64u)");
        assert_eq!(ann("if (x - 1L < 0xffffffc0)"), "if (x - 1L < 0xffffffc0)");

        // 32-bit unsigned subtraction (`n - 0x41u`) compared to a 64-bit unsigned bound:
        // on `int n`, `n - 0x41u` wraps in u32 then zero-extends to u64 (`always true (u32)`).
        // On undeclared `x`, width is ambiguous (`int` vs `uint64_t`), so fail closed.
        let i32_u32_u64 = "int n;\nif (n - 0x41u < 0xffffffffffffffc0ULL)";
        assert!(
            annotate_c_lines(i32_u32_u64)
                .lines()
                .nth(1)
                .unwrap()
                .ends_with("/* always true (u32) */")
        );
        assert_eq!(
            ann("if (x - 0x41u < 0xffffffffffffffc0ULL)"),
            "if (x - 0x41u < 0xffffffffffffffc0ULL)"
        );

        // Unsuffixed decimal literals in `[2^31, 2^32 - 1]` have type `long` (signed 64-bit) on LP64.
        assert_eq!(
            ann("if ((uint32_t)x - 2147483648 < 64)"),
            "if ((uint32_t)x - 2147483648 < 64)"
        );
        let u32_dec_long = "uint32_t n;\nif (n - 2147483648 < 64)";
        assert_eq!(annotate_c_lines(u32_dec_long), u32_dec_long);
    }

    /// Ground truth for one compare, independent of the parser and solver.
    fn truth(width: u32, sub: bool, a: u64, op: Rel, b: u64, x: u64) -> bool {
        let mask = mask_of(width);
        let r = if sub {
            x.wrapping_sub(a) & mask
        } else {
            x.wrapping_add(a) & mask
        };
        match op {
            Rel::Lt => r < b,
            Rel::Le => r <= b,
            Rel::Gt => r > b,
            Rel::Ge => r >= b,
        }
    }

    fn probes(width: u32) -> Vec<u64> {
        let mask = mask_of(width);
        let half = 1u64 << (width - 1);
        let mut xs: Vec<u64> = (0..=128).collect();
        for k in 0..=130 {
            xs.push(mask - k);
            xs.push(half.wrapping_add(k) & mask);
            xs.push(half.wrapping_sub(k) & mask);
        }
        xs
    }

    #[test]
    fn brute_force_parser_and_solver_agree_with_ground_truth() {
        let ops = [
            (Rel::Lt, "<"),
            (Rel::Le, "<="),
            (Rel::Gt, ">"),
            (Rel::Ge, ">="),
        ];
        let mut seen = 0usize;
        for (width, cast, suffix) in [(64u32, "(uint64_t)", "ULL"), (32, "(uint32_t)", "U")] {
            let mask = mask_of(width);
            let half = 1u64 << (width - 1);
            let consts = [
                0,
                1,
                2,
                0x30,
                0x40,
                0x41,
                64,
                65,
                128,
                half - 1,
                half,
                half + 1,
                mask - 64,
                mask - 63,
                mask - 1,
                mask,
            ];
            let xs = probes(width);
            for &a in &consts {
                for &b in &consts {
                    for &(op, op_s) in &ops {
                        for (sub, arith) in
                            [(true, "-"), (false, "+"), (true, "+ -"), (true, "+ (-")]
                        {
                            if arith != "-" && arith != "+" && a == 0 {
                                continue;
                            }
                            let close = if arith == "+ (-" { ")" } else { "" };
                            let expr = format!("{cast}(v7 {arith}0x{a:x}{close})");
                            for reversed in [false, true] {
                                let line = if reversed {
                                    let rop = match op {
                                        Rel::Lt => ">",
                                        Rel::Le => ">=",
                                        Rel::Gt => "<",
                                        Rel::Ge => "<=",
                                    };
                                    format!("if (0x{b:x}{suffix} {rop} {expr}) {{")
                                } else {
                                    format!("if ({expr} {op_s} 0x{b:x}{suffix}) {{")
                                };
                                let got = checks(&line);
                                let Some(c) = got.first() else {
                                    continue;
                                };
                                assert_eq!(got.len(), 1, "{line}");
                                assert_eq!(c.width, width, "{line}");
                                seen += 1;
                                for &x in &xs {
                                    assert_eq!(
                                        c.sol.contains(x),
                                        truth(width, sub, a, op, b, x),
                                        "{line} x=0x{x:x} sol={:?}",
                                        c.sol
                                    );
                                }
                                // The rendered text names the same set.
                                let text = fmt_check(*c);
                                assert!(text.ends_with(&format!("(u{width})")), "{text}");
                            }
                        }
                    }
                }
            }
        }
        assert!(seen > 2000, "only {seen} checks parsed");
    }

    #[test]
    fn brute_force_small_widths_exhaustively_match_solver() {
        // `solve` is width-generic: check every delta, op, and bound exhaustively at 8 bits.
        for delta in 0..=255u64 {
            for b in 0..=300u64 {
                for op in [Rel::Lt, Rel::Le, Rel::Gt, Rel::Ge] {
                    let sol = solve(8, delta, op, b);
                    for x in 0..=255u64 {
                        assert_eq!(
                            sol.contains(x),
                            truth(8, false, delta, op, b, x),
                            "delta={delta} b={b} op={op:?} x={x}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn width_follows_casts_suffixes_and_literal_size() {
        let w = |line: &str| checks(line).first().map(|c| c.width);
        assert_eq!(w("if (x - 1 < 64)"), None);
        assert_eq!(w("if (x - 1u < 64)"), Some(32));
        assert_eq!(w("if (x - 1UL < 64)"), Some(64));
        assert_eq!(w("if (x + 0xffffffff < 0x40)"), Some(32));
        assert_eq!(w("if (x + 0xffffffffffffffff < 0x40)"), Some(64));
        assert_eq!(w("if ((uint32_t)(x + 0xffffffff) < 0x40)"), Some(32));
        assert_eq!(w("if ((uint32_t)x - 1 < 64)"), Some(32));
        assert_eq!(w("if ((uint32_t)x - 1L < 64)"), None);
        assert_eq!(w("if ((uint32_t)x - 1ULL < 64)"), Some(64));
        assert_eq!(w("if ((undefined8)(x - 1) < 64)"), Some(64));
        assert_eq!(w("if ((uint64_t)((uint32_t)(x - 1)) < 64)"), Some(32));
        // A 32-bit result compared against a wider constant compares at full width.
        let c = checks("if ((uint32_t)(x - 0x41) < 0xffffffffffffffc0ULL)")[0];
        assert_eq!((c.width, c.sol), (32, Sol::Always));
    }

    #[test]
    fn negative_hex_constants_show_their_unsigned_value_and_algorithm() {
        assert_eq!(
            ann("    v3 = v3 + -0x61c88647;"),
            "    v3 = v3 + -0x61c88647; /* u32=0x9e3779b9 [tea] */"
        );
        assert_eq!(
            ann("    v3 = v3 + -0x61c88647ULL;"),
            "    v3 = v3 + -0x61c88647ULL; /* u64=0xffffffff9e3779b9 */"
        );
        assert_eq!(
            ann("    v3 = v3 + -0x61c88647LL;"),
            "    v3 = v3 + -0x61c88647LL; /* u64=0xffffffff9e3779b9 */"
        );
        assert_eq!(
            ann("v1 = v0 * -0x61c8864680b583eb;"),
            "v1 = v0 * -0x61c8864680b583eb; /* u64=0x9e3779b97f4a7c15 [splitmix64] */"
        );
        assert_eq!(
            ann("v = x - 0x123456789;"),
            "v = x - 0x123456789; /* u64=0xfffffffedcba9877 */"
        );
        assert_eq!(
            ann("v = x - 0x80000000;"),
            "v = x - 0x80000000; /* u32=0x80000000 */"
        );
        // Out of range: too small (even with leading zeros), binary minus before `*`/`/`/`%`,
        // or not a 32-bit two's complement.
        for line in [
            "v = x - 0x41;",
            "v = x - 0x123456;",
            "v = x - 0x00401000;",
            "v = x - 0x00000001;",
            "v = x - 0x0000000000401000;",
            "v = a - 0x61c88647 / 2;",
            "v = a - 0x61c88647 % 2;",
            "v = a - 0x61c88647 * 2;",
            "v = x + -0x80000001;",
            "v = x + -0x00000000;",
            "v = x + -0x00000000000000001;",
            "v = x + 0x61c88647;",
        ] {
            assert_eq!(ann(line), line, "{line}");
        }
    }

    #[test]
    fn negative_hex_is_capped_and_deduplicated() {
        let line = "a = b + -0x61c88647 + c * -0x61c88647 - 0x7a7c4f9f - 0x10000001;";
        assert_eq!(
            ann(line),
            format!("{line} /* u32=0x9e3779b9 [tea] | u32=0x8583b061 */")
        );
    }

    #[test]
    fn combined_comment_stays_short() {
        let line = "if ((v1 + -0x61c8864680b583eb) - 1 < 64 && x - 0x41 < 0xffffffffffffffc0 && y + -0x7f4a7c15f39cc061 > 3 && z - 0x30 < 0x0a)";
        let out = ann(line);
        let added = &out[line.len()..];
        assert!(added.len() <= MAX_COMMENT_LEN, "{added}");
        assert!(
            added.starts_with(" /* ") && added.ends_with(" */"),
            "{added}"
        );
        assert_eq!(added.matches("/*").count(), 1);
    }

    #[test]
    fn preserves_line_count_and_trailing_newline_and_utf8() {
        let text = "// lyse gen=1 fn=0x401000 kind=c engine=kuna\n\
                    int f(uint64_t v30) {\n\
                    \x20   char *s = \"héllo -0x61c88647 < 0xffffffffffffffc0\"; // ü -0x61c88647\n\
                    \x20   if (v30 - 0x41 < 0xffffffffffffffc0ULL) return 0; /* é */\n\
                    \x20   v30 = v30 + -0x61c88647; // ✓\n\
                    \x20   é = v30 - 1 < 64;\n\
                    \x20   return 'é' + \"\\\"<\";\n\
                    }\n";
        let out = annotate_c_lines(text);
        assert_eq!(out.lines().count(), text.lines().count());
        assert!(out.ends_with("}\n"));
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "// lyse gen=1 fn=0x401000 kind=c engine=kuna");
        assert!(!lines[2].contains("/* u32"), "{}", lines[2]);
        assert!(lines[3].ends_with("/* é */ /* true: 0, >=65; false: 1..=64 (u64) */"));
        assert!(
            lines[4].ends_with("// ✓ /* u32=0x9e3779b9 [tea] */"),
            "{}",
            lines[4]
        );
        assert!(
            lines[5].ends_with("< 64; /* true: 1..=64 (u64) */"),
            "{}",
            lines[5]
        );
        assert_eq!(lines[6], "    return 'é' + \"\\\"<\";");
        assert_eq!(annotate_c_lines("x = 1;"), "x = 1;");
        assert_eq!(annotate_c_lines(""), "");
        // Arbitrary bytes never panic.
        for s in [
            "\u{1F600}<\u{1F600}-0x",
            "\"unterminated -0x61c88647",
            "/* open -0x61c88647",
            "a<",
            "<",
            "-0x",
            "0x",
            "'",
        ] {
            let _ = annotate_c_lines(s);
        }
    }
}
