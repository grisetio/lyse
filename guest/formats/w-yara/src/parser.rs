#![forbid(unsafe_code)]

//! Pure-Rust YARA rule source parser supporting text literals (`ascii`, `wide`,
//! `nocase`, `fullword`, `xor`), hex patterns (wildcards, jumps, alternations),
//! regex patterns, and boolean/quantifier/count/offset conditions.

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::wire::{ErrorCode, TypedError};

/// Modifiers attached to a YARA string definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StringModifiers {
    pub ascii: bool,
    pub wide: bool,
    pub nocase: bool,
    pub fullword: bool,
    pub xor_range: Option<(u8, u8)>,
}

/// Parsed pattern payload for one YARA `$id` string definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternKind {
    Text {
        bytes: Vec<u8>,
        mods: StringModifiers,
    },
    Hex {
        /// Byte-level regex string compiled from YARA hex syntax.
        byte_regex: String,
    },
    Regex {
        pattern: String,
        case_insensitive: bool,
        dot_all: bool,
        mods: StringModifiers,
    },
}

/// One string definition inside a YARA rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternDef {
    pub id: String,
    pub index: u16,
    pub kind: PatternKind,
}

/// Selector for `N of (...)` quantifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternSet {
    Them,
    List(Vec<String>),
    Prefix(String),
}

/// Comparison operator inside a YARA condition expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

/// Parsed YARA condition AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CondExpr {
    Bool(bool),
    Int(u64),
    Filesize,
    PatternMatch(String),
    PatternCount(String),
    PatternOffset(String),
    Not(Box<CondExpr>),
    And(Box<CondExpr>, Box<CondExpr>),
    Or(Box<CondExpr>, Box<CondExpr>),
    Cmp(CmpOp, Box<CondExpr>, Box<CondExpr>),
    Add(Box<CondExpr>, Box<CondExpr>),
    Sub(Box<CondExpr>, Box<CondExpr>),
    Quantifier {
        /// `None` means `all`; `Some(n)` means at least `n` (where `any` = `Some(1)`).
        min_required: Option<usize>,
        set: PatternSet,
    },
}

/// Parsed YARA rule AST (rule name is immediately redacted to a handle for output).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRule {
    pub index: u32,
    pub name_handle: Handle,
    pub patterns: Vec<PatternDef>,
    pub condition: CondExpr,
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos + 1 < self.bytes.len() && &self.bytes[self.pos..self.pos + 2] == b"//" {
                self.pos += 2;
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            if self.pos + 1 < self.bytes.len() && &self.bytes[self.pos..self.pos + 2] == b"/*" {
                self.pos += 2;
                while self.pos + 1 < self.bytes.len()
                    && &self.bytes[self.pos..self.pos + 2] != b"*/"
                {
                    self.pos += 1;
                }
                self.pos = (self.pos + 2).min(self.bytes.len());
                continue;
            }
            break;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws_and_comments();
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), TypedError> {
        self.skip_ws_and_comments();
        if self.bytes.get(self.pos) == Some(&expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(TypedError::new(ErrorCode::ValidationFailed, 801))
        }
    }

    fn read_ident(&mut self) -> Result<(usize, &'a str), TypedError> {
        self.skip_ws_and_comments();
        let start = self.pos;
        if start >= self.bytes.len()
            || !(self.bytes[start].is_ascii_alphabetic() || self.bytes[start] == b'_')
        {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 802));
        }
        self.pos += 1;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        Ok((start, &self.src[start..self.pos]))
    }

    fn peek_ident(&mut self) -> Option<&'a str> {
        self.skip_ws_and_comments();
        let start = self.pos;
        if start >= self.bytes.len()
            || !(self.bytes[start].is_ascii_alphabetic() || self.bytes[start] == b'_')
        {
            return None;
        }
        let mut end = start + 1;
        while end < self.bytes.len()
            && (self.bytes[end].is_ascii_alphanumeric() || self.bytes[end] == b'_')
        {
            end += 1;
        }
        Some(&self.src[start..end])
    }

    fn read_var_id(&mut self, prefix: u8) -> Result<String, TypedError> {
        self.skip_ws_and_comments();
        if self.bytes.get(self.pos) != Some(&prefix) {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 803));
        }
        self.pos += 1;
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 803));
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn read_quoted_bytes(&mut self) -> Result<Vec<u8>, TypedError> {
        self.expect_byte(b'"')?;
        let mut out = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 804))?;
                self.pos += 1;
                match esc {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'\\' => out.push(b'\\'),
                    b'"' => out.push(b'"'),
                    b'x' => {
                        let h1 = *self
                            .bytes
                            .get(self.pos)
                            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 804))?;
                        let h2 = *self
                            .bytes
                            .get(self.pos + 1)
                            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 804))?;
                        self.pos += 2;
                        let val = (hex_nibble(h1)? << 4) | hex_nibble(h2)?;
                        out.push(val);
                    }
                    other => out.push(other),
                }
            } else {
                out.push(b);
            }
        }
        Err(TypedError::new(ErrorCode::ValidationFailed, 804))
    }

    fn read_regex_literal(&mut self) -> Result<(String, bool, bool), TypedError> {
        self.expect_byte(b'/')?;
        let mut pat = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'/' {
                let mut ci = false;
                let mut dot_all = false;
                while self.pos < self.bytes.len() {
                    match self.bytes[self.pos] {
                        b'i' => {
                            ci = true;
                            self.pos += 1;
                        }
                        b's' => {
                            dot_all = true;
                            self.pos += 1;
                        }
                        _ => break,
                    }
                }
                return Ok((pat, ci, dot_all));
            }
            if b == b'\\' && self.pos < self.bytes.len() {
                let next = self.bytes[self.pos];
                self.pos += 1;
                if next == b'/' {
                    pat.push('/');
                } else {
                    pat.push('\\');
                    pat.push(next as char);
                }
            } else {
                pat.push(b as char);
            }
        }
        Err(TypedError::new(ErrorCode::ValidationFailed, 805))
    }

    fn read_hex_pattern(&mut self) -> Result<String, TypedError> {
        self.expect_byte(b'{')?;
        let mut out = String::from("(?s-u)");
        let mut depth = 0usize;
        while self.pos < self.bytes.len() {
            self.skip_ws_and_comments();
            let b = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 806))?;
            match b {
                b'}' => {
                    if depth != 0 {
                        return Err(TypedError::new(ErrorCode::ValidationFailed, 806));
                    }
                    self.pos += 1;
                    return Ok(out);
                }
                b'(' => {
                    depth += 1;
                    out.push_str("(?:");
                    self.pos += 1;
                }
                b')' => {
                    if depth == 0 {
                        return Err(TypedError::new(ErrorCode::ValidationFailed, 806));
                    }
                    depth -= 1;
                    out.push(')');
                    self.pos += 1;
                }
                b'|' => {
                    out.push('|');
                    self.pos += 1;
                }
                b'[' => {
                    self.pos += 1;
                    let start = self.pos;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b']' {
                        self.pos += 1;
                    }
                    if self.pos >= self.bytes.len() {
                        return Err(TypedError::new(ErrorCode::ValidationFailed, 806));
                    }
                    let spec = self.src[start..self.pos].trim();
                    self.pos += 1;
                    if let Some((lo_s, hi_s)) = spec.split_once('-') {
                        let lo: usize = lo_s
                            .trim()
                            .parse()
                            .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 806))?;
                        if hi_s.trim().is_empty() {
                            out.push_str(&format!(".{{{lo},}}"));
                        } else {
                            let hi: usize = hi_s
                                .trim()
                                .parse()
                                .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 806))?;
                            if hi < lo || hi > 4096 {
                                return Err(TypedError::new(ErrorCode::ValidationFailed, 806));
                            }
                            out.push_str(&format!(".{{{lo},{hi}}}"));
                        }
                    } else {
                        let n: usize = spec
                            .parse()
                            .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 806))?;
                        if n > 4096 {
                            return Err(TypedError::new(ErrorCode::ValidationFailed, 806));
                        }
                        out.push_str(&format!(".{{{n}}}"));
                    }
                }
                b'?' | b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' => {
                    let h1 = b;
                    let h2 = *self
                        .bytes
                        .get(self.pos + 1)
                        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 806))?;
                    self.pos += 2;
                    match (h1, h2) {
                        (b'?', b'?') => out.push('.'),
                        (b'?', lo) => {
                            let lo_v = hex_nibble(lo)?;
                            out.push('[');
                            for hi in 0u8..16 {
                                out.push_str(&format!("\\x{:02x}", (hi << 4) | lo_v));
                            }
                            out.push(']');
                        }
                        (hi, b'?') => {
                            let hi_v = hex_nibble(hi)?;
                            out.push_str(&format!(
                                "[\\x{:02x}-\\x{:02x}]",
                                hi_v << 4,
                                (hi_v << 4) | 0x0f
                            ));
                        }
                        (hi, lo) => {
                            let byte = (hex_nibble(hi)? << 4) | hex_nibble(lo)?;
                            out.push_str(&format!("\\x{byte:02x}"));
                        }
                    }
                }
                _ => return Err(TypedError::new(ErrorCode::ValidationFailed, 806)),
            }
        }
        Err(TypedError::new(ErrorCode::ValidationFailed, 806))
    }

    fn read_uint(&mut self) -> Result<u64, TypedError> {
        self.skip_ws_and_comments();
        let start = self.pos;
        if self.pos + 2 <= self.bytes.len()
            && self.bytes[self.pos] == b'0'
            && matches!(self.bytes[self.pos + 1], b'x' | b'X')
        {
            self.pos += 2;
            let hex_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_hexdigit() {
                self.pos += 1;
            }
            if self.pos == hex_start {
                return Err(TypedError::new(ErrorCode::ValidationFailed, 807));
            }
            return u64::from_str_radix(&self.src[hex_start..self.pos], 16)
                .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 807));
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 807));
        }
        let mut val: u64 = self.src[start..self.pos]
            .parse()
            .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 807))?;
        if self.src[self.pos..].starts_with("KB") {
            self.pos += 2;
            val = val.saturating_mul(1024);
        } else if self.src[self.pos..].starts_with("MB") {
            self.pos += 2;
            val = val.saturating_mul(1024 * 1024);
        }
        Ok(val)
    }

    fn read_modifiers(&mut self) -> Result<StringModifiers, TypedError> {
        let mut mods = StringModifiers::default();
        while let Some(word) = self.peek_ident() {
            match word {
                "ascii" => {
                    let _ = self.read_ident()?;
                    mods.ascii = true;
                }
                "wide" => {
                    let _ = self.read_ident()?;
                    mods.wide = true;
                }
                "nocase" => {
                    let _ = self.read_ident()?;
                    mods.nocase = true;
                }
                "fullword" => {
                    let _ = self.read_ident()?;
                    mods.fullword = true;
                }
                "xor" => {
                    let _ = self.read_ident()?;
                    if self.peek() == Some(b'(') {
                        self.expect_byte(b'(')?;
                        let lo = u8::try_from(self.read_uint()?)
                            .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 808))?;
                        let hi = if self.peek() == Some(b'-') {
                            self.expect_byte(b'-')?;
                            u8::try_from(self.read_uint()?)
                                .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 808))?
                        } else {
                            lo
                        };
                        self.expect_byte(b')')?;
                        mods.xor_range = Some((lo, hi));
                    } else {
                        mods.xor_range = Some((0x00, 0xff));
                    }
                }
                _ => break,
            }
        }
        if !mods.ascii && !mods.wide {
            mods.ascii = true;
        }
        Ok(mods)
    }
}

fn hex_nibble(b: u8) -> Result<u8, TypedError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(TypedError::new(ErrorCode::ValidationFailed, 806)),
    }
}

/// Parse one or more YARA rules from `source`.
pub fn parse_ruleset(
    source: &str,
    max_rules: usize,
    max_strings_per_rule: usize,
) -> Result<Vec<ParsedRule>, TypedError> {
    let mut lex = Lexer::new(source);
    let mut rules = Vec::new();

    while lex.peek().is_some() {
        if rules.len() >= max_rules {
            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 810));
        }
        // Skip optional `private` / `global` modifiers or `import "..."`
        let (_, first) = lex.read_ident()?;
        if first == "import" {
            let _ = lex.read_quoted_bytes()?;
            continue;
        }
        let kw = if matches!(first, "private" | "global") {
            lex.read_ident()?.1
        } else {
            first
        };
        if kw != "rule" {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 811));
        }

        let (name_off, name) = lex.read_ident()?;
        let name_handle = Handle::from_raw_bytes(
            HandleKind::Sym,
            HandleLoc::FileOff(name_off as u64),
            name.as_bytes(),
        );

        // Optional `: tag1 tag2`
        if lex.peek() == Some(b':') {
            lex.expect_byte(b':')?;
            while lex.peek() != Some(b'{') {
                let _ = lex.read_ident()?;
            }
        }

        lex.expect_byte(b'{')?;
        let mut patterns = Vec::new();
        let mut condition: Option<CondExpr> = None;

        while lex.peek() != Some(b'}') {
            let (_, section) = lex.read_ident()?;
            lex.expect_byte(b':')?;
            match section {
                "meta" => {
                    // Parse and discard metadata key=value pairs (never emitted).
                    while let Some(next) = lex.peek() {
                        if next == b'}' {
                            break;
                        }
                        if matches!(lex.peek_ident(), Some("strings" | "condition")) {
                            break;
                        }
                        let _ = lex.read_ident()?;
                        lex.expect_byte(b'=')?;
                        match lex.peek() {
                            Some(b'"') => {
                                let _ = lex.read_quoted_bytes()?;
                            }
                            Some(b't' | b'f') => {
                                let _ = lex.read_ident()?;
                            }
                            _ => {
                                let _ = lex.read_uint()?;
                            }
                        }
                    }
                }
                "strings" => {
                    while lex.peek() == Some(b'$') {
                        if patterns.len() >= max_strings_per_rule {
                            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 812));
                        }
                        let id = lex.read_var_id(b'$')?;
                        lex.expect_byte(b'=')?;
                        let kind = match lex.peek() {
                            Some(b'"') => {
                                let bytes = lex.read_quoted_bytes()?;
                                let mods = lex.read_modifiers()?;
                                PatternKind::Text { bytes, mods }
                            }
                            Some(b'{') => {
                                let byte_regex = lex.read_hex_pattern()?;
                                PatternKind::Hex { byte_regex }
                            }
                            Some(b'/') => {
                                let (pattern, ci, dot_all) = lex.read_regex_literal()?;
                                let mods = lex.read_modifiers()?;
                                PatternKind::Regex {
                                    pattern,
                                    case_insensitive: ci || mods.nocase,
                                    dot_all,
                                    mods,
                                }
                            }
                            _ => return Err(TypedError::new(ErrorCode::ValidationFailed, 813)),
                        };
                        let index = u16::try_from(patterns.len())
                            .map_err(|_| TypedError::new(ErrorCode::SizeLimitExceeded, 812))?;
                        patterns.push(PatternDef { id, index, kind });
                    }
                }
                "condition" => {
                    condition = Some(parse_or(&mut lex)?);
                }
                _ => return Err(TypedError::new(ErrorCode::ValidationFailed, 814)),
            }
        }
        lex.expect_byte(b'}')?;
        let cond = condition.ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 815))?;
        rules.push(ParsedRule {
            index: rules.len() as u32,
            name_handle,
            patterns,
            condition: cond,
        });
    }

    Ok(rules)
}

fn parse_or(lex: &mut Lexer<'_>) -> Result<CondExpr, TypedError> {
    let mut lhs = parse_and(lex)?;
    while lex.peek_ident() == Some("or") {
        let _ = lex.read_ident()?;
        let rhs = parse_and(lex)?;
        lhs = CondExpr::Or(Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_and(lex: &mut Lexer<'_>) -> Result<CondExpr, TypedError> {
    let mut lhs = parse_not(lex)?;
    while lex.peek_ident() == Some("and") {
        let _ = lex.read_ident()?;
        let rhs = parse_not(lex)?;
        lhs = CondExpr::And(Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_not(lex: &mut Lexer<'_>) -> Result<CondExpr, TypedError> {
    if lex.peek_ident() == Some("not") {
        let _ = lex.read_ident()?;
        return Ok(CondExpr::Not(Box::new(parse_not(lex)?)));
    }
    parse_cmp(lex)
}

fn parse_cmp(lex: &mut Lexer<'_>) -> Result<CondExpr, TypedError> {
    let lhs = parse_add_sub(lex)?;
    lex.skip_ws_and_comments();
    let op = if lex.src[lex.pos..].starts_with("==") {
        lex.pos += 2;
        Some(CmpOp::Eq)
    } else if lex.src[lex.pos..].starts_with("!=") {
        lex.pos += 2;
        Some(CmpOp::Ne)
    } else if lex.src[lex.pos..].starts_with("<=") {
        lex.pos += 2;
        Some(CmpOp::Le)
    } else if lex.src[lex.pos..].starts_with(">=") {
        lex.pos += 2;
        Some(CmpOp::Ge)
    } else if lex.bytes.get(lex.pos) == Some(&b'<') {
        lex.pos += 1;
        Some(CmpOp::Lt)
    } else if lex.bytes.get(lex.pos) == Some(&b'>') {
        lex.pos += 1;
        Some(CmpOp::Gt)
    } else {
        None
    };
    if let Some(op) = op {
        let rhs = parse_add_sub(lex)?;
        Ok(CondExpr::Cmp(op, Box::new(lhs), Box::new(rhs)))
    } else {
        Ok(lhs)
    }
}

fn parse_add_sub(lex: &mut Lexer<'_>) -> Result<CondExpr, TypedError> {
    let mut lhs = parse_primary(lex)?;
    loop {
        match lex.peek() {
            Some(b'+') => {
                lex.pos += 1;
                let rhs = parse_primary(lex)?;
                lhs = CondExpr::Add(Box::new(lhs), Box::new(rhs));
            }
            Some(b'-') => {
                lex.pos += 1;
                let rhs = parse_primary(lex)?;
                lhs = CondExpr::Sub(Box::new(lhs), Box::new(rhs));
            }
            _ => break,
        }
    }
    Ok(lhs)
}

fn parse_pattern_set(lex: &mut Lexer<'_>) -> Result<PatternSet, TypedError> {
    if lex.peek_ident() == Some("them") {
        let _ = lex.read_ident()?;
        return Ok(PatternSet::Them);
    }
    lex.expect_byte(b'(')?;
    let mut list = Vec::new();
    let mut wildcard_prefix: Option<String> = None;
    loop {
        let id = lex.read_var_id(b'$')?;
        if lex.peek() == Some(b'*') {
            lex.pos += 1;
            wildcard_prefix = Some(id);
        } else {
            list.push(id);
        }
        if lex.peek() == Some(b',') {
            lex.pos += 1;
        } else {
            break;
        }
    }
    lex.expect_byte(b')')?;
    if let Some(pref) = wildcard_prefix {
        Ok(PatternSet::Prefix(pref))
    } else {
        Ok(PatternSet::List(list))
    }
}

fn parse_primary(lex: &mut Lexer<'_>) -> Result<CondExpr, TypedError> {
    match lex.peek() {
        Some(b'(') => {
            lex.pos += 1;
            let expr = parse_or(lex)?;
            lex.expect_byte(b')')?;
            Ok(expr)
        }
        Some(b'$') => Ok(CondExpr::PatternMatch(lex.read_var_id(b'$')?)),
        Some(b'#') => Ok(CondExpr::PatternCount(lex.read_var_id(b'#')?)),
        Some(b'@') => Ok(CondExpr::PatternOffset(lex.read_var_id(b'@')?)),
        Some(b'0'..=b'9') => {
            let n = lex.read_uint()?;
            if lex.peek_ident() == Some("of") {
                let _ = lex.read_ident()?;
                let set = parse_pattern_set(lex)?;
                return Ok(CondExpr::Quantifier {
                    min_required: Some(n as usize),
                    set,
                });
            }
            Ok(CondExpr::Int(n))
        }
        _ => {
            let (_, word) = lex.read_ident()?;
            match word {
                "true" => Ok(CondExpr::Bool(true)),
                "false" => Ok(CondExpr::Bool(false)),
                "filesize" => Ok(CondExpr::Filesize),
                "any" => {
                    let (_, of_kw) = lex.read_ident()?;
                    if of_kw != "of" {
                        return Err(TypedError::new(ErrorCode::ValidationFailed, 816));
                    }
                    let set = parse_pattern_set(lex)?;
                    Ok(CondExpr::Quantifier {
                        min_required: Some(1),
                        set,
                    })
                }
                "all" => {
                    let (_, of_kw) = lex.read_ident()?;
                    if of_kw != "of" {
                        return Err(TypedError::new(ErrorCode::ValidationFailed, 816));
                    }
                    let set = parse_pattern_set(lex)?;
                    Ok(CondExpr::Quantifier {
                        min_required: None,
                        set,
                    })
                }
                _ => Err(TypedError::new(ErrorCode::ValidationFailed, 817)),
            }
        }
    }
}
