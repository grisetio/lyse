#![forbid(unsafe_code)]

//! Deterministic `QF_BV` SMT-LIB2 generator and strict model/verdict parser.
//!
//! All emitted symbols are strictly `v<u16>`. All parsed outputs are closed
//! enums and numeric bitvector values (`u64`); raw solver text is never
//! returned to callers (INV-RED-1, INV-RED-5).

use core::fmt::Write as _;

use crate::expr::{BoolExpr, BvCmpOp, BvExpr, BvVarDecl, QueryError, SmtQuery, width_mask};

/// Closed satisfiability status returned by `z3`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SmtStatus {
    Sat = 1,
    Unsat = 2,
    Unknown = 3,
}

impl SmtStatus {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Sat),
            2 => Some(Self::Unsat),
            3 => Some(Self::Unknown),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sat => "sat",
            Self::Unsat => "unsat",
            Self::Unknown => "unknown",
        }
    }
}

/// Closed reason enum when a solver returns `unknown`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnknownReason {
    Timeout = 1,
    Memout = 2,
    Canceled = 3,
    Incomplete = 4,
    Other = 5,
}

impl UnknownReason {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Timeout),
            2 => Some(Self::Memout),
            3 => Some(Self::Canceled),
            4 => Some(Self::Incomplete),
            5 => Some(Self::Other),
            _ => None,
        }
    }

    /// Map a raw `z3` `:reason-unknown` line to a closed enum variant.
    /// Raw text is immediately discarded and never propagates (INV-RED-5).
    pub fn classify_raw(raw: &str) -> Self {
        let lower = raw.to_ascii_lowercase();
        if lower.contains("timeout") || lower.contains("rlimit") {
            Self::Timeout
        } else if lower.contains("memout") || lower.contains("memory") {
            Self::Memout
        } else if lower.contains("canceled") || lower.contains("interrupted") {
            Self::Canceled
        } else if lower.contains("incomplete") {
            Self::Incomplete
        } else {
            Self::Other
        }
    }
}

/// Concrete numeric bitvector assignment from a `sat` model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BvAssignment {
    pub var_id: u16,
    pub width: u8,
    pub value: u64,
}

/// Parse errors for SMT-LIB2 solver stdout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    UnexpectedStatus,
    MalformedSexpr,
    UnexpectedToken,
    UnknownVariable,
    InvalidBitVecLiteral,
    WidthMismatch,
    DuplicateAssignment,
}

/// Emit the SMT-LIB2 prelude, declarations, assertions, and `(check-sat)`
/// for a validated [`SmtQuery`].
pub fn emit_check_sat_script(
    query: &SmtQuery,
    produce_models: bool,
    timeout_ms: u32,
) -> Result<String, QueryError> {
    query.validate()?;
    let mut out = String::with_capacity(512);
    out.push_str("(set-option :print-success false)\n");
    if produce_models {
        out.push_str("(set-option :produce-models true)\n");
    }
    if timeout_ms > 0 {
        let _ = writeln!(out, "(set-option :timeout {timeout_ms})");
    }
    out.push_str("(set-logic QF_BV)\n");

    let mut sorted_vars: Vec<BvVarDecl> = query.vars().to_vec();
    sorted_vars.sort_by_key(|v| v.id);
    for v in &sorted_vars {
        let _ = writeln!(out, "(declare-const v{} (_ BitVec {}))", v.id, v.width);
    }

    match query {
        SmtQuery::BvEquivalence {
            preconditions,
            lhs,
            rhs,
            ..
        } => {
            for p in preconditions {
                out.push_str("(assert ");
                write_bool(&mut out, p);
                out.push_str(")\n");
            }
            out.push_str("(assert (not (= ");
            write_bv(&mut out, lhs);
            out.push(' ');
            write_bv(&mut out, rhs);
            out.push_str(")))\n");
        }
        SmtQuery::PathFeasibility { constraints, .. } => {
            for c in constraints {
                out.push_str("(assert ");
                write_bool(&mut out, c);
                out.push_str(")\n");
            }
        }
    }

    out.push_str("(check-sat)\n");
    Ok(out)
}

/// Emit a `(get-value (v0 v1 ...))` command for all declared variables in sorted order.
pub fn emit_get_value_cmd(vars: &[BvVarDecl]) -> String {
    let mut sorted: Vec<BvVarDecl> = vars.to_vec();
    sorted.sort_by_key(|v| v.id);
    let mut out = String::from("(get-value (");
    for (idx, v) in sorted.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let _ = write!(out, "v{}", v.id);
    }
    out.push_str("))\n");
    out
}

fn write_bv(out: &mut String, expr: &BvExpr) {
    match expr {
        BvExpr::Const { value, width } => {
            let masked = value & width_mask(*width);
            let _ = write!(out, "(_ bv{masked} {width})");
        }
        BvExpr::Var { id, .. } => {
            let _ = write!(out, "v{id}");
        }
        BvExpr::Unary { op, arg } => {
            let _ = write!(out, "({} ", op.smtlib_name());
            write_bv(out, arg);
            out.push(')');
        }
        BvExpr::Binary { op, lhs, rhs } => {
            let _ = write!(out, "({} ", op.smtlib_name());
            write_bv(out, lhs);
            out.push(' ');
            write_bv(out, rhs);
            out.push(')');
        }
        BvExpr::Extract { high, low, arg } => {
            let _ = write!(out, "((_ extract {high} {low}) ");
            write_bv(out, arg);
            out.push(')');
        }
        BvExpr::Concat { high, low } => {
            out.push_str("(concat ");
            write_bv(out, high);
            out.push(' ');
            write_bv(out, low);
            out.push(')');
        }
        BvExpr::ZeroExtend { extra_bits, arg } => {
            let _ = write!(out, "((_ zero_extend {extra_bits}) ");
            write_bv(out, arg);
            out.push(')');
        }
        BvExpr::SignExtend { extra_bits, arg } => {
            let _ = write!(out, "((_ sign_extend {extra_bits}) ");
            write_bv(out, arg);
            out.push(')');
        }
        BvExpr::Ite {
            cond,
            then_br,
            else_br,
        } => {
            out.push_str("(ite ");
            write_bool(out, cond);
            out.push(' ');
            write_bv(out, then_br);
            out.push(' ');
            write_bv(out, else_br);
            out.push(')');
        }
    }
}

fn write_bool(out: &mut String, expr: &BoolExpr) {
    match expr {
        BoolExpr::Const(true) => out.push_str("true"),
        BoolExpr::Const(false) => out.push_str("false"),
        BoolExpr::Not(inner) => {
            out.push_str("(not ");
            write_bool(out, inner);
            out.push(')');
        }
        BoolExpr::And(items) => {
            if items.len() == 1 {
                write_bool(out, &items[0]);
            } else {
                out.push_str("(and");
                for item in items {
                    out.push(' ');
                    write_bool(out, item);
                }
                out.push(')');
            }
        }
        BoolExpr::Or(items) => {
            if items.len() == 1 {
                write_bool(out, &items[0]);
            } else {
                out.push_str("(or");
                for item in items {
                    out.push(' ');
                    write_bool(out, item);
                }
                out.push(')');
            }
        }
        BoolExpr::Xor(a, b) => {
            out.push_str("(xor ");
            write_bool(out, a);
            out.push(' ');
            write_bool(out, b);
            out.push(')');
        }
        BoolExpr::Implies(a, b) => {
            out.push_str("(=> ");
            write_bool(out, a);
            out.push(' ');
            write_bool(out, b);
            out.push(')');
        }
        BoolExpr::Cmp { op, lhs, rhs } => {
            if *op == BvCmpOp::Ne {
                out.push_str("(not (= ");
                write_bv(out, lhs);
                out.push(' ');
                write_bv(out, rhs);
                out.push_str("))");
            } else {
                let name = match op {
                    BvCmpOp::Eq => "=",
                    BvCmpOp::Ne => unreachable!(),
                    BvCmpOp::Ult => "bvult",
                    BvCmpOp::Ule => "bvule",
                    BvCmpOp::Ugt => "bvugt",
                    BvCmpOp::Uge => "bvuge",
                    BvCmpOp::Slt => "bvslt",
                    BvCmpOp::Sle => "bvsle",
                    BvCmpOp::Sgt => "bvsgt",
                    BvCmpOp::Sge => "bvsge",
                };
                let _ = write!(out, "({name} ");
                write_bv(out, lhs);
                out.push(' ');
                write_bv(out, rhs);
                out.push(')');
            }
        }
    }
}

/// Parse the single status line returned by `(check-sat)`.
pub fn parse_status_line(line: &str) -> Result<SmtStatus, ParseError> {
    match line.trim() {
        "sat" => Ok(SmtStatus::Sat),
        "unsat" => Ok(SmtStatus::Unsat),
        "unknown" => Ok(SmtStatus::Unknown),
        _ => Err(ParseError::UnexpectedStatus),
    }
}

/// Parse a `z3` `(get-value ...)` S-expression response into bounded numeric assignments.
///
/// Accepts `#x<hex>`, `#b<bits>`, and `(_ bv<dec> <width>)` bitvector numerals.
pub fn parse_get_value_response(
    raw: &str,
    declared_vars: &[BvVarDecl],
) -> Result<Vec<BvAssignment>, ParseError> {
    let mut parser = SexprParser::new(raw);
    parser.expect_lparen()?;
    let mut results: Vec<BvAssignment> = Vec::with_capacity(declared_vars.len());

    while !parser.peek_rparen() {
        parser.expect_lparen()?;
        let sym = parser.read_atom()?;
        let var_id = parse_var_name(sym)?;
        let decl = declared_vars
            .iter()
            .find(|v| v.id == var_id)
            .ok_or(ParseError::UnknownVariable)?;
        if results.iter().any(|a| a.var_id == var_id) {
            return Err(ParseError::DuplicateAssignment);
        }

        let (val, width) = parser.read_bv_literal()?;
        if width != decl.width {
            return Err(ParseError::WidthMismatch);
        }
        parser.expect_rparen()?;

        results.push(BvAssignment {
            var_id,
            width,
            value: val & width_mask(width),
        });
    }

    parser.expect_rparen()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(ParseError::MalformedSexpr);
    }

    results.sort_by_key(|a| a.var_id);
    Ok(results)
}

fn parse_var_name(sym: &str) -> Result<u16, ParseError> {
    let rest = sym.strip_prefix('v').ok_or(ParseError::UnknownVariable)?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::UnknownVariable);
    }
    rest.parse::<u16>().map_err(|_| ParseError::UnknownVariable)
}

struct SexprParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> SexprParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn skip_ws(&mut self) {
        let bytes = self.src.as_bytes();
        while self.pos < bytes.len() {
            match bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                b';' => {
                    while self.pos < bytes.len() && bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                }
                _ => break,
            }
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek_byte(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.as_bytes().get(self.pos).copied()
    }

    fn peek_rparen(&mut self) -> bool {
        self.peek_byte() == Some(b')')
    }

    fn expect_lparen(&mut self) -> Result<(), ParseError> {
        if self.peek_byte() == Some(b'(') {
            self.pos += 1;
            Ok(())
        } else {
            Err(ParseError::MalformedSexpr)
        }
    }

    fn expect_rparen(&mut self) -> Result<(), ParseError> {
        if self.peek_byte() == Some(b')') {
            self.pos += 1;
            Ok(())
        } else {
            Err(ParseError::MalformedSexpr)
        }
    }

    fn read_atom(&mut self) -> Result<&'a str, ParseError> {
        self.skip_ws();
        let bytes = self.src.as_bytes();
        let start = self.pos;
        while self.pos < bytes.len() {
            match bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' | b'(' | b')' | b';' => break,
                _ => self.pos += 1,
            }
        }
        if self.pos == start {
            return Err(ParseError::UnexpectedToken);
        }
        Ok(&self.src[start..self.pos])
    }

    fn read_bv_literal(&mut self) -> Result<(u64, u8), ParseError> {
        match self.peek_byte() {
            Some(b'(') => {
                // (_ bv<dec> <width>)
                self.expect_lparen()?;
                if self.read_atom()? != "_" {
                    return Err(ParseError::InvalidBitVecLiteral);
                }
                let bv_tok = self.read_atom()?;
                let dec_str = bv_tok
                    .strip_prefix("bv")
                    .ok_or(ParseError::InvalidBitVecLiteral)?;
                let value = dec_str
                    .parse::<u64>()
                    .map_err(|_| ParseError::InvalidBitVecLiteral)?;
                let width_tok = self.read_atom()?;
                let width = width_tok
                    .parse::<u8>()
                    .map_err(|_| ParseError::InvalidBitVecLiteral)?;
                if width == 0 || width > 64 {
                    return Err(ParseError::InvalidBitVecLiteral);
                }
                self.expect_rparen()?;
                Ok((value, width))
            }
            Some(b'#') => {
                let atom = self.read_atom()?;
                if let Some(hex) = atom.strip_prefix("#x") {
                    if hex.is_empty() || hex.len() > 16 {
                        return Err(ParseError::InvalidBitVecLiteral);
                    }
                    let width = (hex.len() * 4) as u8;
                    let value =
                        u64::from_str_radix(hex, 16).map_err(|_| ParseError::InvalidBitVecLiteral)?;
                    Ok((value, width))
                } else if let Some(bits) = atom.strip_prefix("#b") {
                    if bits.is_empty() || bits.len() > 64 {
                        return Err(ParseError::InvalidBitVecLiteral);
                    }
                    let width = bits.len() as u8;
                    let value =
                        u64::from_str_radix(bits, 2).map_err(|_| ParseError::InvalidBitVecLiteral)?;
                    Ok((value, width))
                } else {
                    Err(ParseError::InvalidBitVecLiteral)
                }
            }
            _ => Err(ParseError::InvalidBitVecLiteral),
        }
    }
}
