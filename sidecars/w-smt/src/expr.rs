#![forbid(unsafe_code)]

//! Closed bitvector (`QF_BV`) expression AST and query types for `w-smt`.
//!
//! Variables are strictly numeric IDs (`v0`, `v1`, ...). No target-derived text
//! or arbitrary SMT-LIB2 strings can ever enter a query (INV-RED-1, INV-RED-2).

use core::fmt;

/// Maximum number of bitvector variables in a single query.
pub const MAX_VARS: usize = 64;
/// Maximum number of assertions / preconditions in a single query.
pub const MAX_ASSERTIONS: usize = 256;
/// Maximum nesting depth of any expression tree.
pub const MAX_EXPR_DEPTH: usize = 64;
/// Maximum total AST nodes across a query.
pub const MAX_EXPR_NODES: usize = 4096;
/// Maximum number of operands in a single `And` or `Or` node.
pub const MAX_BOOL_ARITY: usize = 128;
/// Minimum bitvector width supported by the closed schema.
pub const MIN_BV_WIDTH: u8 = 1;
/// Maximum bitvector width supported by the closed schema (fits in `u64`).
pub const MAX_BV_WIDTH: u8 = 64;

/// Validation error for closed SMT queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryError {
    TooManyVars,
    DuplicateVar(u16),
    UndeclaredVar(u16),
    VarWidthMismatch(u16),
    InvalidWidth(u8),
    TooManyAssertions,
    DepthLimitExceeded,
    NodeLimitExceeded,
    EmptyBoolList,
    BoolArityExceeded,
    WidthMismatch { lhs: u8, rhs: u8 },
    InvalidExtract { high: u8, low: u8, arg_width: u8 },
    ConcatOverflow { lhs: u8, rhs: u8 },
    ExtendOverflow { base: u8, extra: u8 },
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyVars => f.write_str("variable count exceeds MAX_VARS"),
            Self::DuplicateVar(id) => write!(f, "duplicate variable id v{id}"),
            Self::UndeclaredVar(id) => write!(f, "undeclared variable id v{id}"),
            Self::VarWidthMismatch(id) => write!(f, "variable v{id} width does not match declaration"),
            Self::InvalidWidth(w) => write!(f, "bitvector width {w} outside 1..=64"),
            Self::TooManyAssertions => f.write_str("assertion count exceeds MAX_ASSERTIONS"),
            Self::DepthLimitExceeded => f.write_str("expression nesting exceeds MAX_EXPR_DEPTH"),
            Self::NodeLimitExceeded => f.write_str("expression node count exceeds MAX_EXPR_NODES"),
            Self::EmptyBoolList => f.write_str("boolean conjunction/disjunction must not be empty"),
            Self::BoolArityExceeded => f.write_str("boolean arity exceeds MAX_BOOL_ARITY"),
            Self::WidthMismatch { lhs, rhs } => {
                write!(f, "bitvector width mismatch: {lhs} vs {rhs}")
            }
            Self::InvalidExtract {
                high,
                low,
                arg_width,
            } => write!(
                f,
                "invalid extract [{high}:{low}] from {arg_width}-bit vector"
            ),
            Self::ConcatOverflow { lhs, rhs } => {
                write!(f, "concat width {lhs} + {rhs} exceeds 64 bits")
            }
            Self::ExtendOverflow { base, extra } => {
                write!(f, "extend width {base} + {extra} exceeds 64 bits")
            }
        }
    }
}

impl std::error::Error for QueryError {}

/// Bitmask for a validated width `1..=64`.
#[inline]
pub const fn width_mask(width: u8) -> u64 {
    if width >= 64 {
        u64::MAX
    } else if width == 0 {
        0
    } else {
        (1u64 << width) - 1
    }
}

/// Declaration of one symbolic bitvector variable `v<id>` of width `1..=64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BvVarDecl {
    pub id: u16,
    pub width: u8,
}

/// Closed unary bitvector operators in `QF_BV`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BvUnaryOp {
    Not = 1,
    Neg = 2,
}

impl BvUnaryOp {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Not),
            2 => Some(Self::Neg),
            _ => None,
        }
    }

    pub const fn smtlib_name(self) -> &'static str {
        match self {
            Self::Not => "bvnot",
            Self::Neg => "bvneg",
        }
    }
}

/// Closed binary bitvector operators in `QF_BV`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BvBinaryOp {
    Add = 1,
    Sub = 2,
    Mul = 3,
    UDiv = 4,
    URem = 5,
    SDiv = 6,
    SRem = 7,
    And = 8,
    Or = 9,
    Xor = 10,
    Shl = 11,
    LShr = 12,
    AShr = 13,
}

impl BvBinaryOp {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Add),
            2 => Some(Self::Sub),
            3 => Some(Self::Mul),
            4 => Some(Self::UDiv),
            5 => Some(Self::URem),
            6 => Some(Self::SDiv),
            7 => Some(Self::SRem),
            8 => Some(Self::And),
            9 => Some(Self::Or),
            10 => Some(Self::Xor),
            11 => Some(Self::Shl),
            12 => Some(Self::LShr),
            13 => Some(Self::AShr),
            _ => None,
        }
    }

    pub const fn smtlib_name(self) -> &'static str {
        match self {
            Self::Add => "bvadd",
            Self::Sub => "bvsub",
            Self::Mul => "bvmul",
            Self::UDiv => "bvudiv",
            Self::URem => "bvurem",
            Self::SDiv => "bvsdiv",
            Self::SRem => "bvsrem",
            Self::And => "bvand",
            Self::Or => "bvor",
            Self::Xor => "bvxor",
            Self::Shl => "bvshl",
            Self::LShr => "bvlshr",
            Self::AShr => "bvashr",
        }
    }
}

/// Closed bitvector comparison predicates in `QF_BV`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BvCmpOp {
    Eq = 1,
    Ne = 2,
    Ult = 3,
    Ule = 4,
    Ugt = 5,
    Uge = 6,
    Slt = 7,
    Sle = 8,
    Sgt = 9,
    Sge = 10,
}

impl BvCmpOp {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Eq),
            2 => Some(Self::Ne),
            3 => Some(Self::Ult),
            4 => Some(Self::Ule),
            5 => Some(Self::Ugt),
            6 => Some(Self::Uge),
            7 => Some(Self::Slt),
            8 => Some(Self::Sle),
            9 => Some(Self::Sgt),
            10 => Some(Self::Sge),
            _ => None,
        }
    }
}

/// Closed bitvector expression AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BvExpr {
    Const {
        value: u64,
        width: u8,
    },
    Var {
        id: u16,
        width: u8,
    },
    Unary {
        op: BvUnaryOp,
        arg: Box<BvExpr>,
    },
    Binary {
        op: BvBinaryOp,
        lhs: Box<BvExpr>,
        rhs: Box<BvExpr>,
    },
    Extract {
        high: u8,
        low: u8,
        arg: Box<BvExpr>,
    },
    Concat {
        high: Box<BvExpr>,
        low: Box<BvExpr>,
    },
    ZeroExtend {
        extra_bits: u8,
        arg: Box<BvExpr>,
    },
    SignExtend {
        extra_bits: u8,
        arg: Box<BvExpr>,
    },
    Ite {
        cond: Box<BoolExpr>,
        then_br: Box<BvExpr>,
        else_br: Box<BvExpr>,
    },
}

/// Closed boolean expression AST over bitvector comparisons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoolExpr {
    Const(bool),
    Not(Box<BoolExpr>),
    And(Vec<BoolExpr>),
    Or(Vec<BoolExpr>),
    Xor(Box<BoolExpr>, Box<BoolExpr>),
    Implies(Box<BoolExpr>, Box<BoolExpr>),
    Cmp {
        op: BvCmpOp,
        lhs: Box<BvExpr>,
        rhs: Box<BvExpr>,
    },
}

/// Closed query types supported by `w-smt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmtQuery {
    /// Checks whether `preconditions => (lhs == rhs)` holds for all variable assignments.
    ///
    /// Asserts `preconditions` and `(not (= lhs rhs))`:
    /// - `Unsat`: equivalent on the constrained domain.
    /// - `Sat`: non-equivalent, with a numeric counterexample assignment.
    /// - `Unknown`: solver could not decide within resource limits.
    BvEquivalence {
        vars: Vec<BvVarDecl>,
        preconditions: Vec<BoolExpr>,
        lhs: BvExpr,
        rhs: BvExpr,
    },
    /// Checks whether a conjunction of path constraints is satisfiable.
    ///
    /// - `Sat`: path is feasible, with a numeric witnessing assignment.
    /// - `Unsat`: path is infeasible (dead branch).
    /// - `Unknown`: solver could not decide within resource limits.
    PathFeasibility {
        vars: Vec<BvVarDecl>,
        constraints: Vec<BoolExpr>,
    },
}

impl SmtQuery {
    /// Return the variable declarations for this query.
    pub fn vars(&self) -> &[BvVarDecl] {
        match self {
            Self::BvEquivalence { vars, .. } | Self::PathFeasibility { vars, .. } => vars,
        }
    }

    /// Strictly validate every variable, width, depth cap, and node cap.
    pub fn validate(&self) -> Result<(), QueryError> {
        let vars = self.vars();
        if vars.len() > MAX_VARS {
            return Err(QueryError::TooManyVars);
        }
        let mut seen: Vec<(u16, u8)> = Vec::with_capacity(vars.len());
        for &v in vars {
            if !(MIN_BV_WIDTH..=MAX_BV_WIDTH).contains(&v.width) {
                return Err(QueryError::InvalidWidth(v.width));
            }
            if seen.iter().any(|&(id, _)| id == v.id) {
                return Err(QueryError::DuplicateVar(v.id));
            }
            seen.push((v.id, v.width));
        }

        let mut nodes = 0usize;
        match self {
            Self::BvEquivalence {
                preconditions,
                lhs,
                rhs,
                ..
            } => {
                if preconditions.len() > MAX_ASSERTIONS {
                    return Err(QueryError::TooManyAssertions);
                }
                for p in preconditions {
                    validate_bool(p, &seen, 0, &mut nodes)?;
                }
                let lw = validate_bv(lhs, &seen, 0, &mut nodes)?;
                let rw = validate_bv(rhs, &seen, 0, &mut nodes)?;
                if lw != rw {
                    return Err(QueryError::WidthMismatch { lhs: lw, rhs: rw });
                }
            }
            Self::PathFeasibility { constraints, .. } => {
                if constraints.len() > MAX_ASSERTIONS {
                    return Err(QueryError::TooManyAssertions);
                }
                for c in constraints {
                    validate_bool(c, &seen, 0, &mut nodes)?;
                }
            }
        }
        Ok(())
    }
}

fn bump_node(depth: usize, nodes: &mut usize) -> Result<(), QueryError> {
    if depth >= MAX_EXPR_DEPTH {
        return Err(QueryError::DepthLimitExceeded);
    }
    *nodes = nodes.saturating_add(1);
    if *nodes > MAX_EXPR_NODES {
        return Err(QueryError::NodeLimitExceeded);
    }
    Ok(())
}

fn validate_bv(
    expr: &BvExpr,
    vars: &[(u16, u8)],
    depth: usize,
    nodes: &mut usize,
) -> Result<u8, QueryError> {
    bump_node(depth, nodes)?;
    match expr {
        BvExpr::Const { width, .. } => {
            if !(MIN_BV_WIDTH..=MAX_BV_WIDTH).contains(width) {
                return Err(QueryError::InvalidWidth(*width));
            }
            Ok(*width)
        }
        BvExpr::Var { id, width } => {
            if !(MIN_BV_WIDTH..=MAX_BV_WIDTH).contains(width) {
                return Err(QueryError::InvalidWidth(*width));
            }
            match vars.iter().find(|&&(vid, _)| vid == *id) {
                None => Err(QueryError::UndeclaredVar(*id)),
                Some(&(_, decl_w)) if decl_w != *width => Err(QueryError::VarWidthMismatch(*id)),
                Some(_) => Ok(*width),
            }
        }
        BvExpr::Unary { arg, .. } => validate_bv(arg, vars, depth + 1, nodes),
        BvExpr::Binary { lhs, rhs, .. } => {
            let lw = validate_bv(lhs, vars, depth + 1, nodes)?;
            let rw = validate_bv(rhs, vars, depth + 1, nodes)?;
            if lw != rw {
                return Err(QueryError::WidthMismatch { lhs: lw, rhs: rw });
            }
            Ok(lw)
        }
        BvExpr::Extract { high, low, arg } => {
            let aw = validate_bv(arg, vars, depth + 1, nodes)?;
            if low > high || *high >= aw {
                return Err(QueryError::InvalidExtract {
                    high: *high,
                    low: *low,
                    arg_width: aw,
                });
            }
            Ok(high - low + 1)
        }
        BvExpr::Concat { high, low } => {
            let hw = validate_bv(high, vars, depth + 1, nodes)?;
            let lw = validate_bv(low, vars, depth + 1, nodes)?;
            let total = hw.saturating_add(lw);
            if total > MAX_BV_WIDTH {
                return Err(QueryError::ConcatOverflow { lhs: hw, rhs: lw });
            }
            Ok(total)
        }
        BvExpr::ZeroExtend { extra_bits, arg } | BvExpr::SignExtend { extra_bits, arg } => {
            let aw = validate_bv(arg, vars, depth + 1, nodes)?;
            let total = aw.saturating_add(*extra_bits);
            if total > MAX_BV_WIDTH {
                return Err(QueryError::ExtendOverflow {
                    base: aw,
                    extra: *extra_bits,
                });
            }
            Ok(total)
        }
        BvExpr::Ite {
            cond,
            then_br,
            else_br,
        } => {
            validate_bool(cond, vars, depth + 1, nodes)?;
            let tw = validate_bv(then_br, vars, depth + 1, nodes)?;
            let ew = validate_bv(else_br, vars, depth + 1, nodes)?;
            if tw != ew {
                return Err(QueryError::WidthMismatch { lhs: tw, rhs: ew });
            }
            Ok(tw)
        }
    }
}

fn validate_bool(
    expr: &BoolExpr,
    vars: &[(u16, u8)],
    depth: usize,
    nodes: &mut usize,
) -> Result<(), QueryError> {
    bump_node(depth, nodes)?;
    match expr {
        BoolExpr::Const(_) => Ok(()),
        BoolExpr::Not(inner) => validate_bool(inner, vars, depth + 1, nodes),
        BoolExpr::And(items) | BoolExpr::Or(items) => {
            if items.is_empty() {
                return Err(QueryError::EmptyBoolList);
            }
            if items.len() > MAX_BOOL_ARITY {
                return Err(QueryError::BoolArityExceeded);
            }
            for item in items {
                validate_bool(item, vars, depth + 1, nodes)?;
            }
            Ok(())
        }
        BoolExpr::Xor(a, b) | BoolExpr::Implies(a, b) => {
            validate_bool(a, vars, depth + 1, nodes)?;
            validate_bool(b, vars, depth + 1, nodes)
        }
        BoolExpr::Cmp { lhs, rhs, .. } => {
            let lw = validate_bv(lhs, vars, depth + 1, nodes)?;
            let rw = validate_bv(rhs, vars, depth + 1, nodes)?;
            if lw != rw {
                return Err(QueryError::WidthMismatch { lhs: lw, rhs: rw });
            }
            Ok(())
        }
    }
}
