#![forbid(unsafe_code)]

//! Deterministic cleanup of a translated C token stream (closed Token IR only).
//!
//! Optimized and SIMD code decompiles to pseudocode full of noise that carries no meaning: dozens
//! of declarations for stack slots the body never touches, `x + 0` identities, and stacked
//! identical casts. Optimized integer code also comes out in idioms that hide what it computes:
//! rotates spelled as two shifts, range checks spelled as unsigned wrap-around, and 64-bit
//! constants spelled as negated hex. [`simplify_tokens`] removes the noise and rewrites those
//! idioms in place.
//!
//! Every token it emits is a closed variant: a token copied from the input, a structural keyword,
//! operator, punctuation, or space, a [`Token::Number`] with a width in `1..=64`, or a
//! [`Token::SafeToken`] found by exact lookup in the host allowlist (`rotl64` and friends). The
//! output therefore passes [`Token::validate`] whenever the input does (INV-RED-1..4).
//!
//! Every rewrite preserves the meaning of the C program under C17 on LP64. When the token stream
//! does not prove a rewrite safe (an ambiguous cast or call, a line that may not be a declaration,
//! a local whose type is not proven), the tokens stay.
//!
//! The rewrites, applied until none fires, then followed by declaration pruning:
//!
//! 1. Identical adjacent casts collapse: `(unsigned int)(unsigned int)v1` becomes
//!    `(unsigned int)v1`. Distinct casts such as `(unsigned int)(int)v1` stay.
//! 2. Trivial identities fold: `E + 0`, `E - 0`, `E ^ 0`, and `E | 0` become `E` when the `0` is the
//!    whole right operand. `<< 0`, `>> 0`, `& 0`, `* 0`, comparisons, and compound assignments
//!    are never touched.
//! 3. Parentheses around a single local or number go when the context cannot read them as a call,
//!    a cast, or a control-statement header: `x = (v1);` becomes `x = v1;`.
//! 4. Negated hex constants in proven unsigned contexts become the unsigned value they convert
//!    to: with `uint64_t v0`, `v0 * -0x61c8864e7a143579` becomes `v0 * 0x9e3779b185ebca87`.
//! 5. Unsigned wrap-around range checks become plain comparisons: with `uint64_t v30`,
//!    `v30 - 0x41 <= 0xffffffffffffffbf` becomes `(v30 == 0 || v30 > 0x40)`.
//! 6. Rotates become calls to the `calc` built-ins: with `uint64_t v3`, `v3 * 0x80000 | v3 >> 0x2d`
//!    becomes `rotl64(v3, 19)`.
//! 7. Unused declarations in the function's leading declaration block go: `char v57 [16];` is
//!    removed when `v57` appears nowhere else. Declarations with an initializer, parameters, and
//!    any line that is not plainly a declaration stay.
//!
//! Rewrites 4 to 6 rely on proven integer types. A local's type is proven only when the stream
//! holds exactly one declaration of it (a parameter or a declaration statement) whose shape is
//! `<specifiers> v<N>` with no pointer, array, or typedef. Only `uint32_t`/`unsigned int` and
//! `uint64_t`/`unsigned long`/`size_t`/`uintptr_t` qualify: narrower unsigned types promote to
//! signed `int`, and signed types overflow instead of wrapping.

use std::collections::HashMap;

use lyse_proto::token::{
    DiagCode, Keyword, Layout, Operator, Punct, Radix, Token, lookup_safe_token,
};

/// Upper bound on rewrite rounds. Each round either removes tokens or rewrites an idiom into a form
/// no rewrite matches again, so the loop settles quickly; the bound only caps the work on
/// adversarial input.
const MAX_ROUNDS: usize = 16;

/// Simplify a translated C token stream in place.
pub fn simplify_tokens(tokens: &mut Vec<Token>) {
    for _ in 0..MAX_ROUNDS {
        let mut changed = collapse_identical_casts(tokens);
        changed |= fold_trivial_identities(tokens);
        changed |= drop_redundant_parens(tokens);
        changed |= normalize_negative_hex(tokens);
        changed |= simplify_wrap_range_checks(tokens);
        changed |= recognize_rotates(tokens);
        if !changed {
            break;
        }
    }
    prune_unused_declarations(tokens);
}

// ===========================================================================
// Token classes
// ===========================================================================

const SP: Token = Token::Layout(Layout::Space);

/// Keywords that can spell a type in a cast or a declaration.
fn is_type_keyword(k: Keyword) -> bool {
    use Keyword::*;
    matches!(
        k,
        Struct
            | Union
            | Enum
            | Const
            | Volatile
            | Signed
            | Unsigned
            | Void
            | Bool
            | Char
            | Short
            | Int
            | Long
            | Int8
            | Int16
            | Int32
            | Int64
            | Uint8
            | Uint16
            | Uint32
            | Uint64
            | SizeT
            | SsizeT
            | IntptrT
            | UintptrT
            | Float
            | Double
    )
}

/// A token that may appear inside a type name: type keywords, type and symbol names, and `*`.
fn is_typeish(t: &Token) -> bool {
    match *t {
        Token::Keyword(k) => is_type_keyword(k),
        Token::TypeRef { .. } | Token::SymRef(_) | Token::SafeToken(_) => true,
        Token::Operator(Operator::Deref | Operator::Mul) => true,
        Token::Layout(Layout::Space) => true,
        _ => false,
    }
}

/// A token that only a type name can hold: a type keyword or a type handle.
fn is_type_anchor(t: &Token) -> bool {
    match *t {
        Token::Keyword(k) => is_type_keyword(k),
        Token::TypeRef { .. } => true,
        _ => false,
    }
}

/// Binary precedence of an operator, higher binds tighter; `None` for non-binary operators.
fn binary_precedence(op: Operator) -> Option<u8> {
    use Operator::*;
    Some(match op {
        Mul | Div | Mod => 13,
        Add | Sub => 12,
        Shl | Shr => 11,
        Lt | Le | Gt | Ge => 10,
        Eq | Ne => 9,
        BitAnd => 8,
        BitXor => 7,
        BitOr => 6,
        LogAnd => 5,
        LogOr => 4,
        Question => 3,
        _ => return None,
    })
}

// ===========================================================================
// Stream navigation
// ===========================================================================

/// Index of the nearest token before `i` that is not a space.
fn prev_sig(t: &[Token], i: usize) -> Option<usize> {
    (0..i).rev().find(|&j| t[j] != SP)
}

/// Index of the nearest token after `i` that is not a space.
fn next_sig(t: &[Token], i: usize) -> Option<usize> {
    (i + 1..t.len()).find(|&j| t[j] != SP)
}

/// Paren structure of one stream: the partner of every matched `(` and `)`, and whether each
/// token lies inside a `sizeof ( ... )` operand.
struct Parens {
    partner: Vec<Option<usize>>,
    in_sizeof: Vec<bool>,
}

impl Parens {
    fn new(t: &[Token]) -> Self {
        let mut partner = vec![None; t.len()];
        let mut in_sizeof = vec![false; t.len()];
        // (index of `(`, opened by `sizeof`)
        let mut stack: Vec<(usize, bool)> = Vec::new();
        let mut sizeof_depth = 0usize;
        for (i, tok) in t.iter().enumerate() {
            in_sizeof[i] = sizeof_depth > 0;
            match tok {
                Token::Punct(Punct::LParen) => {
                    let by_sizeof = matches!(
                        prev_sig(t, i).map(|p| t[p]),
                        Some(Token::Keyword(Keyword::Sizeof))
                    );
                    if by_sizeof {
                        sizeof_depth += 1;
                    }
                    stack.push((i, by_sizeof));
                }
                Token::Punct(Punct::RParen) => {
                    if let Some((open, by_sizeof)) = stack.pop() {
                        partner[open] = Some(i);
                        partner[i] = Some(open);
                        if by_sizeof {
                            sizeof_depth -= 1;
                        }
                    }
                }
                _ => {}
            }
        }
        Self { partner, in_sizeof }
    }

    /// The `( ... )` group at `open..=close` holds a type name: only type tokens, at least one
    /// of which is a type keyword or handle, or a trailing `*` (`(T *)` cannot be an expression).
    fn cast_content(t: &[Token], open: usize, close: usize) -> bool {
        let inner = &t[open + 1..close];
        if inner.iter().all(|x| *x == SP) || !inner.iter().all(is_typeish) {
            return false;
        }
        inner.iter().any(is_type_anchor)
            || matches!(
                inner.iter().rev().find(|x| **x != SP),
                Some(Token::Operator(Operator::Deref | Operator::Mul))
            )
    }

    /// The token at `i` ends an operand: a name, a literal, `]`, or the `)` of a call or a
    /// parenthesized expression. A `)` that closes a type-like group or a control-statement
    /// header does not.
    fn is_operand_end(&self, t: &[Token], i: usize) -> bool {
        match t[i] {
            Token::Local(_)
            | Token::Number { .. }
            | Token::StrRef(_)
            | Token::SymRef(_)
            | Token::SafeToken(_)
            | Token::FnRef(_)
            | Token::DataRef(_)
            | Token::FieldRef { .. }
            | Token::Keyword(Keyword::True | Keyword::False | Keyword::Null)
            | Token::Punct(Punct::RBracket) => true,
            Token::Punct(Punct::RParen) => {
                let Some(open) = self.partner[i] else {
                    return false;
                };
                if Self::cast_content(t, open, i) {
                    return false;
                }
                !matches!(
                    prev_sig(t, open).map(|p| t[p]),
                    Some(Token::Keyword(
                        Keyword::If | Keyword::While | Keyword::For | Keyword::Switch
                    ))
                )
            }
            _ => false,
        }
    }

    /// The `(` at `open` starts a cast: its group holds a type name, and the token before it
    /// neither ends an operand (a call) nor is `sizeof` (`sizeof (T)`).
    fn cast_close(&self, t: &[Token], open: usize) -> Option<usize> {
        if t[open] != Token::Punct(Punct::LParen) {
            return None;
        }
        let close = self.partner[open]?;
        if !Self::cast_content(t, open, close) {
            return None;
        }
        match prev_sig(t, open) {
            Some(p) if t[p] == Token::Keyword(Keyword::Sizeof) => None,
            Some(p) if self.is_operand_end(t, p) => None,
            _ => Some(close),
        }
    }
}

/// Removing tokens would leave the number at `kept` directly against the operator at `next`.
///
/// Tokens render by concatenation, and C reads `0x1e` followed by `-1` as one malformed
/// preprocessing number (`0x1e-1`), so a number never becomes adjacent to an operator.
fn number_meets_operator(t: &[Token], kept: usize, next: usize) -> bool {
    matches!(t[kept], Token::Number { .. }) && matches!(t.get(next), Some(Token::Operator(_)))
}

/// Drop every token whose `remove` flag is set. Returns true when any was dropped.
fn compact(tokens: &mut Vec<Token>, remove: &[bool]) -> bool {
    if !remove.iter().any(|&r| r) {
        return false;
    }
    let mut flags = remove.iter();
    tokens.retain(|_| !flags.next().copied().unwrap_or(false));
    true
}

// ===========================================================================
// Rewrites
// ===========================================================================

/// `(T)(T)x` -> `(T)x` for two adjacent casts with identical token sequences.
fn collapse_identical_casts(tokens: &mut Vec<Token>) -> bool {
    let t: &[Token] = tokens;
    let parens = Parens::new(t);
    let mut remove = vec![false; t.len()];
    for open in 0..t.len() {
        let Some(close) = parens.cast_close(t, open) else {
            continue;
        };
        let Some(open2) = next_sig(t, close) else {
            continue;
        };
        if t[open2] != Token::Punct(Punct::LParen) {
            continue;
        }
        let Some(close2) = parens.partner[open2] else {
            continue;
        };
        if t[open + 1..close] != t[open2 + 1..close2] {
            continue;
        }
        // The second group is a type name too, so it casts whatever follows; a brace would make
        // it a compound literal instead.
        match next_sig(t, close2).map(|n| t[n]) {
            None | Some(Token::Punct(Punct::LBrace)) => continue,
            Some(_) => {}
        }
        remove[close + 1..=close2].fill(true);
    }
    compact(tokens, &remove)
}

/// The stream may hold floating-point values, where `x + 0` is not `x` (`-0.0 + 0 == +0.0`).
fn may_hold_floats(t: &[Token]) -> bool {
    t.iter().any(|x| {
        matches!(
            x,
            Token::Keyword(Keyword::Float | Keyword::Double)
                | Token::Diag(DiagCode::FloatingPointOmitted | DiagCode::SimdOmitted)
        )
    })
}

/// `E + 0`, `E - 0`, `E ^ 0`, `E | 0` -> `E`, where the literal `0` is the operator's whole right
/// operand.
///
/// The token after the `0` must close the expression or be a binary operator of the same or
/// lower precedence. All four operators are left-associative, so `E op 0` is then a complete
/// node of the parse tree and replacing it with `E` changes no other node. Only `sizeof` can
/// observe the integer promotion the identity performs, so operands of `sizeof` are skipped.
fn fold_trivial_identities(tokens: &mut Vec<Token>) -> bool {
    let t: &[Token] = tokens;
    let parens = Parens::new(t);
    let floats = may_hold_floats(t);
    let mut remove = vec![false; t.len()];
    for i in 0..t.len() {
        let Token::Operator(op) = t[i] else { continue };
        let prec = match op {
            Operator::Add if !floats => 12,
            Operator::Sub => 12,
            Operator::BitXor => 7,
            Operator::BitOr => 6,
            _ => continue,
        };
        if parens.in_sizeof[i] {
            continue;
        }
        let Some(p) = prev_sig(t, i) else { continue };
        if !parens.is_operand_end(t, p) {
            continue;
        }
        // Guard unary `+0` / `-0` after non-keyword typedef casts like `(int128_t)-0`
        // or `(typedef_sym)+0`, whose inner tokens are all typeish (`SafeToken` / `SymRef`).
        if after_typedef_cast(t, &parens, op, p) {
            continue;
        }
        let Some(z) = next_sig(t, i) else { continue };
        if !matches!(t[z], Token::Number { value: 0, .. }) {
            continue;
        }
        let closes = match next_sig(t, z).map(|n| t[n]) {
            Some(Token::Punct(
                Punct::Semi
                | Punct::Comma
                | Punct::RParen
                | Punct::RBracket
                | Punct::RBrace
                | Punct::Colon,
            )) => true,
            Some(Token::Operator(next)) => binary_precedence(next).is_some_and(|n| n <= prec),
            _ => false,
        };
        if closes && !number_meets_operator(t, p, z + 1) {
            remove[p + 1..=z].fill(true);
        }
    }
    compact(tokens, &remove)
}

/// `(v1)` -> `v1` and `(5)` -> `5` where the parentheses group a lone primary expression.
///
/// The token before the `(` must be an operator, `(`, `[`, `,`, `return ` (with its space), or
/// the `)` of a cast, so the group cannot be a call, a cast, or a statement header. The token
/// after the `)` must close the expression or be a binary or assignment operator, so no postfix
/// operator changes meaning. Tokens render by concatenation; an operator next to a name or a
/// number always reads back as the same tokens.
fn drop_redundant_parens(tokens: &mut Vec<Token>) -> bool {
    let t: &[Token] = tokens;
    let parens = Parens::new(t);
    let mut remove = vec![false; t.len()];
    for open in 0..t.len().saturating_sub(2) {
        let close = open + 2;
        if t[open] != Token::Punct(Punct::LParen)
            || t[close] != Token::Punct(Punct::RParen)
            || !matches!(t[open + 1], Token::Local(_) | Token::Number { .. })
            || remove[open]
        {
            continue;
        }
        let Some(p) = prev_sig(t, open) else { continue };
        let before_ok = match t[p] {
            Token::Punct(Punct::LParen | Punct::LBracket | Punct::Comma) => true,
            Token::Punct(Punct::RParen) => {
                parens.partner[p].is_some_and(|o| parens.cast_close(t, o) == Some(p))
            }
            Token::Keyword(Keyword::Return) => p + 1 < open,
            Token::Operator(o) => !matches!(
                o,
                Operator::Dot | Operator::Arrow | Operator::Inc | Operator::Dec
            ),
            _ => false,
        };
        if !before_ok {
            continue;
        }
        let after_ok = match next_sig(t, close).map(|n| t[n]) {
            Some(Token::Punct(
                Punct::Semi | Punct::Comma | Punct::RParen | Punct::RBracket | Punct::RBrace,
            )) => true,
            Some(Token::Operator(o)) => {
                binary_precedence(o).is_some()
                    || matches!(
                        o,
                        Operator::Assign
                            | Operator::AddAssign
                            | Operator::SubAssign
                            | Operator::MulAssign
                            | Operator::DivAssign
                            | Operator::ModAssign
                            | Operator::BitAndAssign
                            | Operator::BitOrAssign
                            | Operator::BitXorAssign
                            | Operator::ShlAssign
                            | Operator::ShrAssign
                    )
            }
            _ => false,
        };
        if after_ok && !number_meets_operator(t, open + 1, close + 1) {
            remove[open] = true;
            remove[close] = true;
        }
    }
    compact(tokens, &remove)
}

// ===========================================================================
// Proven integer types
// ===========================================================================

/// An integer type as C17 on LP64 lays it out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IntType {
    width: u8,
    unsigned: bool,
}

/// The type one declaration gives its local.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VarType {
    Int(IntType),
    /// A pointer, array, struct, typedef, floating-point, or ambiguous declaration.
    Unknown,
}

impl VarType {
    /// The width of an unsigned type whose arithmetic wraps without promotion to `int`.
    fn wrapping_width(self) -> Option<u8> {
        match self {
            Self::Int(IntType {
                width: w @ (32 | 64),
                unsigned: true,
            }) => Some(w),
            _ => None,
        }
    }
}

/// What one declaration site says about one local.
#[derive(Clone, Copy, Debug)]
struct DeclSite {
    id: u32,
    ty: VarType,
    volatile: bool,
}

/// What the whole stream proves about one local.
#[derive(Clone, Copy, Debug, Default)]
struct VarInfo {
    decls: usize,
    volatile: bool,
    ty: Option<VarType>,
}

/// The type a run of declaration specifiers (or the inside of a cast) spells, and whether it is
/// `volatile`. Anything that is not plainly an integer type is [`VarType::Unknown`].
fn specifier_type<'a>(specs: impl IntoIterator<Item = &'a Token>) -> (VarType, bool) {
    let mut fixed: Option<IntType> = None;
    let mut fixed_count = 0usize;
    let (mut signed, mut unsigned, mut chr, mut short, mut int, mut long) = (0, 0, 0, 0, 0, 0);
    let mut volatile = false;
    let mut other = false;
    for tok in specs {
        let fixed_ty = |width, unsigned| Some(IntType { width, unsigned });
        let this = match *tok {
            Token::Layout(_) => continue,
            Token::Keyword(k) => match k {
                Keyword::Const | Keyword::Static | Keyword::Extern | Keyword::Inline => continue,
                Keyword::Volatile => {
                    volatile = true;
                    continue;
                }
                Keyword::Signed => {
                    signed += 1;
                    continue;
                }
                Keyword::Unsigned => {
                    unsigned += 1;
                    continue;
                }
                Keyword::Char => {
                    chr += 1;
                    continue;
                }
                Keyword::Short => {
                    short += 1;
                    continue;
                }
                Keyword::Int => {
                    int += 1;
                    continue;
                }
                Keyword::Long => {
                    long += 1;
                    continue;
                }
                Keyword::Int8 => fixed_ty(8, false),
                Keyword::Int16 => fixed_ty(16, false),
                Keyword::Int32 => fixed_ty(32, false),
                Keyword::Int64 | Keyword::SsizeT | Keyword::IntptrT => fixed_ty(64, false),
                Keyword::Uint8 => fixed_ty(8, true),
                Keyword::Uint16 => fixed_ty(16, true),
                Keyword::Uint32 => fixed_ty(32, true),
                Keyword::Uint64 | Keyword::SizeT | Keyword::UintptrT => fixed_ty(64, true),
                _ => None,
            },
            _ => None,
        };
        match this {
            Some(ty) => {
                fixed = Some(ty);
                fixed_count += 1;
            }
            None => other = true,
        }
    }
    let words = signed + unsigned + chr + short + int + long;
    let ty = if other || fixed_count > 1 || signed + unsigned > 1 {
        None
    } else if let Some(ty) = fixed {
        (words == 0).then_some(ty)
    } else {
        let is_unsigned = unsigned == 1;
        let width = match (chr, short, int, long) {
            // Plain `char` has implementation-defined signedness: never call it unsigned.
            (1, 0, 0, 0) => Some(8),
            (0, 1, 0 | 1, 0) => Some(16),
            (0, 0, 0 | 1, 1 | 2) => Some(64),
            (0, 0, 1, 0) => Some(32),
            (0, 0, 0, 0) if words > 0 => Some(32),
            _ => None,
        };
        width.map(|width| IntType {
            width,
            unsigned: is_unsigned,
        })
    };
    (ty.map_or(VarType::Unknown, VarType::Int), volatile)
}

/// A token that can start or continue the specifiers of a declaration.
fn is_spec_word(t: &Token) -> bool {
    is_decl_spec(t)
        || matches!(
            t,
            Token::Keyword(Keyword::Extern | Keyword::Typedef | Keyword::Inline)
        )
}

/// Index of the function body's `{`: the first `{` outside parentheses.
fn body_open(t: &[Token]) -> Option<usize> {
    let mut depth = 0usize;
    t.iter().position(|x| match x {
        Token::Punct(Punct::LParen) => {
            depth += 1;
            false
        }
        Token::Punct(Punct::RParen) => {
            depth = depth.saturating_sub(1);
            false
        }
        Token::Punct(Punct::LBrace) => depth == 0,
        _ => false,
    })
}

/// Record the declarators of one declaration spanning `t[a..b]` (without its `;`).
///
/// Every local outside an initializer counts as declared here (array bounds included, which only
/// makes the proof more conservative). The declaration gives a type only in the shape
/// `<specifiers> v<N> [= <init>]`; every other shape records [`VarType::Unknown`].
fn record_declaration(t: &[Token], a: usize, b: usize, sites: &mut HashMap<usize, DeclSite>) {
    let idxs: Vec<usize> = (a..b)
        .filter(|&j| !matches!(t[j], Token::Layout(_) | Token::Diag(_)))
        .collect();
    let spec_len = idxs.iter().take_while(|&&j| is_spec_word(&t[j])).count();
    let (spec_ty, volatile) = specifier_type(idxs[..spec_len].iter().map(|&j| &t[j]));

    let mut declarators = Vec::new();
    let mut depth = 0usize;
    let mut in_init = false;
    let mut several = false;
    for &j in &idxs[spec_len..] {
        match t[j] {
            Token::Punct(Punct::LParen | Punct::LBracket | Punct::LBrace) => depth += 1,
            Token::Punct(Punct::RParen | Punct::RBracket | Punct::RBrace) => {
                depth = depth.saturating_sub(1);
            }
            Token::Operator(Operator::Assign) if depth == 0 => in_init = true,
            Token::Punct(Punct::Comma) if depth == 0 => {
                in_init = false;
                several = true;
            }
            Token::Local(id) if !in_init => declarators.push((j, id)),
            _ => {}
        }
    }
    let simple = spec_len > 0
        && !several
        && declarators.len() == 1
        && idxs.get(spec_len) == Some(&declarators[0].0)
        && match idxs.get(spec_len + 1) {
            None => true,
            Some(&n) => t[n] == Token::Operator(Operator::Assign),
        };
    let ty = if simple { spec_ty } else { VarType::Unknown };
    for (j, id) in declarators {
        sites.insert(j, DeclSite { id, ty, volatile });
    }
}

/// A statement starting at `i` declares something.
fn starts_declaration(t: &[Token], i: usize) -> bool {
    match t[i] {
        Token::Keyword(k) => {
            is_type_keyword(k)
                || matches!(
                    k,
                    Keyword::Static | Keyword::Extern | Keyword::Typedef | Keyword::Inline
                )
        }
        Token::TypeRef { .. } => true,
        // A typedef name, but not a call or an assignment to a global.
        Token::SymRef(_) | Token::SafeToken(_) => {
            let mut j = i + 1;
            while j < t.len()
                && matches!(
                    t[j],
                    Token::Layout(_) | Token::Operator(Operator::Deref | Operator::Mul)
                )
            {
                j += 1;
            }
            matches!(t.get(j), Some(Token::Local(_)))
        }
        _ => false,
    }
}

/// The token that ends the declaration starting at `s`: its `;`, the `)` closing a `for` header,
/// or a `{`/`}` at its own level.
fn declaration_end(t: &[Token], s: usize) -> usize {
    let mut depth = 0usize;
    for (j, tok) in t.iter().enumerate().skip(s) {
        match tok {
            Token::Punct(Punct::LParen | Punct::LBracket) => depth += 1,
            Token::Punct(Punct::LBrace) if depth == 0 => return j,
            Token::Punct(Punct::LBrace) => depth += 1,
            Token::Punct(Punct::RParen | Punct::RBracket | Punct::RBrace) => {
                if depth == 0 {
                    return j;
                }
                depth -= 1;
            }
            Token::Punct(Punct::Semi) if depth == 0 => return j,
            _ => {}
        }
    }
    t.len()
}

/// What the stream proves about the type of every local.
struct Types {
    vars: HashMap<u32, VarInfo>,
}

impl Types {
    /// Collect every declaration site: the parameters in the function header, every declaration
    /// statement in the body, and, as a safety net, any local that directly follows a type word.
    /// A local declared more than once (shadowed or redeclared) gets no proven type.
    fn new(t: &[Token], parens: &Parens) -> Self {
        let mut sites: HashMap<usize, DeclSite> = HashMap::new();
        let body = body_open(t);

        // Parameters: the `( ... )` group right before the body.
        if let Some(lb) = body
            && let Some(close) = prev_code(t, lb)
            && t[close] == Token::Punct(Punct::RParen)
            && let Some(open) = parens.partner[close]
        {
            let mut start = open + 1;
            let mut depth = 0usize;
            for j in open + 1..=close {
                match t[j] {
                    Token::Punct(Punct::LParen | Punct::LBracket) => depth += 1,
                    Token::Punct(Punct::RParen | Punct::RBracket) if j < close => {
                        depth = depth.saturating_sub(1);
                    }
                    Token::Punct(Punct::Comma) if depth == 0 => {
                        record_declaration(t, start, j, &mut sites);
                        start = j + 1;
                    }
                    _ => {}
                }
            }
            record_declaration(t, start, close, &mut sites);
        }

        // Declaration statements in the body (or the whole stream when there is no body).
        let mut at_start = true;
        // End of the last recorded declaration, and how far its locals were already tainted.
        let (mut covered, mut tainted) = (0usize, 0usize);
        for i in body.map_or(0, |b| b + 1)..t.len() {
            if matches!(t[i], Token::Layout(_) | Token::Diag(_)) {
                continue;
            }
            if at_start && starts_declaration(t, i) {
                if i < covered {
                    // A declaration inside another one's initializer (a GNU statement
                    // expression). Every local up to the outer end counts as declared with no
                    // proven type, so each token is visited once and the scan stays linear.
                    for (j, tok) in t.iter().enumerate().take(covered).skip(i.max(tainted)) {
                        if let Token::Local(id) = *tok {
                            sites.entry(j).or_insert(DeclSite {
                                id,
                                ty: VarType::Unknown,
                                volatile: false,
                            });
                        }
                    }
                    tainted = covered;
                } else {
                    let end = declaration_end(t, i);
                    record_declaration(t, i, end, &mut sites);
                    covered = end;
                }
            }
            at_start = match t[i] {
                Token::Punct(Punct::Semi | Punct::LBrace | Punct::RBrace | Punct::Colon) => true,
                Token::Punct(Punct::LParen) => {
                    prev_code(t, i).is_some_and(|p| t[p] == Token::Keyword(Keyword::For))
                }
                _ => false,
            };
        }

        // Safety net: `<type word> [*]* v<N>` anywhere is a declaration site.
        for (j, tok) in t.iter().enumerate() {
            let Token::Local(id) = *tok else { continue };
            let mut p = j;
            let anchor = loop {
                let Some(q) = p.checked_sub(1) else {
                    break None;
                };
                p = q;
                match t[p] {
                    Token::Layout(_)
                    | Token::Operator(Operator::Deref | Operator::Mul)
                    | Token::Keyword(Keyword::Const | Keyword::Volatile) => continue,
                    other => break Some(other),
                }
            };
            let declares = match anchor {
                Some(Token::Keyword(k)) => is_type_keyword(k),
                Some(Token::TypeRef { .. } | Token::SymRef(_) | Token::SafeToken(_)) => true,
                _ => false,
            };
            if declares {
                sites.entry(j).or_insert(DeclSite {
                    id,
                    ty: VarType::Unknown,
                    volatile: false,
                });
            }
        }

        let mut vars: HashMap<u32, VarInfo> = HashMap::new();
        for site in sites.values() {
            let info = vars.entry(site.id).or_default();
            info.decls += 1;
            info.volatile |= site.volatile;
            info.ty = Some(site.ty);
        }
        for info in vars.values_mut() {
            if info.decls != 1 {
                info.ty = Some(VarType::Unknown);
            }
        }
        Self { vars }
    }

    /// The local is declared exactly once and is not `volatile`, so reading it twice in one
    /// side-effect-free expression yields the same value both times.
    fn pure_local(&self, id: u32) -> bool {
        self.vars
            .get(&id)
            .is_some_and(|v| v.decls == 1 && !v.volatile)
    }

    /// The width (32 or 64) of a local proven to be a wrapping unsigned integer.
    fn wrapping_width(&self, id: u32) -> Option<u8> {
        if !self.pure_local(id) {
            return None;
        }
        self.vars.get(&id)?.ty?.wrapping_width()
    }
}

// ===========================================================================
// Expression boundaries
// ===========================================================================

/// Binary precedence of a comparison (`<`, `<=`, `>`, `>=`).
const PREC_RELATIONAL: u8 = 10;
/// Precedence below every binary operator and `?:`: the operand of an assignment.
const PREC_ASSIGN: u8 = 2;
/// How many redundant parenthesis levels an idiom operand may sit in. Bounds the recursion on
/// adversarial input.
const MAX_GROUP_DEPTH: u8 = 8;

fn is_assign_op(o: Operator) -> bool {
    use Operator::*;
    matches!(
        o,
        Assign
            | AddAssign
            | SubAssign
            | MulAssign
            | DivAssign
            | ModAssign
            | BitAndAssign
            | BitOrAssign
            | BitXorAssign
            | ShlAssign
            | ShrAssign
    )
}

/// Index of the nearest token before `i` that is not layout.
fn prev_code(t: &[Token], i: usize) -> Option<usize> {
    (0..i).rev().find(|&j| !matches!(t[j], Token::Layout(_)))
}

/// Index of the nearest token after `i` that is not layout.
fn next_code(t: &[Token], i: usize) -> Option<usize> {
    (i + 1..t.len()).find(|&j| !matches!(t[j], Token::Layout(_)))
}

/// The `(` at `open` begins the header of `if`, `while`, `for`, or `switch`.
fn is_control_header(t: &[Token], open: usize) -> bool {
    matches!(
        prev_sig(t, open).map(|p| t[p]),
        Some(Token::Keyword(
            Keyword::If | Keyword::While | Keyword::For | Keyword::Switch
        ))
    )
}

/// An expression that starts right after the token at `p` is a whole operand of a binary
/// operator of precedence `prec`: nothing before it binds tighter or equally (left associativity)
/// and no unary operator or cast applies to it.
fn opens_operand(t: &[Token], parens: &Parens, p: Option<usize>, prec: u8) -> bool {
    let Some(p) = p else { return true };
    match t[p] {
        Token::Punct(
            Punct::LParen
            | Punct::LBracket
            | Punct::LBrace
            | Punct::RBrace
            | Punct::Comma
            | Punct::Semi
            | Punct::Colon,
        ) => true,
        Token::Punct(Punct::RParen) => parens.partner[p].is_some_and(|o| is_control_header(t, o)),
        Token::Keyword(Keyword::Return | Keyword::Else | Keyword::Do) => true,
        Token::Operator(o) if is_assign_op(o) => true,
        // A binary operator follows an operand; the same token after an operator is unary.
        Token::Operator(o) => {
            binary_precedence(o).is_some_and(|q| q < prec)
                && prev_code(t, p).is_some_and(|pp| {
                    parens.is_operand_end(t, pp) && !after_typedef_cast(t, parens, o, pp)
                })
        }
        _ => false,
    }
}

/// The operator `o` follows the `)` at `pp` of a non-keyword typedef cast such as `(int128_t)`
/// or `(typedef_sym)`, whose inner tokens are all typeish (`SafeToken` / `SymRef`). Such a group
/// may be a cast, which makes `+`, `-`, `*`, and `&` unary rather than binary.
fn after_typedef_cast(t: &[Token], parens: &Parens, o: Operator, pp: usize) -> bool {
    if !matches!(
        o,
        Operator::Add | Operator::Sub | Operator::Mul | Operator::BitAnd
    ) || t[pp] != Token::Punct(Punct::RParen)
    {
        return false;
    }
    let Some(open) = parens.partner[pp] else {
        return false;
    };
    let inner = &t[open + 1..pp];
    !inner.iter().all(|x| *x == SP) && inner.iter().all(is_typeish)
}

/// An expression that ends right before the token at `n` is a whole operand of a binary operator
/// of precedence `prec`: nothing after it binds tighter, and no postfix operator applies to it.
fn closes_operand(t: &[Token], n: Option<usize>, prec: u8) -> bool {
    let Some(n) = n else { return true };
    match t[n] {
        Token::Punct(
            Punct::RParen
            | Punct::RBracket
            | Punct::RBrace
            | Punct::Comma
            | Punct::Semi
            | Punct::Colon,
        ) => true,
        Token::Operator(o) => binary_precedence(o).is_some_and(|q| q <= prec),
        _ => false,
    }
}

// ===========================================================================
// Integer constants
// ===========================================================================

/// An integer constant as it renders: the renderer masks the value to the token's width and
/// prints no suffix, so the rendered value and radix decide its C type.
#[derive(Clone, Copy, Debug)]
struct Lit {
    value: u64,
    width: u8,
    radix: Radix,
}

fn lit(t: &Token) -> Option<Lit> {
    let Token::Number {
        value,
        width,
        radix,
    } = *t
    else {
        return None;
    };
    if width == 0 || width > 64 {
        return None;
    }
    Some(Lit {
        value: value & mask(width),
        width,
        radix,
    })
}

fn mask(width: u8) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

/// The constant converts to its exact value in arithmetic with a `width`-bit unsigned operand,
/// and does not widen that arithmetic past `width` bits.
///
/// With a 64-bit unsigned operand every non-negative constant qualifies except an unsuffixed
/// decimal above `LONG_MAX`, which has no standard type. With a 32-bit one the constant must be
/// `int` or `unsigned int`: a hex value up to `UINT_MAX` or a decimal value up to `INT_MAX`. The
/// token must also be at most 32 bits wide, because a 64-bit token may come from an `l`-suffixed
/// literal, which is `long`.
fn converts_exactly(l: Lit, width: u8) -> bool {
    match width {
        64 => l.radix != Radix::Dec || l.value <= i64::MAX as u64,
        32 => {
            l.width <= 32
                && l.value <= u64::from(u32::MAX)
                && (l.radix != Radix::Dec || l.value <= i32::MAX as u64)
        }
        _ => false,
    }
}

fn number(value: u64, radix: Radix) -> Token {
    Token::Number {
        value,
        width: if value > u64::from(u32::MAX) { 64 } else { 32 },
        radix,
    }
}

// ===========================================================================
// Splicing
// ===========================================================================

/// A token that renders as an identifier-like word, so it cannot touch another word.
fn is_word(t: &Token) -> bool {
    !matches!(
        t,
        Token::Operator(_) | Token::Punct(_) | Token::Layout(_) | Token::Diag(_)
    )
}

/// Replace each `t[start..=end]` with its new tokens. Replacements must not overlap; an overlapping
/// one is skipped. A space goes in where the new tokens would otherwise fuse with a neighbor.
fn apply_replacements(tokens: &mut Vec<Token>, mut reps: Vec<(usize, usize, Vec<Token>)>) -> bool {
    if reps.is_empty() {
        return false;
    }
    reps.sort_by_key(|r| r.0);
    let mut out = Vec::with_capacity(tokens.len());
    let mut pos = 0;
    for (start, end, mut new) in reps {
        if start < pos || end >= tokens.len() {
            continue;
        }
        out.extend_from_slice(&tokens[pos..start]);
        if let (Some(prev), Some(first)) = (out.last(), new.first())
            && is_word(prev)
            && is_word(first)
        {
            new.insert(0, SP);
        }
        if let (Some(last), Some(next)) = (new.last(), tokens.get(end + 1))
            && is_word(last)
            && (is_word(next)
                || (matches!(last, Token::Number { .. }) && matches!(next, Token::Operator(_))))
        {
            new.push(SP);
        }
        out.extend(new);
        pos = end + 1;
    }
    out.extend_from_slice(&tokens[pos..]);
    *tokens = out;
    true
}

// ===========================================================================
// Pure atoms
// ===========================================================================

/// A side-effect-free operand of proven wrapping unsigned type: a local declared as one, or a
/// cast of a non-`volatile` local to one (`(uint64_t)v3`).
#[derive(Clone, Copy, Debug)]
struct Atom {
    start: usize,
    end: usize,
    width: u8,
}

fn atom_at(t: &[Token], parens: &Parens, types: &Types, s: usize) -> Option<Atom> {
    match t[s] {
        Token::Local(id) => Some(Atom {
            start: s,
            end: s,
            width: types.wrapping_width(id)?,
        }),
        Token::Punct(Punct::LParen) => {
            let close = parens.cast_close(t, s)?;
            let (ty, volatile) = specifier_type(&t[s + 1..close]);
            if volatile {
                return None;
            }
            let width = ty.wrapping_width()?;
            let l = next_sig(t, close)?;
            let Token::Local(id) = t[l] else { return None };
            types.pure_local(id).then_some(Atom {
                start: s,
                end: l,
                width,
            })
        }
        _ => None,
    }
}

/// The atom's tokens without spaces, for comparing two atoms.
fn atom_key(t: &[Token], a: Atom) -> Vec<Token> {
    t[a.start..=a.end]
        .iter()
        .copied()
        .filter(|x| *x != SP)
        .collect()
}

// ===========================================================================
// Negative hex constants
// ===========================================================================

/// `v0 OP -0xC` -> `v0 OP 0xC'` where `v0` is a proven `W`-bit unsigned local and `C'` is the
/// value `-0xC` converts to: `(2^W - C) mod 2^W`.
///
/// `OP` is `=`, `^`, `|`, `&`, `*`, `+`, or one of their compound assignments, and `v0` is that
/// operator's whole left operand. The `-0xC` must be the operator's whole right operand, so the
/// constant only ever meets `v0`'s type. The `-` is unary because it follows an operator.
///
/// The conversion follows the literal's own type. A hex literal in `INT_MAX+1..=UINT_MAX` is
/// `unsigned int`, so in 64-bit context its negation is zero-extended, not sign-extended; that
/// case stays. In 32-bit binary context the literal must be 32-bit too, or the operation would
/// happen in `long`. Assignments and compound assignments keep only the low 32 bits of the
/// result, and `^ | & * +` compute low bits from low bits, so any literal works there.
fn normalize_negative_hex(tokens: &mut Vec<Token>) -> bool {
    let t: &[Token] = tokens;
    let parens = Parens::new(t);
    let types = Types::new(t, &parens);
    let mut reps = Vec::new();
    let mut i = 0;
    while i < t.len() {
        if let Some((n, value)) = negative_hex_at(t, &parens, &types, i) {
            reps.push((i, n, vec![number(value, Radix::Hex)]));
            i = n + 1;
        } else {
            i += 1;
        }
    }
    apply_replacements(tokens, reps)
}

fn negative_hex_at(t: &[Token], parens: &Parens, types: &Types, i: usize) -> Option<(usize, u64)> {
    if t[i] != Token::Operator(Operator::Sub) || parens.in_sizeof[i] {
        return None;
    }
    let n = next_sig(t, i)?;
    let l = lit(&t[n])?;
    if l.radix != Radix::Hex || l.value == 0 {
        return None;
    }
    let o = prev_code(t, i)?;
    let Token::Operator(op) = t[o] else {
        return None;
    };
    use Operator::*;
    let prec = match op {
        Assign | BitXorAssign | BitOrAssign | BitAndAssign | MulAssign | AddAssign => PREC_ASSIGN,
        BitXor | BitOr | BitAnd | Mul | Add => binary_precedence(op)?,
        _ => return None,
    };
    let lhs = prev_code(t, o)?;
    let Token::Local(id) = t[lhs] else {
        return None;
    };
    let width = types.wrapping_width(id)?;
    if l.value > mask(width)
        || !opens_operand(t, parens, prev_code(t, lhs), prec)
        || !closes_operand(t, next_code(t, n), prec)
    {
        return None;
    }
    let unsigned_int_literal = l.value > i32::MAX as u64 && l.value <= u64::from(u32::MAX);
    let ok = match width {
        64 => !unsigned_int_literal,
        32 => prec == PREC_ASSIGN || (l.width <= 32 && l.value <= u64::from(u32::MAX)),
        _ => false,
    };
    ok.then(|| (n, 0u64.wrapping_sub(l.value) & mask(width)))
}

// ===========================================================================
// Unsigned wrap-around range checks
// ===========================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CmpOp {
    Lt,
    Le,
    Gt,
    Ge,
}

/// A predicate on `x` in `0..=MAX` that reads directly as comparisons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RangePred {
    /// `x == v`
    Eq(u64),
    /// `x != v`
    Ne(u64),
    /// `x <= v`
    Le(u64),
    /// `x >= v`
    Ge(u64),
    /// `x >= lo && x <= hi`
    Between(u64, u64),
    /// `x == 0 || x > hi`
    ZeroOrAbove(u64),
    /// `x < lo || x > hi`
    Outside(u64, u64),
}

impl RangePred {
    #[cfg(test)]
    fn eval(self, x: u64) -> bool {
        match self {
            Self::Eq(v) => x == v,
            Self::Ne(v) => x != v,
            Self::Le(v) => x <= v,
            Self::Ge(v) => x >= v,
            Self::Between(lo, hi) => x >= lo && x <= hi,
            Self::ZeroOrAbove(hi) => x == 0 || x > hi,
            Self::Outside(lo, hi) => x < lo || x > hi,
        }
    }
}

/// The exact truth set of `((x + d) mod 2^W) OP b` over `x` in `0..=max`, with `max = 2^W - 1`.
///
/// The set of `y = (x + d) mod 2^W` that satisfy `y OP b` is one interval `[ylo, yhi]`. Its
/// preimage is the interval shifted by `-d` modulo `2^W`: either one interval `[lo, hi]` or, when
/// the shift wraps past `max`, the complement of the gap `[hi + 1, lo - 1]`. `None` when the
/// predicate is constant, which needs no comparison at all.
fn range_pred(max: u64, d: u64, op: CmpOp, b: u64) -> Option<RangePred> {
    if b > max {
        return None;
    }
    let (ylo, yhi) = match op {
        CmpOp::Lt => (0, b.checked_sub(1)?),
        CmpOp::Le => (0, b),
        CmpOp::Gt => (b.checked_add(1).filter(|&v| v <= max)?, max),
        CmpOp::Ge => (b, max),
    };
    if ylo == 0 && yhi == max {
        return None;
    }
    let lo = ylo.wrapping_sub(d) & max;
    let hi = yhi.wrapping_sub(d) & max;
    Some(if lo <= hi {
        if lo == hi {
            RangePred::Eq(lo)
        } else if lo == 0 {
            RangePred::Le(hi)
        } else if hi == max {
            RangePred::Ge(lo)
        } else {
            RangePred::Between(lo, hi)
        }
    } else {
        // The set is not full, so the gap holds at least one value.
        let (g0, g1) = (hi + 1, lo - 1);
        if g0 == g1 {
            RangePred::Ne(g0)
        } else if g0 == 1 {
            RangePred::ZeroOrAbove(g1)
        } else {
            RangePred::Outside(g0, g1)
        }
    })
}

/// `X - A` or `X + C` over a pure atom, optionally parenthesized, as `x + d` modulo `2^W`.
struct Offset {
    atom: Atom,
    d: u64,
    hex: bool,
    end: usize,
}

fn offset_at(t: &[Token], parens: &Parens, types: &Types, s: usize, depth: u8) -> Option<Offset> {
    if t[s] == Token::Punct(Punct::LParen) && parens.cast_close(t, s).is_none() {
        let close = parens.partner[s]?;
        let inner = offset_at(t, parens, types, next_sig(t, s)?, depth.checked_sub(1)?)?;
        return (next_sig(t, inner.end)? == close).then_some(Offset {
            end: close,
            ..inner
        });
    }
    let atom = atom_at(t, parens, types, s)?;
    let o = next_sig(t, atom.end)?;
    let n = next_sig(t, o)?;
    let l = lit(&t[n])?;
    let w = atom.width;
    if !converts_exactly(l, w) {
        return None;
    }
    let half = 1u64 << (w - 1);
    let d = match t[o] {
        // A small subtraction: `X - A` with `0 < A <= 2^(W-1)`.
        Token::Operator(Operator::Sub) if (1..=half).contains(&l.value) => {
            0u64.wrapping_sub(l.value) & mask(w)
        }
        // An addition that wraps to a small subtraction: `X + C` with `C >= 2^(W-1)`.
        Token::Operator(Operator::Add) if l.value >= half && l.value <= mask(w) => l.value,
        _ => return None,
    };
    Some(Offset {
        atom,
        d,
        hex: l.radix == Radix::Hex,
        end: n,
    })
}

/// `X - A OP B` (or `X + C OP B`) -> the comparisons on `X` that hold exactly when it does.
///
/// `X` is a pure atom of proven `W`-bit unsigned type and `A`, `B` (`C`) convert exactly to that
/// type, so C17 evaluates the left side modulo `2^W` and compares unsigned; [`range_pred`] gives
/// the exact truth set. The comparison must be a whole node of the parse tree (checked against
/// the operators on both sides). Its replacement is parenthesized unless it is a single relational
/// comparison or fills a parenthesized group alone, so precedence never changes. Both forms yield
/// an `int` that is 0 or 1.
fn simplify_wrap_range_checks(tokens: &mut Vec<Token>) -> bool {
    let t: &[Token] = tokens;
    let parens = Parens::new(t);
    let types = Types::new(t, &parens);
    let mut reps = Vec::new();
    let mut s = 0;
    while s < t.len() {
        if let Some((end, new)) = range_check_at(t, &parens, &types, s) {
            reps.push((s, end, new));
            s = end + 1;
        } else {
            s += 1;
        }
    }
    apply_replacements(tokens, reps)
}

fn range_check_at(
    t: &[Token],
    parens: &Parens,
    types: &Types,
    s: usize,
) -> Option<(usize, Vec<Token>)> {
    if parens.in_sizeof[s] || !opens_operand(t, parens, prev_code(t, s), PREC_RELATIONAL) {
        return None;
    }
    let off = offset_at(t, parens, types, s, MAX_GROUP_DEPTH)?;
    let c = next_sig(t, off.end)?;
    let op = match t[c] {
        Token::Operator(Operator::Lt) => CmpOp::Lt,
        Token::Operator(Operator::Le) => CmpOp::Le,
        Token::Operator(Operator::Gt) => CmpOp::Gt,
        Token::Operator(Operator::Ge) => CmpOp::Ge,
        _ => return None,
    };
    let bn = next_sig(t, c)?;
    let b = lit(&t[bn])?;
    let w = off.atom.width;
    if !converts_exactly(b, w) || !closes_operand(t, next_code(t, bn), PREC_RELATIONAL) {
        return None;
    }
    let pred = range_pred(mask(w), off.d, op, b.value)?;

    let hex = off.hex || b.radix == Radix::Hex;
    // An unsuffixed decimal must keep the operand's type: above `INT_MAX` it becomes `long` next
    // to a 32-bit operand, and above `LONG_MAX` it has no standard type, so those go out in hex.
    let num = |v: u64| {
        number(
            v,
            if (hex && v >= 10) || (w == 32 && v > i32::MAX as u64) || v > i64::MAX as u64 {
                Radix::Hex
            } else {
                Radix::Dec
            },
        )
    };
    let x = &t[off.atom.start..=off.atom.end];
    let cmp = |out: &mut Vec<Token>, o: Operator, v: u64| {
        out.extend_from_slice(x);
        out.extend([SP, Token::Operator(o), SP, num(v)]);
    };
    let join = |out: &mut Vec<Token>, o: Operator| {
        out.extend([SP, Token::Operator(o), SP]);
    };
    let mut body = Vec::new();
    match pred {
        RangePred::Eq(v) => cmp(&mut body, Operator::Eq, v),
        RangePred::Ne(v) => cmp(&mut body, Operator::Ne, v),
        RangePred::Le(v) => cmp(&mut body, Operator::Le, v),
        RangePred::Ge(v) => cmp(&mut body, Operator::Ge, v),
        RangePred::Between(lo, hi) => {
            cmp(&mut body, Operator::Ge, lo);
            join(&mut body, Operator::LogAnd);
            cmp(&mut body, Operator::Le, hi);
        }
        RangePred::ZeroOrAbove(hi) => {
            cmp(&mut body, Operator::Eq, 0);
            join(&mut body, Operator::LogOr);
            cmp(&mut body, Operator::Gt, hi);
        }
        RangePred::Outside(lo, hi) => {
            cmp(&mut body, Operator::Lt, lo);
            join(&mut body, Operator::LogOr);
            cmp(&mut body, Operator::Gt, hi);
        }
    }
    let relational = matches!(pred, RangePred::Le(_) | RangePred::Ge(_));
    let fills_group = match (prev_code(t, s), next_code(t, bn)) {
        (Some(p), Some(n)) => t[p] == Token::Punct(Punct::LParen) && parens.partner[p] == Some(n),
        _ => false,
    };
    if !relational && !fills_group {
        body.insert(0, Token::Punct(Punct::LParen));
        body.push(Token::Punct(Punct::RParen));
    }
    Some((bn, body))
}

// ===========================================================================
// Rotates
// ===========================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shift {
    /// `X << k` or `X * 2^k`
    Left(u32),
    /// `X >> r`
    Right(u32),
}

/// One half of a rotate: a shift of a pure atom.
#[derive(Clone, Copy, Debug)]
struct Half {
    atom: Atom,
    shift: Shift,
    end: usize,
    /// Precedence of the half's top operator: 16 for a parenthesized half.
    prec: u8,
}

fn half_at(t: &[Token], parens: &Parens, types: &Types, s: usize, depth: u8) -> Option<Half> {
    if t[s] == Token::Punct(Punct::LParen) && parens.cast_close(t, s).is_none() {
        let close = parens.partner[s]?;
        let inner = half_at(t, parens, types, next_sig(t, s)?, depth.checked_sub(1)?)?;
        return (next_sig(t, inner.end)? == close).then_some(Half {
            end: close,
            prec: 16,
            ..inner
        });
    }
    let atom = atom_at(t, parens, types, s)?;
    let w = atom.width;
    let o = next_sig(t, atom.end)?;
    let n = next_sig(t, o)?;
    let Token::Operator(op) = t[o] else {
        return None;
    };
    let small = |v: u64| {
        u32::try_from(v)
            .ok()
            .filter(|&k| k >= 1 && k < u32::from(w))
    };
    match op {
        Operator::Shl | Operator::Shr => {
            let k = small(lit(&t[n])?.value)?;
            let shift = if op == Operator::Shl {
                Shift::Left(k)
            } else {
                Shift::Right(k)
            };
            Some(Half {
                atom,
                shift,
                end: n,
                prec: 11,
            })
        }
        Operator::Mul => {
            let (k, end) = if let Some(l) = lit(&t[n]) {
                // `X * 0x80000`: a power-of-two constant that keeps the product `W`-bit unsigned.
                if !l.value.is_power_of_two() || !converts_exactly(l, w) {
                    return None;
                }
                (small(u64::from(l.value.trailing_zeros()))?, n)
            } else {
                // `X * (1 << k)`: the `int` shift is defined only up to `k = 30`, and the `1`
                // must not widen the product past `W` bits (`1L` is `long`).
                if t[n] != Token::Punct(Punct::LParen) {
                    return None;
                }
                let close = parens.partner[n]?;
                let one = next_sig(t, n)?;
                let shl = next_sig(t, one)?;
                let kn = next_sig(t, shl)?;
                let one_lit = lit(&t[one])?;
                if one_lit.value != 1
                    || !converts_exactly(one_lit, w)
                    || t[shl] != Token::Operator(Operator::Shl)
                    || next_sig(t, kn)? != close
                {
                    return None;
                }
                let k = lit(&t[kn])?.value;
                if k > 30 {
                    return None;
                }
                (small(k)?, close)
            };
            Some(Half {
                atom,
                shift: Shift::Left(k),
                end,
                prec: 13,
            })
        }
        _ => None,
    }
}

/// `(X << k) | (X >> r)` and its variants -> `rotl64(X, k)` / `rotr64(X, r)` (or the 32-bit pair).
///
/// `X` is a pure atom of proven `W`-bit unsigned type, so both shifts are modulo `2^W` with no
/// promotion, `X * 2^k` equals `X << k`, and with `k + r == W` the two halves have disjoint bits,
/// which makes `|` and `+` both the rotate. The halves may come in either order, each optionally
/// parenthesized; an unparenthesized half must bind tighter than the joining operator, and the
/// whole expression must be a complete node (checked against the operators on both sides). The
/// call that replaces it is a primary expression, so no surrounding binding changes.
///
/// Naming: `rotl(X, k)` and `rotr(X, W - k)` are the same value. The output reads `rotl(X, k)`
/// (the `rol reg, k` the compiler emitted) unless the right shift comes first and is the shorter
/// distance, in which case it reads `rotr(X, r)`.
fn recognize_rotates(tokens: &mut Vec<Token>) -> bool {
    let t: &[Token] = tokens;
    let parens = Parens::new(t);
    let types = Types::new(t, &parens);
    let mut reps = Vec::new();
    let mut s = 0;
    while s < t.len() {
        if let Some((end, new)) = rotate_at(t, &parens, &types, s) {
            reps.push((s, end, new));
            s = end + 1;
        } else {
            s += 1;
        }
    }
    apply_replacements(tokens, reps)
}

fn rotate_at(t: &[Token], parens: &Parens, types: &Types, s: usize) -> Option<(usize, Vec<Token>)> {
    if parens.in_sizeof[s] {
        return None;
    }
    let first = half_at(t, parens, types, s, MAX_GROUP_DEPTH)?;
    let o = next_sig(t, first.end)?;
    let prec = match t[o] {
        Token::Operator(op @ (Operator::BitOr | Operator::Add)) => binary_precedence(op)?,
        _ => return None,
    };
    let second = half_at(t, parens, types, next_sig(t, o)?, MAX_GROUP_DEPTH)?;
    if first.prec <= prec
        || second.prec <= prec
        || !opens_operand(t, parens, prev_code(t, s), prec)
        || !closes_operand(t, next_code(t, second.end), prec)
        || first.atom.width != second.atom.width
        || atom_key(t, first.atom) != atom_key(t, second.atom)
    {
        return None;
    }
    let w = u32::from(first.atom.width);
    let (k, r, left_first) = match (first.shift, second.shift) {
        (Shift::Left(k), Shift::Right(r)) => (k, r, true),
        (Shift::Right(r), Shift::Left(k)) => (k, r, false),
        _ => return None,
    };
    if k + r != w {
        return None;
    }
    let (name, amount) = match (w, left_first || k <= r) {
        (64, true) => ("rotl64", k),
        (64, false) => ("rotr64", r),
        (32, true) => ("rotl32", k),
        (32, false) => ("rotr32", r),
        _ => return None,
    };
    let mut new = vec![
        Token::SafeToken(lookup_safe_token(name)?),
        Token::Punct(Punct::LParen),
    ];
    new.extend_from_slice(&t[first.atom.start..=first.atom.end]);
    new.extend([
        Token::Punct(Punct::Comma),
        SP,
        number(u64::from(amount), Radix::Dec),
        Token::Punct(Punct::RParen),
    ]);
    Some((second.end, new))
}

// ===========================================================================
// Unused declaration pruning
// ===========================================================================

/// What one line of the leading declaration block is.
#[derive(Debug, PartialEq, Eq)]
enum LineKind {
    /// `<type> [*]* v<N> ([<number>])* ;`: removable when `v<N>` is used nowhere else.
    BareDecl(u32),
    /// `<type> [*]* v<N> ([<number>])* = ... ;`: always kept.
    InitDecl,
    /// Anything else ends the block.
    Other,
}

fn is_decl_spec(t: &Token) -> bool {
    match *t {
        Token::Keyword(k) => is_type_keyword(k) || k == Keyword::Static,
        Token::TypeRef { .. } | Token::SymRef(_) | Token::SafeToken(_) => true,
        _ => false,
    }
}

fn classify_line(line: &[Token]) -> LineKind {
    let sig: Vec<Token> = line.iter().copied().filter(|x| *x != SP).collect();
    let mut i = 0;
    while i < sig.len() && is_decl_spec(&sig[i]) {
        i += 1;
    }
    if i == 0 {
        return LineKind::Other;
    }
    while i < sig.len() && matches!(sig[i], Token::Operator(Operator::Deref | Operator::Mul)) {
        i += 1;
    }
    let Some(&Token::Local(id)) = sig.get(i) else {
        return LineKind::Other;
    };
    i += 1;
    while let [
        Token::Punct(Punct::LBracket),
        Token::Number { .. },
        Token::Punct(Punct::RBracket),
        ..,
    ] = sig[i..]
    {
        i += 3;
    }
    match sig[i..] {
        [Token::Punct(Punct::Semi)] => LineKind::BareDecl(id),
        [
            Token::Operator(Operator::Assign),
            ..,
            Token::Punct(Punct::Semi),
        ] => LineKind::InitDecl,
        _ => LineKind::Other,
    }
}

/// Remove declarations of never-used locals from the leading declaration block of the function
/// body.
///
/// The block is the run of declaration lines that starts on the line after the body's `{` (only
/// line-structured bodies qualify). A bare declaration goes when its local appears exactly once
/// in the whole stream (that is, only in the declaration). The line's leading `Indent`/`Dedent`
/// stays, so indentation stays balanced. When the whole block goes, the blank lines that
/// separated it from the statements go too.
fn prune_unused_declarations(tokens: &mut Vec<Token>) {
    let t: &[Token] = tokens;
    let Some(lbrace) = body_open(t) else {
        return;
    };
    if t.get(lbrace + 1) != Some(&Token::Layout(Layout::Newline)) {
        return;
    }

    let mut uses: HashMap<u32, usize> = HashMap::new();
    for x in t {
        if let Token::Local(id) = x {
            *uses.entry(*id).or_insert(0) += 1;
        }
    }

    let mut remove = vec![false; t.len()];
    let mut decls = 0usize;
    let mut pruned = 0usize;
    // Blank-line terminators seen since the last declaration line.
    let mut trailing_blanks: Vec<usize> = Vec::new();
    let mut seen_content = false;
    let mut i = lbrace + 2;
    while i < t.len() {
        let start = i;
        let mut c = i;
        while c < t.len() && matches!(t[c], Token::Layout(Layout::Indent | Layout::Dedent)) {
            c += 1;
        }
        let Some(end) = (c..t.len()).find(|&j| {
            matches!(
                t[j],
                Token::Layout(
                    Layout::Newline | Layout::BlankLine | Layout::Indent | Layout::Dedent
                )
            )
        }) else {
            break;
        };
        if !matches!(t[end], Token::Layout(Layout::Newline)) {
            break;
        }
        let prefix = &t[start..c];
        if c == end {
            if !prefix.is_empty() {
                break;
            }
            trailing_blanks.push(end);
            i = end + 1;
            continue;
        }
        let dedents = prefix.contains(&Token::Layout(Layout::Dedent));
        let indents = prefix.contains(&Token::Layout(Layout::Indent));
        if dedents || (indents && seen_content) {
            break;
        }
        match classify_line(&t[c..end]) {
            LineKind::BareDecl(id) => {
                decls += 1;
                if uses.get(&id) == Some(&1) {
                    pruned += 1;
                    remove[c..=end].fill(true);
                }
            }
            LineKind::InitDecl => decls += 1,
            LineKind::Other => break,
        }
        seen_content = true;
        trailing_blanks.clear();
        i = end + 1;
    }
    if decls > 0 && pruned == decls {
        for b in trailing_blanks {
            remove[b] = true;
        }
    }
    compact(tokens, &remove);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::translate::{HandleIndex, Scope, translate_c_pseudocode_redacted};
    use lyse_proto::token::Radix;

    const NL: Token = Token::Layout(Layout::Newline);
    const IN: Token = Token::Layout(Layout::Indent);
    const DE: Token = Token::Layout(Layout::Dedent);

    fn lex(code: &str) -> Vec<Token> {
        let idx = HandleIndex::new();
        let mut scope = Scope::new(&idx, 0x401000);
        translate_c_pseudocode_redacted(code, &mut scope)
    }

    fn simplified(code: &str) -> Vec<Token> {
        let mut toks = lex(code);
        simplify_tokens(&mut toks);
        for t in &toks {
            t.validate().unwrap();
        }
        toks
    }

    /// A readable spelling of a token stream, for exact comparisons.
    fn show(toks: &[Token]) -> String {
        let mut s = String::new();
        let mut indent = 0usize;
        let mut at_start = true;
        for t in toks {
            let text = match *t {
                Token::Keyword(k) => k.as_str().to_string(),
                Token::Operator(o) => o.as_str().to_string(),
                Token::Punct(p) => p.as_str().to_string(),
                Token::Layout(Layout::Space) => " ".to_string(),
                Token::Layout(Layout::Tab) => "\t".to_string(),
                Token::Layout(Layout::Newline) => {
                    s.push('\n');
                    at_start = true;
                    continue;
                }
                Token::Layout(Layout::BlankLine) => {
                    s.push_str("\n\n");
                    at_start = true;
                    continue;
                }
                Token::Layout(Layout::Indent) => {
                    indent += 1;
                    continue;
                }
                Token::Layout(Layout::Dedent) => {
                    indent = indent.saturating_sub(1);
                    continue;
                }
                Token::Number { value, radix, .. } => match radix {
                    Radix::Hex => format!("{value:#x}"),
                    _ => format!("{value}"),
                },
                Token::Local(n) => format!("v{n}"),
                Token::Label(n) => format!("L{n}"),
                Token::FnRef(va) => format!("fn_{va:x}"),
                Token::DataRef(va) => format!("dat_{va:x}"),
                Token::SafeToken(i) => lyse_proto::token::safe_token_name(i).unwrap().to_string(),
                ref other => format!("{other:?}"),
            };
            if at_start {
                s.push_str(&"  ".repeat(indent));
                at_start = false;
            }
            s.push_str(&text);
        }
        s
    }

    fn simplify_show(code: &str) -> String {
        show(&simplified(code))
    }

    fn assert_balanced(toks: &[Token]) {
        let ins = toks.iter().filter(|t| **t == IN).count();
        let des = toks.iter().filter(|t| **t == DE).count();
        assert_eq!(ins, des, "indent balance: {toks:?}");
        let count = |p: Punct| toks.iter().filter(|t| **t == Token::Punct(p)).count();
        assert_eq!(count(Punct::LBrace), count(Punct::RBrace));
        assert_eq!(count(Punct::LParen), count(Punct::RParen));
        assert_eq!(count(Punct::LBracket), count(Punct::RBracket));
    }

    // -----------------------------------------------------------------------
    // Unused declaration pruning
    // -----------------------------------------------------------------------

    #[test]
    fn prunes_unused_bare_declarations_and_keeps_used_and_initialized_ones() {
        let code = concat!(
            "void FUN_00401000(long a1)\n",
            "{\n",
            "  char v57 [16];\n",
            "  int v1 = 0;\n",
            "  unsigned int v2;\n",
            "  char v58[16];\n",
            "  undefined8 *v3;\n",
            "  int v4 = 7;\n",
            "\n",
            "  v2 = (unsigned int)a1;\n",
            "  v58[0] = (char)v2;\n",
            "  return;\n",
            "}\n",
        );
        let toks = simplified(code);
        assert_balanced(&toks);
        assert_eq!(
            show(&toks),
            concat!(
                "void fn_401000(long v0)\n",
                "{\n",
                "  int v2 = 0;\n",
                "  unsigned int v3;\n",
                "  char v4[16];\n",
                "  int v6 = 7;\n",
                "\n",
                "  v3 = (unsigned int)v0;\n",
                "  v4[0] = (char)v3;\n",
                "  return;\n",
                "}\n",
            )
        );
    }

    #[test]
    fn whole_unused_block_goes_with_its_blank_separator_and_keeps_indentation() {
        let code = concat!(
            "int FUN_00401000(int a1)\n",
            "{\n",
            "  char v57 [16];\n",
            "  undefined1 auStack_28 [32];\n",
            "  uint v9;\n",
            "\n",
            "  return a1;\n",
            "}\n",
        );
        let toks = simplified(code);
        assert_balanced(&toks);
        assert_eq!(show(&toks), "int fn_401000(int v0)\n{\n  return v0;\n}\n");
        // The first kept line carries the body's indent.
        let lbrace = toks
            .iter()
            .position(|t| *t == Token::Punct(Punct::LBrace))
            .unwrap();
        assert_eq!(
            &toks[lbrace + 1..lbrace + 4],
            &[NL, IN, Token::Keyword(Keyword::Return)]
        );
    }

    #[test]
    fn declaration_used_anywhere_else_is_kept() {
        // v2 is only used inside another declaration's initializer; v3 is declared twice.
        let code = concat!(
            "void f(void)\n",
            "{\n",
            "  int v2;\n",
            "  int *v1 = &v2;\n",
            "  int v3;\n",
            "  if (v1) {\n",
            "    int v3;\n",
            "  }\n",
            "}\n",
        );
        let before = lex(code);
        let toks = simplified(code);
        assert_eq!(toks, before);
    }

    #[test]
    fn block_stops_at_first_statement_and_skips_single_line_bodies() {
        // `char v9[4];` after a statement is outside the leading block and stays.
        let code = concat!(
            "void f(void)\n",
            "{\n",
            "  int v8;\n",
            "  puts(\"x\");\n",
            "  char v9[4];\n",
            "}\n",
        );
        let toks = simplified(code);
        let s = show(&toks);
        assert!(!s.contains("int v"), "{s}");
        assert!(s.contains("char v1[4];"), "{s}");

        let one_line = "void f(void) { int v1; }";
        assert_eq!(simplified(one_line), lex(one_line));
    }

    #[test]
    fn never_prunes_unusual_declaration_shapes() {
        for decl in [
            "int v1, v2;",
            "int v3[v4];",
            "int v3[];",
            "void (*v5)(int);",
            "extern int v6;",
            "typedef int v7;",
            "v8;",
            "int v9; int v10;",
        ] {
            let code = format!("void f(void)\n{{\n  {decl}\n  return;\n}}\n");
            assert_eq!(simplified(&code), lex(&code), "{decl}");
        }
    }

    #[test]
    fn ast_form_declarations_are_pruned_too() {
        // The structured `ast` emitter lays out locals as `{ NL Indent decl... NL`.
        let mut toks = vec![
            Token::Keyword(Keyword::Void),
            SP,
            Token::FnRef(0x10),
            Token::Punct(Punct::LParen),
            Token::Keyword(Keyword::Void),
            Token::Punct(Punct::RParen),
            SP,
            Token::Punct(Punct::LBrace),
            NL,
            IN,
            Token::Keyword(Keyword::Int),
            SP,
            Token::Local(0),
            Token::Punct(Punct::Semi),
            NL,
            Token::Keyword(Keyword::Int),
            SP,
            Token::Local(1),
            Token::Punct(Punct::Semi),
            NL,
            NL,
            Token::Keyword(Keyword::Return),
            SP,
            Token::Local(1),
            Token::Punct(Punct::Semi),
            NL,
            DE,
            Token::Punct(Punct::RBrace),
            NL,
        ];
        simplify_tokens(&mut toks);
        assert_balanced(&toks);
        assert_eq!(
            show(&toks),
            "void fn_10(void) {\n  int v1;\n\n  return v1;\n}\n"
        );
    }

    // -----------------------------------------------------------------------
    // Cast collapsing
    // -----------------------------------------------------------------------

    #[test]
    fn identical_nested_casts_collapse() {
        assert_eq!(
            simplify_show("v2 = (unsigned int)(unsigned int)v1;\n"),
            "v0 = (unsigned int)v1;\n"
        );
        assert_eq!(
            simplify_show("v2 = (uint)(uint)(uint)v1;\n"),
            "v0 = (unsigned int)v1;\n"
        );
        assert_eq!(
            simplify_show("v2 = *(unsigned __int128 *)(unsigned __int128 *)v1;\n"),
            "v0 = *(unsigned __int128 *)v1;\n"
        );
    }

    #[test]
    fn distinct_casts_and_lookalikes_stay() {
        for code in [
            // Narrowing then widening differs from one cast.
            "v2 = (unsigned int)(int)v1;\n",
            "v2 = (long)(char)v1;\n",
            // A call through a parenthesized expression, not two casts.
            "v2 = (v3)(v3);\n",
            // `sizeof (int)` is not a cast.
            "v2 = sizeof(int)(int)v1;\n",
            // A compound literal.
            "v2 = (int)(int){5};\n",
        ] {
            assert_eq!(simplified(code), lex(code), "{code}");
        }
    }

    // -----------------------------------------------------------------------
    // Identity folding
    // -----------------------------------------------------------------------

    #[test]
    fn trivial_identities_fold() {
        assert_eq!(simplify_show("v1 = v2 + 0;\n"), "v0 = v1;\n");
        assert_eq!(simplify_show("v1 = v2 ^ 0;\n"), "v0 = v1;\n");
        assert_eq!(simplify_show("v1 = v2 | 0x0;\n"), "v0 = v1;\n");
        assert_eq!(simplify_show("v1 = v2 - 0;\n"), "v0 = v1;\n");
        assert!(simplify_show("f(v2 + 0, v3);\n").contains("(v0, v1)"));
        assert_eq!(simplify_show("v1 = v2[v3 + 0];\n"), "v0 = v1[v2];\n");
        assert_eq!(simplify_show("v1 = v2 * v3 + 0;\n"), "v0 = v1 * v2;\n");
        // Same-precedence continuation: `(v2 + 0) - v3`.
        assert_eq!(simplify_show("v1 = v2 + 0 - v3;\n"), "v0 = v1 - v2;\n");
        assert_eq!(simplify_show("v1 = v2 + 0 + 0;\n"), "v0 = v1;\n");
        // Lower-precedence continuation.
        assert_eq!(simplify_show("v1 = v2 + 0 == v3;\n"), "v0 = v1 == v2;\n");
        assert_eq!(simplify_show("v1 = v2 ^ 0 | v3;\n"), "v0 = v1 | v2;\n");
        assert!(simplify_show("v1 = f(v2) + 0;\n").ends_with("(v1);\n"));
        assert_eq!(simplify_show("v1 = (v2 + 0);\n"), "v0 = v1;\n");
        assert_eq!(simplify_show("v1 = (int)v2 + 0;\n"), "v0 = (int)v1;\n");
    }

    #[test]
    fn non_identities_and_unsafe_contexts_stay() {
        for code in [
            "v1 = v2 == 0;\n",
            "v1 = v2 != 0;\n",
            "v1 = v2 & 0;\n",
            "v1 = v2 * 0;\n",
            "v1 = v2 << 0;\n",
            "v1 = v2 >> 0;\n",
            "v1 = v2 < 0;\n",
            "v1 = v2 > 0;\n",
            "v1 += 0;\n",
            "v1 -= 0;\n",
            "v1 |= 0;\n",
            // `0` is not the whole right operand.
            "v1 = v2 + 0 * v3;\n",
            "v1 = v2 - 0[v3];\n",
            // `^ 0` followed by a tighter operator.
            "v1 = v2 ^ 0 & v3;\n",
            // Unary minus after a cast, not a subtraction.
            "v1 = (int)-0;\n",
            "v1 = (unsigned int)+0;\n",
            // Unary operators.
            "v1 = -0;\n",
            "return -0;\n",
            "f(-0, +0);\n",
            // `sizeof` sees the promoted type.
            "v1 = sizeof(v2 + 0);\n",
            // Control headers are not operands.
            "if (v1) -0;\n",
            // The number would touch the operator: `0x1e-1` is one malformed C number.
            "v1 = 0x1e + 0-1;\n",
        ] {
            assert_eq!(simplified(code), lex(code), "{code}");
        }
    }

    #[test]
    fn add_zero_stays_where_floats_may_appear() {
        // `-0.0 + 0` is `+0.0`, so `+ 0` stays in a function with floating-point values.
        let code = "void FUN_00401000(float a1) { v1 = a1 + 0; }";
        assert_eq!(simplified(code), lex(code));
        let code = "int FUN_00401000(int a1) { v1 = a1 + 0; v2 = 1.5; }";
        assert_eq!(simplified(code), lex(code));
        // `- 0` is an identity for floats too.
        assert_eq!(
            simplify_show("void FUN_00401000(float a1) { v1 = a1 - 0; }"),
            "void fn_401000(float v0) { v1 = v0; }\n"
        );
    }

    // -----------------------------------------------------------------------
    // Redundant parentheses
    // -----------------------------------------------------------------------

    #[test]
    fn parens_around_single_primaries_drop_where_safe() {
        assert_eq!(simplify_show("v1 = (v2);\n"), "v0 = v1;\n");
        assert_eq!(simplify_show("v1 = v2 - (1);\n"), "v0 = v1 - 1;\n");
        assert_eq!(simplify_show("v1 = ((v2));\n"), "v0 = v1;\n");
        assert_eq!(simplify_show("v1 = (int)(v2);\n"), "v0 = (int)v1;\n");
        assert_eq!(simplify_show("return (v1);\n"), "return v0;\n");
        assert_eq!(
            simplify_show("v1[(v2)] = (v3) + 1;\n"),
            "v0[v1] = v2 + 1;\n"
        );
    }

    #[test]
    fn parens_that_carry_meaning_stay() {
        for code in [
            // Calls.
            "f(v1);\n",
            "v1 = (*v2)(v3);\n",
            // Statement headers.
            "if (v1) v2 = 1;\n",
            "while (v1) v2 = 1;\n",
            "switch (v1) { }\n",
            // `sizeof` and `return(` without a space.
            "v1 = sizeof(v2);\n",
            "return(v1);\n",
            // Postfix use after the group.
            "v1 = (v2)[3];\n",
            "v1 = (v2)->x;\n",
            // Statement start.
            "(v1);\n",
            // The number would touch the operator: `0x1e+1` is one malformed C number.
            "v1 = (0x1e)+1;\n",
        ] {
            assert_eq!(simplified(code), lex(code), "{code}");
        }
    }

    // -----------------------------------------------------------------------
    // Whole-function behavior
    // -----------------------------------------------------------------------

    #[test]
    fn simd_style_function_shrinks_and_stays_valid() {
        let mut code = String::from("void FUN_00401200(uint *a1, uint *a2)\n{\n");
        for n in 10..60 {
            code.push_str(&format!("  undefined1 auStack_{n:x} [16];\n"));
        }
        code.push_str("  uint uVar1;\n  int iVar2 = 0;\n\n");
        code.push_str("  uVar1 = (uint)(uint)*a1 + 0;\n");
        code.push_str("  *a2 = (uVar1 ^ 0) | 0;\n");
        code.push_str("  *a2 = *a2 + iVar2;\n}\n");
        let before = lex(&code);
        let toks = simplified(&code);
        assert_balanced(&toks);
        assert!(
            toks.len() * 3 < before.len(),
            "{} vs {}",
            toks.len(),
            before.len()
        );
        assert_eq!(
            show(&toks).lines().skip(1).collect::<Vec<_>>().join("\n"),
            concat!(
                "{\n",
                "  unsigned int v52;\n",
                "  int v53 = 0;\n",
                "\n",
                "  v52 = (unsigned int)*v0;\n",
                "  *v1 = v52;\n",
                "  *v1 = *v1 + v53;\n",
                "}",
            )
        );
    }

    #[test]
    fn simplify_is_idempotent_and_never_adds_tokens() {
        let code = concat!(
            "int f(int a1)\n{\n  char v57 [16];\n  int v1 = (int)(int)a1 + 0;\n\n",
            "  return (v1) ^ 0;\n}\n",
        );
        let before = lex(code);
        let once = simplified(code);
        let mut twice = once.clone();
        simplify_tokens(&mut twice);
        assert_eq!(once, twice);
        // Every output token is an input token, in order.
        let mut it = before.iter();
        for t in &once {
            assert!(it.any(|b| b == t), "{t:?} is not from the input");
        }
    }

    #[test]
    fn kuna_documents_come_out_simplified() {
        let doc = br#"{"functions": [{"name": "mix", "address": 4198400,
            "code": "void mix(uint *a1)\n{\n  char v57 [16];\n  uint v1;\n\n  v1 = (uint)(uint)*a1 ^ 0;\n  *a1 = v1 + 0;\n}\n",
            "variables": [{"name": "a1", "arg_index": 0}, {"name": "v57"}, {"name": "v1"}]}]}"#;
        let toks =
            crate::translate::translate_kuna_json(doc, 0x401000, &HandleIndex::new()).unwrap();
        for t in &toks {
            t.validate().unwrap();
        }
        assert_eq!(
            show(&toks),
            concat!(
                "void fn_401000(unsigned int *v0)\n",
                "{\n",
                "  unsigned int v2;\n",
                "\n",
                "  v2 = (unsigned int)*v0;\n",
                "  *v0 = v2;\n",
                "}\n",
            )
        );
    }

    #[test]
    fn empty_and_degenerate_streams_are_safe() {
        for code in [
            "",
            "{",
            "}",
            ")",
            "(",
            "+ 0",
            "(int)(int)",
            "{\n",
            "{\n  int v1;\n",
        ] {
            let toks = simplified(code);
            assert!(toks.len() <= lex(code).len());
        }
    }

    // -----------------------------------------------------------------------
    // Idiom rewrites: shared helpers
    // -----------------------------------------------------------------------

    /// A function whose parameter `a1` becomes `v0` and whose locals keep their numbers when
    /// declared in order (`v1`, `v2`, ...).
    fn func(decls: &str, body: &str) -> String {
        format!("void FUN_00401000(uint64_t a1)\n{{\n{decls}\n\n  {body}\n}}\n")
    }

    /// The body line of [`func`] after simplification.
    fn body_of(decls: &str, body: &str) -> String {
        let toks = simplified(&func(decls, body));
        assert!(toks.iter().all(|t| t.validate().is_ok()));
        assert_balanced(&toks);
        let out = show(&toks);
        let line = out.lines().rev().nth(1).unwrap_or_default();
        line.trim().to_string()
    }

    fn unchanged(decls: &str, body: &str) {
        let code = func(decls, body);
        let mut want = lex(&code);
        // Only the passes that existed before idiom rewriting may touch the stream.
        for _ in 0..MAX_ROUNDS {
            let mut c = collapse_identical_casts(&mut want);
            c |= fold_trivial_identities(&mut want);
            c |= drop_redundant_parens(&mut want);
            if !c {
                break;
            }
        }
        prune_unused_declarations(&mut want);
        let got = simplified(&code);
        assert!(got.iter().all(|t| t.validate().is_ok()));
        assert_eq!(show(&got), show(&want), "{decls} / {body}");
    }

    const U64: &str = "  uint64_t v1;\n  uint64_t v2;";
    const U32: &str = "  uint32_t v1;\n  uint32_t v2;";

    // -----------------------------------------------------------------------
    // Proven types
    // -----------------------------------------------------------------------

    #[test]
    fn types_come_from_parameters_and_single_declarations() {
        let code = concat!(
            "void f(uint64_t a1, unsigned int a2, int a3, uint64_t *a4, unsigned long long a5)\n",
            "{\n",
            "  uint32_t v5;\n",
            "  unsigned long v6;\n",
            "  size_t v7;\n",
            "  uint16_t v8;\n",
            "  uint8_t v9;\n",
            "  unsigned short v10;\n",
            "  long v11;\n",
            "  volatile uint64_t v12;\n",
            "  uint64_t v13, v14;\n",
            "  uint64_t v15[4];\n",
            "  uint64_t v16 = 0;\n",
            "  uint64_t v17;\n",
            "  unsigned v18;\n",
            "  long unsigned int v19;\n",
            "  for (uint32_t v20 = 0; v20 < 3; v20++) {\n",
            "    int v17;\n",
            "  }\n",
            "}\n",
        );
        let toks = lex(code);
        let parens = Parens::new(&toks);
        let types = Types::new(&toks, &parens);
        let w = |id| types.wrapping_width(id);
        assert_eq!(w(0), Some(64));
        assert_eq!(w(1), Some(32));
        assert_eq!(w(2), None, "int");
        assert_eq!(w(3), None, "pointer");
        assert_eq!(w(4), Some(64));
        assert_eq!(w(5), Some(32));
        assert_eq!(w(6), Some(64));
        assert_eq!(w(7), Some(64));
        assert_eq!(w(8), None, "uint16_t promotes to int");
        assert_eq!(w(9), None, "uint8_t promotes to int");
        assert_eq!(w(10), None, "unsigned short promotes to int");
        assert_eq!(w(11), None, "signed");
        assert_eq!(w(12), None, "volatile");
        assert!(!types.pure_local(12));
        assert_eq!(w(13), None, "several declarators");
        assert_eq!(w(14), None, "several declarators");
        assert_eq!(w(15), None, "array");
        assert_eq!(w(16), Some(64), "initialized");
        assert_eq!(w(17), None, "redeclared in a nested block");
        assert_eq!(w(18), Some(32));
        assert_eq!(w(19), Some(64));
        assert_eq!(w(20), Some(32), "for-loop declaration");
        // Undeclared locals have no type.
        let toks = lex("v1 = v2;");
        let types = Types::new(&toks, &Parens::new(&toks));
        assert_eq!(types.wrapping_width(0), None);
    }

    #[test]
    fn nested_declarations_and_deep_parens_are_conservative() {
        // `v1, v2` declared again inside a statement expression in an initializer.
        let decls = "  uint64_t v1;\n  uint64_t v2;\n  uint64_t v3 = ({ int v2, v1; v1; });";
        unchanged(decls, "v2 = (v1 << 19) | (v1 >> 45);");
        // Parenthesis nesting deeper than the cap stays, and never recurses without bound.
        let deep = format!(
            "v2 = {}v1 << 19{} | (v1 >> 45);",
            "(".repeat(20),
            ")".repeat(20)
        );
        unchanged(U64, &deep);
        let deep = format!("v2 = {}v1 - 1{} < 5;", "(".repeat(5000), ")".repeat(5000));
        unchanged(U64, &deep);
    }

    #[test]
    fn declaration_after_a_diag_or_label_still_counts() {
        // A second declaration anywhere removes the proof, whatever precedes it.
        let mut toks = lex(&func(U64, "v2 = (v1 << 19) | (v1 >> 45);"));
        let at = toks
            .iter()
            .rposition(|t| *t == Token::Punct(Punct::RBrace))
            .unwrap();
        toks.splice(
            at..at,
            [
                Token::Diag(DiagCode::FloatingPointOmitted),
                Token::Keyword(Keyword::Int),
                SP,
                Token::Local(1),
                Token::Punct(Punct::Semi),
            ],
        );
        let before = toks.clone();
        simplify_tokens(&mut toks);
        assert_eq!(show(&toks), show(&before));
    }

    // -----------------------------------------------------------------------
    // Rotates
    // -----------------------------------------------------------------------

    #[test]
    fn rotates_lift_to_calc_builtins() {
        for (body, want) in [
            ("v2 = (v1 << 19) | (v1 >> 45);", "v2 = rotl64(v1, 19);"),
            ("v2 = (v1 >> 45) | (v1 << 19);", "v2 = rotl64(v1, 19);"),
            ("v2 = v1 << 19 | v1 >> 45;", "v2 = rotl64(v1, 19);"),
            ("v2 = v1 * 0x80000 | v1 >> 0x2d;", "v2 = rotl64(v1, 19);"),
            ("v2 = v1 * 0x2000000 | v1 >> 0x27;", "v2 = rotl64(v1, 25);"),
            (
                "v2 = (v1 >> 39) + (v1 * 0x2000000);",
                "v2 = rotl64(v1, 25);",
            ),
            ("v2 = v1 * 0x2000000 + (v1 >> 39);", "v2 = rotl64(v1, 25);"),
            ("v2 = (v1 << 19) + (v1 >> 45);", "v2 = rotl64(v1, 19);"),
            ("v2 = (v1 >> 13) | (v1 << 51);", "v2 = rotr64(v1, 13);"),
            ("v2 = v1 * (1 << 19) | v1 >> 45;", "v2 = rotl64(v1, 19);"),
            ("v2 = ((v1 << 19)) | ((v1 >> 45));", "v2 = rotl64(v1, 19);"),
            ("v2 = (v1 << 19 | v1 >> 45);", "v2 = (rotl64(v1, 19));"),
            (
                "v2 = v2 ^ (v1 << 19 | v1 >> 45);",
                "v2 = v2 ^ (rotl64(v1, 19));",
            ),
            (
                "v2 = (v1 << 19 | v1 >> 45) ^ v2;",
                "v2 = (rotl64(v1, 19)) ^ v2;",
            ),
            (
                "v2 = v1 << 19 | v1 >> 45 | v2;",
                "v2 = rotl64(v1, 19) | v2;",
            ),
            ("v2 = a1 << 1 | a1 >> 63;", "v2 = rotl64(v0, 1);"),
            (
                "v2 = memset(v1 << 1 | v1 >> 63, 2);",
                "v2 = memset(rotl64(v1, 1), 2);",
            ),
            ("return(v1 << 19)|(v1 >> 45);", "return rotl64(v1, 19);"),
            (
                "v2 = (v1 << 7 | v1 >> 57) ^ (v1 << 9 | v1 >> 55);",
                "v2 = (rotl64(v1, 7)) ^ (rotl64(v1, 9));",
            ),
        ] {
            assert_eq!(body_of(U64, body), want, "{body}");
        }
    }

    #[test]
    fn rotates_32_bit_and_casts() {
        for (body, want) in [
            ("v2 = (v1 << 13) | (v1 >> 19);", "v2 = rotl32(v1, 13);"),
            ("v2 = v1 * 0x2000 | v1 >> 0x13;", "v2 = rotl32(v1, 13);"),
            ("v2 = (v1 >> 7) | (v1 << 25);", "v2 = rotr32(v1, 7);"),
            ("v2 = v1 * (1 << 3) | v1 >> 29;", "v2 = rotl32(v1, 3);"),
            ("v2 = v1 * 0x80000000 | v1 >> 1;", "v2 = rotl32(v1, 31);"),
        ] {
            assert_eq!(body_of(U32, body), want, "{body}");
        }
        // A cast of any local to a wrapping unsigned type is a pure atom of that type.
        let decls = "  int v1;\n  uint64_t v2;";
        assert_eq!(
            body_of(decls, "v2 = (uint32_t)v1 << 7 | (uint32_t)v1 >> 25;"),
            "v2 = rotl32((uint32_t)v1, 7);"
        );
        assert_eq!(
            body_of(decls, "v2 = ((uint64_t)v1 << 3) + ((uint64_t)v1 >> 61);"),
            "v2 = rotl64((uint64_t)v1, 3);"
        );
    }

    #[test]
    fn non_rotates_and_unsafe_rotate_contexts_stay() {
        for body in [
            // Shift amounts that do not sum to the width.
            "v2 = (v1 << 19) | (v1 >> 44);",
            "v2 = v1 * 0x80000 | v1 >> 0x2c;",
            "v2 = (v1 << 0) | (v1 >> 64);",
            "v2 = (v1 << 64) | (v1 >> 0);",
            // Not a power of two, or two left shifts.
            "v2 = v1 * 0x80001 | v1 >> 0x2d;",
            "v2 = (v1 << 19) | (v1 << 45);",
            // Different operands.
            "v2 = (v1 << 19) | (v2 >> 45);",
            // A tighter operator steals the first operand: `(v2 * v1) << 19`.
            "v2 = v2 * v1 << 19 | v1 >> 45;",
            "v2 = v2 ^ v1 << 19 | v1 >> 45;",
            "v2 = v2 | v1 << 19 | v1 >> 45;",
            "v2 = -v1 << 19 | v1 >> 45;",
            "v2 = ~v1 << 19 | v1 >> 45;",
            // A tighter operator steals the last operand.
            "v2 = v1 << 19 | v1 >> 45 << 1;",
            "v2 = v1 << 19 | v1 >> 45 ^ v2;",
            "v2 = (v1 << 19) | (v1 >> 45)[0];",
            // `+` binds tighter than the shifts: `v1 << (19 + v1) >> 45`.
            "v2 = v1 << 19 + v1 >> 45;",
            // A cast applies to the first half only.
            "v2 = (uint64_t)(v1 << 19) | (v1 >> 45);",
            // `(1 << 31)` overflows `int`.
            "v2 = v1 * (1 << 31) | v1 >> 33;",
            // A `sizeof` operand.
            "v2 = sizeof((v1 << 19) | (v1 >> 45));",
        ] {
            unchanged(U64, body);
        }
        for (decls, body) in [
            ("  int v1;\n  int v2;", "v2 = (v1 << 19) | (v1 >> 13);"),
            ("  long v1;\n  long v2;", "v2 = (v1 << 19) | (v1 >> 45);"),
            ("  uint16_t v1;\n  int v2;", "v2 = (v1 << 3) | (v1 >> 13);"),
            ("  uint8_t v1;\n  int v2;", "v2 = (v1 << 3) | (v1 >> 5);"),
            (
                "  uint64_t *v1;\n  int v2;",
                "v2 = (v1 << 19) | (v1 >> 45);",
            ),
            (
                "  volatile uint64_t v1;\n  int v2;",
                "v2 = (v1 << 19) | (v1 >> 45);",
            ),
            // A 32-bit operand shifted as if it were 64-bit.
            (U32, "v2 = (v1 << 19) | (v1 >> 45);"),
            // `2147483648` is `long`, which widens the product.
            (U32, "v2 = v1 * 2147483648 | v1 >> 1;"),
            // `1L` is `long`, which widens the product.
            (U32, "v2 = v1 * (1L << 3) | v1 >> 29;"),
            // A cast to a promoting type.
            (
                "  int v1;\n  int v2;",
                "v2 = (uint16_t)v1 << 3 | (uint16_t)v1 >> 13;",
            ),
        ] {
            unchanged(decls, body);
        }
        // A local redeclared in a nested block has no proven type.
        unchanged(U64, "v2 = (v1 << 19) | (v1 >> 45);\n  { int v1; }");
    }

    // -----------------------------------------------------------------------
    // Wrap-around range checks
    // -----------------------------------------------------------------------

    #[test]
    fn wrap_range_checks_become_plain_comparisons() {
        for (body, want) in [
            (
                "if (v1 - 0x41 <= 0xffffffffffffffbf) v2 = 1;",
                "if (v1 == 0 || v1 > 0x40) v2 = 1;",
            ),
            (
                "v2 = v1 - 0x41 <= 0xffffffffffffffbf;",
                "v2 = (v1 == 0 || v1 > 0x40);",
            ),
            (
                "if (v1 + 0xffffffffffffffff < 0x40) v2 = 1;",
                "if (v1 >= 1 && v1 <= 0x40) v2 = 1;",
            ),
            (
                "if (v1 - 0x30 < 10) v2 = 1;",
                "if (v1 >= 0x30 && v1 <= 0x39) v2 = 1;",
            ),
            (
                "if ((v1 - 0x30) < 10) v2 = 1;",
                "if (v1 >= 0x30 && v1 <= 0x39) v2 = 1;",
            ),
            (
                "while (v1 - 0x30 > 9) v2 = 1;",
                "while (v1 < 0x30 || v1 > 0x39) v2 = 1;",
            ),
            ("if (v1 - 5 >= 3) v2 = 1;", "if (v1 < 5 || v1 > 7) v2 = 1;"),
            ("if (v1 - 5 < 1) v2 = 1;", "if (v1 == 5) v2 = 1;"),
            ("if (v1 - 5 >= 1) v2 = 1;", "if (v1 != 5) v2 = 1;"),
            (
                "if (v1 - 1 > 4 && v2) v2 = 1;",
                "if ((v1 == 0 || v1 > 5) && v2) v2 = 1;",
            ),
            (
                "if (!(v1 - 1 < 5)) v2 = 1;",
                "if (!(v1 >= 1 && v1 <= 5)) v2 = 1;",
            ),
            ("v2 = v2 == v1 - 1 < 5;", "v2 = v2 == (v1 >= 1 && v1 <= 5);"),
            ("v2 = v1 - 1 < 5 < v2;", "v2 = (v1 >= 1 && v1 <= 5) < v2;"),
            (
                "v2 = v1 - 0x8000000000000000 < 0x8000000000000000;",
                "v2 = v1 >= 0x8000000000000000;",
            ),
            (
                "v2 = v1 + 0x8000000000000000 < 0x8000000000000000;",
                "v2 = v1 >= 0x8000000000000000;",
            ),
            ("v2 = v1 - 1 <= 0xfffffffffffffffe;", "v2 = v1 >= 1;"),
            (
                "v2 = v1 - 1 <= 0xfffffffffffffffd;",
                "v2 = (v1 >= 1 && v1 <= 0xfffffffffffffffe);",
            ),
            (
                "v2 = (v1 - 1 < 5) ? v1 : v2;",
                "v2 = (v1 >= 1 && v1 <= 5) ? v1 : v2;",
            ),
            // `+ -0x1` normalizes to `+ 0xffffffffffffffff` first.
            (
                "if (v1 + -0x1 < 0x40) v2 = 1;",
                "if (v1 >= 1 && v1 <= 0x40) v2 = 1;",
            ),
            // A decimal bound above `LONG_MAX` has no standard type, so it goes out in hex.
            (
                "v2 = v1 - 10 <= 9223372036854775807;",
                "v2 = (v1 >= 10 && v1 <= 0x8000000000000009);",
            ),
        ] {
            assert_eq!(body_of(U64, body), want, "{body}");
        }
        for (body, want) in [
            (
                "if (v1 - 0x61 < 0x1a) v2 = 1;",
                "if (v1 >= 0x61 && v1 <= 0x7a) v2 = 1;",
            ),
            (
                "if (v1 + 0xffffffbf <= 0x19) v2 = 1;",
                "if (v1 >= 0x41 && v1 <= 0x5a) v2 = 1;",
            ),
            (
                "if (v1 - 0x41 <= 0xffffffbf) v2 = 1;",
                "if (v1 == 0 || v1 > 0x40) v2 = 1;",
            ),
            (
                "if (v1 - 0x41 <= 0xffffffbe) v2 = 1;",
                "if (v1 >= 0x41) v2 = 1;",
            ),
            // A decimal bound above `INT_MAX` is `long`, so it goes out in hex.
            (
                "v2 = v1 - 10 <= 2147483647;",
                "v2 = (v1 >= 10 && v1 <= 0x80000009);",
            ),
        ] {
            assert_eq!(body_of(U32, body), want, "{body}");
        }
        let decls = "  int v1;\n  int v2;";
        assert_eq!(
            body_of(decls, "if ((uint64_t)v1 - 1 < 0x40) v2 = 1;"),
            "if ((uint64_t)v1 >= 1 && (uint64_t)v1 <= 0x40) v2 = 1;"
        );
    }

    #[test]
    fn unproven_or_unsafe_range_checks_stay() {
        for body in [
            // Constant predicates.
            "if (v1 - 1 < 0) v2 = 1;",
            "if (v1 - 1 >= 0) v2 = 1;",
            "if (v1 - 1 <= 0xffffffffffffffff) v2 = 1;",
            // A large subtraction or a small addition is not a wrap-around check.
            "if (v1 + 5 < 10) v2 = 1;",
            "if (v1 - 0x8000000000000001 < 10) v2 = 1;",
            // Equality is left alone.
            "if (v1 - 1 == 5) v2 = 1;",
            // A tighter operator on either side.
            "if (v2 * v1 - 1 < 5) v2 = 1;",
            "if (v2 - v1 - 1 < 5) v2 = 1;",
            "if (-v1 - 1 < 5) v2 = 1;",
            "if (v1 - 1 < 5 * v2) v2 = 1;",
            "if (v1 - 1 < 5 + v2) v2 = 1;",
            "if (v2 < v1 - 1 < 5) v2 = 1;",
            // A non-constant bound.
            "if (v1 - 1 < v2) v2 = 1;",
            // An unsuffixed decimal above `LONG_MAX` has no standard type.
            "if (v1 - 1 < 18446744073709551615) v2 = 1;",
            "v2 = sizeof(v1 - 1 < 5);",
        ] {
            unchanged(U64, body);
        }
        for body in [
            // A `long` bound makes the comparison signed 64-bit.
            "if (v1 - 1 < 0x100000000) v2 = 1;",
            // A decimal above `INT_MAX` is `long`.
            "if (v1 - 1 < 3000000000) v2 = 1;",
            "if (v1 + 4294967295 < 5) v2 = 1;",
        ] {
            unchanged(U32, body);
        }
        for decls in [
            "  int v1;\n  int v2;",
            "  int64_t v1;\n  int v2;",
            "  uint8_t v1;\n  int v2;",
            "  uint16_t v1;\n  int v2;",
            "  unsigned char v1;\n  int v2;",
            "  char v1;\n  int v2;",
            "  uint64_t *v1;\n  int v2;",
            "  volatile uint64_t v1;\n  int v2;",
        ] {
            unchanged(decls, "if (v1 - 0x30 < 10) v2 = 1;");
            unchanged(decls, "if (v1 + 0xffffffff < 0x40) v2 = 1;");
        }
        // Undeclared operands.
        let code = "if (v30 - 0x30 < 10) v1 = 1;";
        assert_eq!(simplified(code), lex(code));
    }

    #[test]
    fn operators_after_typedef_casts_stay_unary() {
        // `(int128_t)` may be a cast, so the `-`, `&`, or `*` after it may be unary and the
        // operand that follows is not a whole operand of a binary operator.
        for body in [
            "v2 = (int128_t)-a1 * -0x1;",
            "v2 = (int128_t)&a1 - 1 < 5;",
            "v2 = (int128_t)&a1 * 0x80000 + (a1 >> 0x2d);",
            "v2 = (int128_t)*a1 - 1 < 5;",
            "v2 = (int128_t)+a1 - 1 < 5;",
        ] {
            unchanged(U64, body);
        }
    }

    #[test]
    fn range_pred_matches_brute_force_on_8_bits() {
        let max = 0xffu64;
        for d in 0..=max {
            for b in 0..=max {
                for op in [CmpOp::Lt, CmpOp::Le, CmpOp::Gt, CmpOp::Ge] {
                    let direct = |x: u64| {
                        let y = (x + d) & max;
                        match op {
                            CmpOp::Lt => y < b,
                            CmpOp::Le => y <= b,
                            CmpOp::Gt => y > b,
                            CmpOp::Ge => y >= b,
                        }
                    };
                    match range_pred(max, d, op, b) {
                        Some(pred) => {
                            for x in 0..=max {
                                assert_eq!(pred.eval(x), direct(x), "{d} {op:?} {b} {pred:?} {x}");
                            }
                            // Each form keeps its own invariants.
                            match pred {
                                RangePred::Between(lo, hi) => {
                                    assert!(0 < lo && lo < hi && hi < max)
                                }
                                RangePred::Outside(lo, hi) => {
                                    assert!(1 < lo && lo < hi && hi < max)
                                }
                                RangePred::ZeroOrAbove(hi) => assert!(1 < hi + 1 && hi < max),
                                _ => {}
                            }
                        }
                        None => {
                            let all = (0..=max).all(direct);
                            let none = !(0..=max).any(direct);
                            assert!(all || none, "{d} {op:?} {b}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn range_pred_matches_at_boundaries_on_32_and_64_bits() {
        for max in [u64::from(u32::MAX), u64::MAX] {
            let edges = |v: u64| {
                [
                    0,
                    1,
                    2,
                    v.wrapping_sub(1) & max,
                    v,
                    v.wrapping_add(1) & max,
                    max - 1,
                    max,
                ]
            };
            let mut seeds = vec![
                0,
                1,
                9,
                10,
                0x30,
                0x40,
                0x41,
                max / 2,
                max / 2 + 1,
                max - 0x40,
                max - 1,
                max,
            ];
            seeds.extend([0x61c88647 & max, 0x9e3779b9 & max]);
            for &a in &seeds {
                for &b in &seeds {
                    for op in [CmpOp::Lt, CmpOp::Le, CmpOp::Gt, CmpOp::Ge] {
                        let d = 0u64.wrapping_sub(a) & max;
                        let direct = |x: u64| {
                            let y = x.wrapping_add(d) & max;
                            match op {
                                CmpOp::Lt => y < b,
                                CmpOp::Le => y <= b,
                                CmpOp::Gt => y > b,
                                CmpOp::Ge => y >= b,
                            }
                        };
                        let Some(pred) = range_pred(max, d, op, b) else {
                            for x in edges(a).into_iter().chain(edges(b)) {
                                assert_eq!(direct(x), direct(0), "{a:#x} {op:?} {b:#x}");
                            }
                            continue;
                        };
                        let mut xs: Vec<u64> = edges(a).into_iter().chain(edges(b)).collect();
                        match pred {
                            RangePred::Eq(v)
                            | RangePred::Ne(v)
                            | RangePred::Le(v)
                            | RangePred::Ge(v)
                            | RangePred::ZeroOrAbove(v) => xs.extend(edges(v)),
                            RangePred::Between(lo, hi) | RangePred::Outside(lo, hi) => {
                                xs.extend(edges(lo));
                                xs.extend(edges(hi));
                            }
                        }
                        for x in xs {
                            assert_eq!(
                                pred.eval(x),
                                direct(x),
                                "{a:#x} {op:?} {b:#x} {pred:?} {x:#x}"
                            );
                        }
                    }
                }
            }
        }
        assert_eq!(
            range_pred(
                u64::MAX,
                0u64.wrapping_sub(0x41),
                CmpOp::Le,
                0xffffffffffffffbf
            ),
            Some(RangePred::ZeroOrAbove(0x40))
        );
        assert_eq!(
            range_pred(u64::MAX, u64::MAX, CmpOp::Lt, 0x40),
            Some(RangePred::Between(1, 0x40))
        );
        assert_eq!(
            range_pred(u64::MAX, 0u64.wrapping_sub(0x30), CmpOp::Lt, 10),
            Some(RangePred::Between(0x30, 0x39))
        );
    }

    // -----------------------------------------------------------------------
    // Negative hex constants
    // -----------------------------------------------------------------------

    #[test]
    fn negative_hex_becomes_its_unsigned_value() {
        for (body, want) in [
            (
                "v1 = v1 * -0x61c8864e7a143579;",
                "v1 = v1 * 0x9e3779b185ebca87;",
            ),
            ("v1 = -0x61c88647;", "v1 = 0xffffffff9e3779b9;"),
            ("v1 = v1 ^ -0x61c88647;", "v1 = v1 ^ 0xffffffff9e3779b9;"),
            ("v1 *= -0x3d4d51c2d82b14b1;", "v1 *= 0xc2b2ae3d27d4eb4f;"),
            ("v1 += -0x10;", "v1 += 0xfffffffffffffff0;"),
            ("v1 = v1 & -0x10;", "v1 = v1 & 0xfffffffffffffff0;"),
            ("v1 = v1 | -0x1;", "v1 = v1 | 0xffffffffffffffff;"),
            (
                "v2 = v1 * -0x10 + v2;",
                "v2 = v1 * 0xfffffffffffffff0 + v2;",
            ),
            (
                "v1 = v1 ^ -0x8000000000000000;",
                "v1 = v1 ^ 0x8000000000000000;",
            ),
            ("v1 = v1 ^ -0x100000000;", "v1 = v1 ^ 0xffffffff00000000;"),
            ("if (v2) v1 = -0x10;", "if (v2) v1 = 0xfffffffffffffff0;"),
            ("v1=-0x10;", "v1=0xfffffffffffffff0;"),
        ] {
            assert_eq!(body_of(U64, body), want, "{body}");
        }
        for (body, want) in [
            ("v1 = v1 ^ -0x61c88647;", "v1 = v1 ^ 0x9e3779b9;"),
            ("v1 = -0x61c88647;", "v1 = 0x9e3779b9;"),
            ("v1 = v1 * -0x61c88647;", "v1 = v1 * 0x9e3779b9;"),
            ("v1 ^= -0x7a143589;", "v1 ^= 0x85ebca77;"),
            ("v1 = v1 + -0x80000000;", "v1 = v1 + 0x80000000;"),
            // An assignment keeps the low 32 bits, whatever the literal's type.
            ("v1 += -0xffffffff;", "v1 += 0x1;"),
        ] {
            assert_eq!(body_of(U32, body), want, "{body}");
        }
    }

    #[test]
    fn negative_hex_stays_outside_proven_unsigned_contexts() {
        for body in [
            // Binary subtraction, not a negative literal.
            "v1 = v1 - 0x10;",
            "v1 = v2 * v1 - 0x10;",
            // Decimal literals and zero.
            "v1 = -16;",
            "v1 = -0x0;",
            // The literal is not the whole right operand.
            "v1 = -0x10 >> 2;",
            "v1 = -0x10 + v2;",
            "v1 = v1 ^ -0x10 * v2;",
            "v1 = v1 + -0x10 * v2;",
            // The local is not the whole left operand.
            "v1 = v2 * v1 ^ -0x10;",
            "v1 = v2 ^ v1 ^ -0x10;",
            "*v1 = -0x10;",
            // Operators outside the list.
            "v1 = v1 - -0x10;",
            "v1 = v1 / -0x10;",
            "v1 = v1 >> -0x10;",
            "v1 -= -0x10;",
            "if (v1 < -0x10) v2 = 1;",
            // `-0x80000000` is `unsigned int`: its negation zero-extends to 64 bits.
            "v1 = v1 ^ -0x80000000;",
            "v1 = -0xffffffff;",
            "v1 = sizeof(v1 ^ -0x10);",
        ] {
            unchanged(U64, body);
        }
        for body in [
            // A 64-bit literal makes the operation `long`.
            "v1 = v1 ^ -0x100000000;",
            "v1 = v1 * -0x61c8864e7a143579;",
        ] {
            unchanged(U32, body);
        }
        for decls in [
            "  int v1;\n  int v2;",
            "  int64_t v1;\n  int v2;",
            "  uint16_t v1;\n  int v2;",
            "  uint8_t v1;\n  int v2;",
            "  uint64_t *v1;\n  int v2;",
        ] {
            unchanged(decls, "v1 = v1 * -0x61c88647;");
            unchanged(decls, "v1 = -0x61c88647;");
        }
    }

    // -----------------------------------------------------------------------
    // Idiom rewrites: whole-stream properties
    // -----------------------------------------------------------------------

    #[test]
    fn idiom_rewrites_are_idempotent_and_valid() {
        let code = func(
            "  uint64_t v1;\n  uint64_t v2;\n  uint32_t v3;",
            concat!(
                "v2 = v1 * 0x80000 | v1 >> 0x2d;\n",
                "  v3 = (v3 << 13) | (v3 >> 19);\n",
                "  v2 = v2 * -0x61c8864e7a143579;\n",
                "  v3 = v3 ^ -0x61c88647;\n",
                "  if (v1 - 0x41 <= 0xffffffffffffffbf) v2 = 1;\n",
                "  if (v1 + -0x1 < 0x40) v3 = 2;",
            ),
        );
        let once = simplified(&code);
        assert!(once.iter().all(|t| t.validate().is_ok()));
        assert_balanced(&once);
        let mut twice = once.clone();
        simplify_tokens(&mut twice);
        assert_eq!(once, twice);
        assert_eq!(
            show(&once).lines().skip(6).collect::<Vec<_>>().join("\n"),
            concat!(
                "  v2 = rotl64(v1, 19);\n",
                "  v3 = rotl32(v3, 13);\n",
                "  v2 = v2 * 0x9e3779b185ebca87;\n",
                "  v3 = v3 ^ 0x9e3779b9;\n",
                "  if (v1 == 0 || v1 > 0x40) v2 = 1;\n",
                "  if (v1 >= 1 && v1 <= 0x40) v3 = 2;\n",
                "}",
            )
        );
    }

    #[test]
    fn kuna_documents_get_rotates_from_parameter_types() {
        let doc = br#"{"functions": [{"name": "mix", "address": 4198400,
            "code": "unsigned long mix(unsigned long a1)\n{\n  return a1 * 0x2000000 | a1 >> 0x27;\n}\n",
            "variables": [{"name": "a1", "arg_index": 0}]}]}"#;
        let toks =
            crate::translate::translate_kuna_json(doc, 0x401000, &HandleIndex::new()).unwrap();
        assert!(toks.iter().all(|t| t.validate().is_ok()));
        assert_eq!(
            show(&toks),
            "unsigned long fn_401000(unsigned long v0)\n{\n  return rotl64(v0, 25);\n}\n"
        );
    }

    #[test]
    fn typedef_cast_before_unary_zero_is_preserved() {
        // Non-keyword typedefs (`int128_t` -> SafeToken `__int128`, user typedef -> SymRef)
        // followed by unary `-0` or `+0` must never lose the `0` operand.
        let int128_neg = "void main(int v1, int v2) { v1 = (int128_t)-0; v1 = (int128_t)-0 + v2; }";
        let out = show(&simplified(int128_neg));
        assert!(
            out.contains("v0 = (__int128)-0; v0 = (__int128)-0 + v1;"),
            "int128_t cast -0 was corrupted: {out}"
        );

        let sym_pos = "void f(int v1) { v1 = (my_custom_typedef)+0; }";
        let out_sym = show(&simplified(sym_pos));
        assert!(
            out_sym.contains(")+0;"),
            "typedef cast +0 was corrupted: {out_sym}"
        );
        assert!(
            !out_sym.contains(");"),
            "typedef cast lost operand: {out_sym}"
        );
    }
}
