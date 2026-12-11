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
//! 6. Byte swaps become `calc` built-ins: with `uint32_t v1`,
//!    `v1 >> 24 | (v1 >> 8 & 0xff00) | (v1 << 8 & 0xff0000) | v1 << 24` becomes `bswap32(v1)`
//!    (and `bswap16`, `bswap64`).
//! 7. Rotates become calls to the `calc` built-ins: with `uint64_t v3`, `v3 * 0x80000 | v3 >> 0x2d`
//!    becomes `rotl64(v3, 19)`. With `uint8_t v1`, `(uint8_t)(v1 << 3 | v1 >> 5)` becomes
//!    `rotl8(v1, 3)` (and `rotl16`), but only where a cast, a mask, or an assignment truncates the
//!    bits that `int` promotion keeps.
//! 8. Strength-reduced unsigned division and remainder fold back: with `uint32_t v1`,
//!    `(uint32_t)((uint64_t)v1 * 0xcccccccd >> 0x23)` becomes `(v1 / 10)`, and
//!    `v1 - (v1 / 10) * 10` becomes `(v1 % 10)`.
//! 9. SSE/AVX byte-equality checks (`pcmpeqb` lanes into a byte array, then a `pmovmskb` mask
//!    compared with all ones) become `memcmp(&v1, &dat_402010, 8) == 0 && ...`.
//! 10. Unused declarations in the function's leading declaration block go: `char v57 [16];` is
//!     removed when `v57` appears nowhere else. Declarations with an initializer, parameters, and
//!     any line that is not plainly a declaration stay.
//!
//! Rewrites 6 to 8 evaluate the expression bit by bit under C17 promotion: every
//! result bit must be zero or a copy of one operand bit, and anything undefined or
//! implementation-defined fails the rewrite. Rewrite 9 holds under every plain-`char` signedness
//! and both plausible right shifts of a negative value.
//!
//! Rewrites 4 to 8 rely on proven integer types. A local's type is proven only when the stream
//! holds exactly one declaration of it (a parameter or a declaration statement) whose shape is
//! `<specifiers> v<N>` with no pointer, array, or typedef. Only `uint32_t`/`unsigned int` and
//! `uint64_t`/`unsigned long`/`size_t`/`uintptr_t` qualify: narrower unsigned types promote to
//! signed `int`, and signed types overflow instead of wrapping. The narrow-rotate and byte-swap
//! proofs also accept `uint8_t`/`unsigned char` and `uint16_t`/`unsigned short` operands, because
//! they model the promotion exactly.

use std::cell::Cell;
use std::collections::HashMap;

use lyse_proto::token::{
    DiagCode, Keyword, Layout, Operator, Punct, Radix, Token, lookup_safe_token, safe_token_name,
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
        changed |= recognize_byte_swaps(tokens);
        changed |= recognize_rotates(tokens);
        changed |= fold_magic_division(tokens);
        changed |= fold_magic_modulo(tokens);
        changed |= fold_simd_equality_masks(tokens);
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

    /// The integer type of a pure local whose single declaration spells a plain integer type.
    fn int_type(&self, id: u32) -> Option<IntType> {
        if !self.pure_local(id) {
            return None;
        }
        match self.vars.get(&id)?.ty? {
            VarType::Int(it) => Some(it),
            VarType::Unknown => None,
        }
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
        if let Some((end, new)) = rotate_at(t, &parens, &types, s)
            .or_else(|| permute_at(t, &parens, &types, s, Want::Rotate))
        {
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
// Expression trees
// ===========================================================================

/// How many operands one expression parse may visit. Bounds the work per start position.
const PARSE_BUDGET: usize = 1024;
/// How deeply one expression parse may nest groups, casts, calls, and subscripts.
const PARSE_DEPTH: u8 = 32;

/// An operand expression parsed from `t[start..=end]`.
///
/// Only the shapes the idiom rewrites below inspect are parsed: numbers, locals, data references,
/// casts, groups, the arithmetic and bitwise binary operators, subscripts, unary `*` and `&`, and
/// calls to host safe-token names. Every other token ends the parse.
#[derive(Clone, Debug)]
struct Node {
    start: usize,
    end: usize,
    kind: Kind,
}

#[derive(Clone, Debug)]
enum Kind {
    Num(Lit),
    Local(u32),
    Data(u64),
    /// `( type ) operand`; the type tokens are `t[start + 1..close]`.
    Cast {
        close: usize,
        inner: Box<Node>,
    },
    Group(Box<Node>),
    Bin {
        op: Operator,
        l: Box<Node>,
        r: Box<Node>,
    },
    Call {
        name: u16,
        args: Vec<Node>,
    },
    Index {
        base: Box<Node>,
        idx: Box<Node>,
    },
    Deref(Box<Node>),
    AddrOf(Box<Node>),
}

impl Node {
    /// Precedence of the node's top operator: 14 for a cast or prefix operator, 16 for a primary.
    fn prec(&self) -> u8 {
        match &self.kind {
            Kind::Bin { op, .. } => binary_precedence(*op).unwrap_or(0),
            Kind::Cast { .. } | Kind::Deref(_) | Kind::AddrOf(_) => 14,
            _ => 16,
        }
    }

    /// The node without its enclosing groups.
    fn bare(&self) -> &Node {
        let mut n = self;
        while let Kind::Group(inner) = &n.kind {
            n = inner;
        }
        n
    }

    fn num(&self) -> Option<Lit> {
        match self.bare().kind {
            Kind::Num(l) => Some(l),
            _ => None,
        }
    }

    /// The node and the left operands of its binary chain, outermost first. Each one is a
    /// complete operand to its right, because the parse is left-associative.
    fn left_spine(&self) -> Vec<&Node> {
        let mut out = vec![self];
        let mut n = self;
        while let Kind::Bin { l, .. } = &n.kind {
            out.push(l);
            n = l;
        }
        out
    }
}

/// The binary operators an expression tree may hold.
fn is_tree_op(op: Operator) -> bool {
    use Operator::*;
    matches!(
        op,
        Mul | Div | Mod | Add | Sub | Shl | Shr | BitAnd | BitXor | BitOr
    )
}

/// Parse the longest expression starting at `s` whose binary operators bind at least as tightly
/// as `min_prec`. The caller decides from the surrounding tokens whether it is a whole operand.
fn parse_expr(t: &[Token], parens: &Parens, s: usize, min_prec: u8) -> Option<Node> {
    Parser {
        t,
        parens,
        budget: PARSE_BUDGET,
    }
    .expr(s, min_prec, PARSE_DEPTH)
}

struct Parser<'a> {
    t: &'a [Token],
    parens: &'a Parens,
    budget: usize,
}

impl Parser<'_> {
    fn expr(&mut self, s: usize, min_prec: u8, depth: u8) -> Option<Node> {
        let mut lhs = self.unary(s, depth)?;
        // Left-associative precedence climbing. A right operand that does not parse ends the
        // chain; the caller then sees the operator after `lhs` and rejects a partial operand.
        while let Some(o) = next_sig(self.t, lhs.end)
            && let Token::Operator(op) = self.t[o]
            && is_tree_op(op)
            && let Some(prec) = binary_precedence(op)
            && prec >= min_prec
            && let Some(rs) = next_sig(self.t, o)
            && let Some(r) = self.expr(rs, prec + 1, depth)
        {
            lhs = Node {
                start: lhs.start,
                end: r.end,
                kind: Kind::Bin {
                    op,
                    l: Box::new(lhs),
                    r: Box::new(r),
                },
            };
        }
        Some(lhs)
    }

    fn unary(&mut self, s: usize, depth: u8) -> Option<Node> {
        self.budget = self.budget.checked_sub(1)?;
        let depth = depth.checked_sub(1)?;
        let t = self.t;
        let mut node = match t[s] {
            Token::Punct(Punct::LParen) => {
                let close = self.parens.partner[s]?;
                if Parens::cast_content(t, s, close) {
                    let inner = self.unary(next_sig(t, close)?, depth)?;
                    return Some(Node {
                        start: s,
                        end: inner.end,
                        kind: Kind::Cast {
                            close,
                            inner: Box::new(inner),
                        },
                    });
                }
                let inner = self.expr(next_sig(t, s)?, 0, depth)?;
                if next_sig(t, inner.end)? != close {
                    return None;
                }
                Node {
                    start: s,
                    end: close,
                    kind: Kind::Group(Box::new(inner)),
                }
            }
            // The lexer reads `&` and `*` after a cast's `)` as binary operators; in operand
            // position they can only be unary.
            Token::Operator(
                op @ (Operator::Deref | Operator::AddrOf | Operator::Mul | Operator::BitAnd),
            ) => {
                let inner = Box::new(self.unary(next_sig(t, s)?, depth)?);
                let end = inner.end;
                let kind = if matches!(op, Operator::Deref | Operator::Mul) {
                    Kind::Deref(inner)
                } else {
                    Kind::AddrOf(inner)
                };
                return Some(Node {
                    start: s,
                    end,
                    kind,
                });
            }
            Token::Number { .. } => Node {
                start: s,
                end: s,
                kind: Kind::Num(lit(&t[s])?),
            },
            Token::Local(id) => Node {
                start: s,
                end: s,
                kind: Kind::Local(id),
            },
            Token::DataRef(va) => Node {
                start: s,
                end: s,
                kind: Kind::Data(va),
            },
            Token::SafeToken(name) => {
                let open = next_sig(t, s)?;
                if t[open] != Token::Punct(Punct::LParen) {
                    return None;
                }
                let close = self.parens.partner[open]?;
                let mut args = Vec::new();
                let mut at = next_sig(t, open)?;
                while at != close {
                    let a = self.expr(at, 0, depth)?;
                    let n = next_sig(t, a.end)?;
                    args.push(a);
                    if n == close {
                        break;
                    }
                    if t[n] != Token::Punct(Punct::Comma) {
                        return None;
                    }
                    at = next_sig(t, n)?;
                }
                Node {
                    start: s,
                    end: close,
                    kind: Kind::Call { name, args },
                }
            }
            _ => return None,
        };
        while let Some(b) = next_sig(t, node.end)
            && t[b] == Token::Punct(Punct::LBracket)
        {
            let idx = self.expr(next_sig(t, b)?, 0, depth)?;
            let rb = next_sig(t, idx.end)?;
            if t[rb] != Token::Punct(Punct::RBracket) {
                return None;
            }
            node = Node {
                start: node.start,
                end: rb,
                kind: Kind::Index {
                    base: Box::new(node),
                    idx: Box::new(idx),
                },
            };
        }
        Some(node)
    }
}

/// The tokens of `t[a..=b]` without spaces, for comparing two operands.
fn span_key(t: &[Token], a: usize, b: usize) -> Vec<Token> {
    t[a..=b].iter().copied().filter(|x| *x != SP).collect()
}

// ===========================================================================
// Symbolic bit evaluation
// ===========================================================================

/// An integer type as C17 on LP64 lays it out, up to the GNU 128-bit extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CTy {
    width: u8,
    signed: bool,
}

const INT: CTy = CTy {
    width: 32,
    signed: true,
};
const UINT: CTy = CTy {
    width: 32,
    signed: false,
};
const LONG: CTy = CTy {
    width: 64,
    signed: true,
};
const ULONG: CTy = CTy {
    width: 64,
    signed: false,
};

fn promote(ty: CTy) -> CTy {
    if ty.width < 32 { INT } else { ty }
}

/// The usual arithmetic conversions of two integer types. On LP64 `long` holds every
/// `unsigned int`, so a wider signed type wins over a narrower unsigned one.
fn common_type(a: CTy, b: CTy) -> CTy {
    let (a, b) = (promote(a), promote(b));
    if a.signed == b.signed {
        return if a.width >= b.width { a } else { b };
    }
    let (u, s) = if a.signed { (b, a) } else { (a, b) };
    if u.width >= s.width { u } else { s }
}

/// The type of an integer constant, and whether it may instead be the unsigned type of the same
/// width.
///
/// The stream keeps no suffix. A 32-bit token may carry `u`, so a value up to `INT_MAX` is `int`
/// or `unsigned int`; an unsuffixed decimal above `INT_MAX` is `long` but `unsigned int` with `u`,
/// so it has no single type. A 64-bit token may carry `l` or `ul`; it reads as `long` when it fits,
/// which is the stricter reading for every check below.
fn lit_type(l: Lit) -> Option<(CTy, bool)> {
    let dec = l.radix == Radix::Dec;
    if l.width > 32 {
        return if l.value <= i64::MAX as u64 {
            Some((LONG, false))
        } else if !dec {
            Some((ULONG, false))
        } else {
            None
        };
    }
    if l.value <= i32::MAX as u64 {
        Some((INT, true))
    } else if !dec {
        Some((UINT, false))
    } else {
        None
    }
}

/// How an integer type is spelled: its width, its signedness (`None` for plain `char`, whose
/// signedness the implementation picks), and whether the spelling is a pointer to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Spelled {
    width: u8,
    signed: Option<bool>,
    ptr: bool,
}

impl Spelled {
    fn cty(self, char_signed: bool) -> CTy {
        CTy {
            width: self.width,
            signed: self.signed.unwrap_or(char_signed),
        }
    }
}

/// The integer type (or pointer to one) that a cast or a run of declaration specifiers names.
fn spelled_int(ty: &[Token]) -> Option<Spelled> {
    let sig: Vec<Token> = ty.iter().copied().filter(|x| *x != SP).collect();
    let (base, ptr) = match sig.split_last()? {
        (Token::Operator(Operator::Deref | Operator::Mul), rest) => (rest, true),
        _ => (&sig[..], false),
    };
    let int128 = lookup_safe_token("__int128").map(Token::SafeToken);
    if let Some(i128_tok) = int128
        && base.contains(&i128_tok)
    {
        let mut unsigned = false;
        for x in base {
            match *x {
                Token::Keyword(Keyword::Unsigned) => unsigned = true,
                Token::Keyword(Keyword::Signed | Keyword::Const) => {}
                x if x == i128_tok => {}
                _ => return None,
            }
        }
        return Some(Spelled {
            width: 128,
            signed: Some(!unsigned),
            ptr,
        });
    }
    let (VarType::Int(it), false) = specifier_type(base) else {
        return None;
    };
    let plain = it.width == 8
        && base.contains(&Token::Keyword(Keyword::Char))
        && !base
            .iter()
            .any(|x| matches!(x, Token::Keyword(Keyword::Signed | Keyword::Unsigned)));
    Some(Spelled {
        width: it.width,
        signed: if plain { None } else { Some(!it.unsigned) },
        ptr,
    })
}

/// One bit of a value: always zero, or a copy of bit `j` of the source operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bit {
    Zero,
    Src(u16),
}

/// A value whose every bit is zero or a copy of one source bit.
///
/// The operations below follow C17 on LP64 exactly. Whatever is undefined (a signed overflow,
/// a shift by the width or more) or implementation-defined without a model (an out-of-range
/// conversion to a signed type) fails, so a value that evaluates holds for every conforming
/// compiler.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sym {
    ty: CTy,
    /// The type may be `unsigned int` instead of `int`, because a constant may carry `u`.
    fuzzy: bool,
    bits: Vec<Bit>,
}

impl Sym {
    fn source(ty: CTy, first: u16) -> Option<Self> {
        let bits = (0..u16::from(ty.width))
            .map(|j| first.checked_add(j).map(Bit::Src))
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            ty,
            fuzzy: false,
            bits,
        })
    }

    fn width(&self) -> usize {
        self.bits.len()
    }

    /// The bit that extends the value: its sign bit when signed, zero otherwise.
    fn fill(&self) -> Bit {
        if self.ty.signed {
            self.bits.last().copied().unwrap_or(Bit::Zero)
        } else {
            Bit::Zero
        }
    }

    /// Convert to `ty`. Into an unsigned type the result is the value modulo `2^width`; into a
    /// signed type the value must be representable, which holds when every bit at or above the
    /// new sign position copies the old extension bit.
    fn convert(&self, ty: CTy) -> Option<Self> {
        let fill = self.fill();
        let w = usize::from(ty.width);
        if ty.signed && self.bits.iter().skip(w - 1).any(|&b| b != fill) {
            return None;
        }
        Some(Self {
            ty,
            fuzzy: false,
            bits: (0..w)
                .map(|j| self.bits.get(j).copied().unwrap_or(fill))
                .collect(),
        })
    }

    fn promoted(&self) -> Option<Self> {
        if self.ty.width >= 32 {
            return Some(self.clone());
        }
        let mut v = self.convert(INT)?;
        v.fuzzy = self.fuzzy;
        Some(v)
    }

    /// `self << k` in the (already promoted) type. A signed left operand must stay
    /// non-negative and representable, or the shift is undefined.
    fn shift_left(mut self, k: u64) -> Option<Self> {
        let w = self.width();
        let k = usize::try_from(k).ok().filter(|&k| k < w)?;
        if self.ty.signed && self.bits[w - 1 - k..].iter().any(|&b| b != Bit::Zero) {
            return None;
        }
        let mut bits = vec![Bit::Zero; w];
        bits[k..].copy_from_slice(&self.bits[..w - k]);
        self.bits = bits;
        Some(self)
    }

    fn shl(&self, k: u64) -> Option<Self> {
        self.promoted()?.shift_left(k)
    }

    /// `self >> k`. A negative signed left operand gives an implementation-defined result, which
    /// `neg` models or rejects.
    fn shr(&self, k: u64, neg: ShrNeg) -> Option<Self> {
        let mut v = self.promoted()?;
        let w = v.width();
        let k = usize::try_from(k).ok().filter(|&k| k < w)?;
        let sign = v.bits[w - 1];
        let fill = if !v.ty.signed || sign == Bit::Zero {
            Bit::Zero
        } else {
            match neg {
                ShrNeg::Reject => return None,
                ShrNeg::Arithmetic => sign,
                ShrNeg::Logical => Bit::Zero,
            }
        };
        let mut bits = vec![fill; w];
        bits[..w - k].copy_from_slice(&v.bits[k..]);
        v.bits = bits;
        Some(v)
    }

    /// The value converted to the common type it shares with the constant `c`.
    fn widen_for(&self, c: Lit) -> Option<Self> {
        let (lt, lit_fuzzy) = lit_type(c)?;
        let v = self.promoted()?;
        let ty = common_type(v.ty, lt);
        let mut out = v.convert(ty)?;
        out.fuzzy = ty == INT && (v.fuzzy || lit_fuzzy);
        Some(out)
    }

    fn and(&self, c: Lit) -> Option<Self> {
        let mut v = self.widen_for(c)?;
        for (j, b) in v.bits.iter_mut().enumerate() {
            if j >= 64 || (c.value >> j) & 1 == 0 {
                *b = Bit::Zero;
            }
        }
        Some(v)
    }

    fn mul_pow2(&self, c: Lit) -> Option<Self> {
        if !c.value.is_power_of_two() {
            return None;
        }
        self.widen_for(c)?
            .shift_left(u64::from(c.value.trailing_zeros()))
    }

    /// `self | o`, `self ^ o`, or `self + o`. The operands may share no copied bit position
    /// (no carry, and `^` equals `|`); `|` may also repeat the same source bit.
    fn merge(&self, o: &Self, or: bool) -> Option<Self> {
        let (a, b) = (self.promoted()?, o.promoted()?);
        let ty = common_type(a.ty, b.ty);
        let (ca, cb) = (a.convert(ty)?, b.convert(ty)?);
        let bits = ca
            .bits
            .iter()
            .zip(&cb.bits)
            .map(|(&x, &y)| match (x, y) {
                (Bit::Zero, v) | (v, Bit::Zero) => Some(v),
                (x, y) if or && x == y => Some(x),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            ty,
            fuzzy: ty == INT && (a.fuzzy || b.fuzzy),
            bits,
        })
    }
}

/// How `>>` treats a negative signed operand (implementation-defined in C17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShrNeg {
    Reject,
    Arithmetic,
    Logical,
}

/// The implementation choices one evaluation assumes.
#[derive(Clone, Copy, Debug)]
struct Model {
    char_signed: bool,
    shr_negative: ShrNeg,
}

/// No implementation-defined choice: plain `char` never appears in a result and negative values
/// never shift right.
const STRICT: Model = Model {
    char_signed: true,
    shr_negative: ShrNeg::Reject,
};

/// What the operands of an evaluated expression may be.
enum Leaves<'a> {
    /// One pure unsigned integer operand, the same tokens everywhere: a proven local, or a cast
    /// of a pure local to an unsigned type. Records its span and width.
    Atom {
        types: &'a Types,
        atom: Cell<Option<(usize, usize, u8)>>,
    },
    /// The bytes of the byte array `v<k>` of `len` bytes, whose element signedness is `elem`
    /// (`None` for plain `char`). Byte `i` holds source bits `8i..8i+8`.
    Lanes {
        k: u32,
        len: u64,
        elem: Option<bool>,
    },
}

struct Eval<'a> {
    t: &'a [Token],
    model: Model,
    leaves: Leaves<'a>,
}

impl Eval<'_> {
    fn eval(&self, n: &Node) -> Option<Sym> {
        match &n.kind {
            Kind::Group(inner) => self.eval(inner),
            Kind::Cast { close, inner } => {
                if let Some(leaf) = self.cast_leaf(n, *close, inner) {
                    return leaf;
                }
                let sp = spelled_int(&self.t[n.start + 1..*close])?;
                if sp.ptr {
                    return None;
                }
                self.eval(inner)?.convert(sp.cty(self.model.char_signed))
            }
            Kind::Bin { op, l, r } => self.binary(*op, l, r),
            _ => self.leaf(n),
        }
    }

    fn binary(&self, op: Operator, l: &Node, r: &Node) -> Option<Sym> {
        match op {
            Operator::Shl => self.eval(l)?.shl(r.num()?.value),
            Operator::Shr => self.eval(l)?.shr(r.num()?.value, self.model.shr_negative),
            Operator::Mul | Operator::BitAnd => {
                let (x, c) = match (l.num(), r.num()) {
                    (None, Some(c)) => (l, c),
                    (Some(c), None) => (r, c),
                    _ => return None,
                };
                let v = self.eval(x)?;
                if op == Operator::Mul {
                    v.mul_pow2(c)
                } else {
                    v.and(c)
                }
            }
            Operator::BitOr | Operator::BitXor | Operator::Add => {
                let (a, b) = (self.eval(l)?, self.eval(r)?);
                a.merge(&b, op == Operator::BitOr)
            }
            _ => None,
        }
    }

    /// The span and width of the atom, once evaluation has met it.
    fn atom(&self) -> Option<(usize, usize, u8)> {
        match &self.leaves {
            Leaves::Atom { atom, .. } => atom.get(),
            Leaves::Lanes { .. } => None,
        }
    }

    /// Record `t[a..=b]` as the atom, or check that it spells the atom already recorded.
    fn take_atom(&self, a: usize, b: usize, width: u8) -> Option<Sym> {
        let Leaves::Atom { atom, .. } = &self.leaves else {
            return None;
        };
        match atom.get() {
            None => atom.set(Some((a, b, width))),
            Some((a0, b0, w0)) => {
                if w0 != width || span_key(self.t, a0, b0) != span_key(self.t, a, b) {
                    return None;
                }
            }
        }
        Sym::source(
            CTy {
                width,
                signed: false,
            },
            0,
        )
    }

    /// A cast that is itself the atom: `(uint16_t)v3` of a pure local that is not proven
    /// unsigned, or that the cast narrows. `None` when the cast is an ordinary conversion.
    fn cast_leaf(&self, n: &Node, close: usize, inner: &Node) -> Option<Option<Sym>> {
        let Leaves::Atom { types, .. } = &self.leaves else {
            return None;
        };
        let Kind::Local(id) = inner.kind else {
            return None;
        };
        let sp = spelled_int(&self.t[n.start + 1..close])?;
        if sp.ptr || sp.signed != Some(false) || sp.width > 64 {
            return None;
        }
        if let Some(it) = types.int_type(id)
            && it.unsigned
            && it.width <= sp.width
        {
            return None;
        }
        if !types.pure_local(id) {
            return Some(None);
        }
        Some(self.take_atom(n.start, inner.end, sp.width))
    }

    fn leaf(&self, n: &Node) -> Option<Sym> {
        match &self.leaves {
            Leaves::Atom { types, .. } => {
                let Kind::Local(id) = n.kind else {
                    return None;
                };
                let it = types.int_type(id)?;
                if !it.unsigned {
                    return None;
                }
                self.take_atom(n.start, n.end, it.width)
            }
            Leaves::Lanes { k, len, elem } => self.lane_leaf(n, *k, *len, *elem),
        }
    }

    fn lane_leaf(&self, n: &Node, k: u32, len: u64, elem: Option<bool>) -> Option<Sym> {
        match &n.kind {
            // `vK[c]`
            Kind::Index { base, idx } => {
                let c = idx.num()?.value;
                if !matches!(base.kind, Kind::Local(b) if b == k) || c >= len {
                    return None;
                }
                let ty = CTy {
                    width: 8,
                    signed: elem.unwrap_or(self.model.char_signed),
                };
                Sym::source(ty, u16::try_from(c * 8).ok()?)
            }
            // `*(T *)vK` or `*(T *)(vK + c)`
            Kind::Deref(p) => {
                let Kind::Cast { close, inner } = &p.kind else {
                    return None;
                };
                let sp = spelled_int(&self.t[p.start + 1..*close])?;
                if !sp.ptr {
                    return None;
                }
                let off = match &inner.kind {
                    Kind::Local(b) if *b == k => 0,
                    Kind::Group(g) => match &g.kind {
                        Kind::Bin {
                            op: Operator::Add,
                            l,
                            r,
                        } if matches!(l.kind, Kind::Local(b) if b == k) => r.num()?.value,
                        _ => return None,
                    },
                    _ => return None,
                };
                let ty = sp.cty(self.model.char_signed);
                if off.checked_add(u64::from(ty.width / 8))? > len {
                    return None;
                }
                Sym::source(ty, u16::try_from(off * 8).ok()?)
            }
            // `SUBnm(e, off)`: the `m` bytes of the `n`-byte value `e` starting at byte `off`.
            Kind::Call { name, args } => {
                let (from, to) = sub_piece(*name)?;
                let [e, o] = args.as_slice() else {
                    return None;
                };
                let off = o.num()?.value;
                let v = self.eval(e)?;
                if v.width() != usize::from(from) * 8
                    || off
                        .checked_add(u64::from(to))
                        .is_none_or(|end| end > u64::from(from))
                {
                    return None;
                }
                let lo = usize::try_from(off).ok()? * 8;
                Some(Sym {
                    ty: CTy {
                        width: to * 8,
                        signed: self.model.char_signed,
                    },
                    fuzzy: false,
                    bits: v.bits[lo..lo + usize::from(to) * 8].to_vec(),
                })
            }
            _ => None,
        }
    }
}

/// `SUBnm` (the `m`-byte piece of an `n`-byte value) as `(n, m)`.
fn sub_piece(name: u16) -> Option<(u8, u8)> {
    let rest = safe_token_name(name)?.strip_prefix("SUB")?;
    let (from, to) = rest.split_at(rest.len().checked_sub(1)?);
    let from: u8 = from.parse().ok()?;
    let to: u8 = to.parse().ok()?;
    (matches!(to, 1 | 2 | 4 | 8) && matches!(from, 2 | 4 | 8 | 16) && to < from)
        .then_some((from, to))
}

/// The operand starting at `s` is a candidate idiom root: not inside `sizeof`, and not the
/// argument list of a call or the header of a control statement.
fn may_start_operand(t: &[Token], parens: &Parens, s: usize) -> bool {
    !parens.in_sizeof[s]
        && matches!(t[s], Token::Local(_) | Token::Punct(Punct::LParen))
        && !prev_code(t, s).is_some_and(|p| parens.is_operand_end(t, p))
}

// ===========================================================================
// Byte swaps and narrow rotates
// ===========================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Want {
    ByteSwap,
    Rotate,
}

/// Shift-mask-OR byte swaps -> `bswap16(X)`, `bswap32(X)`, `bswap64(X)`.
///
/// See [`permutation`] for the proof. Runs before [`recognize_rotates`], because the 16-bit
/// byte swap is also a rotate by 8.
fn recognize_byte_swaps(tokens: &mut Vec<Token>) -> bool {
    rewrite_permutations(tokens, Want::ByteSwap)
}

fn rewrite_permutations(tokens: &mut Vec<Token>, want: Want) -> bool {
    let t: &[Token] = tokens;
    let parens = Parens::new(t);
    let types = Types::new(t, &parens);
    let mut reps = Vec::new();
    let mut s = 0;
    while s < t.len() {
        if let Some((end, new)) = permute_at(t, &parens, &types, s, want) {
            reps.push((s, end, new));
            s = end + 1;
        } else {
            s += 1;
        }
    }
    apply_replacements(tokens, reps)
}

fn permute_at(
    t: &[Token],
    parens: &Parens,
    types: &Types,
    s: usize,
    want: Want,
) -> Option<(usize, Vec<Token>)> {
    if !may_start_operand(t, parens, s) {
        return None;
    }
    let root = parse_expr(t, parens, s, 0)?;
    let prev = prev_code(t, s);
    for n in root.left_spine() {
        if !matches!(n.kind, Kind::Bin { .. } | Kind::Cast { .. }) {
            continue;
        }
        let next = next_code(t, n.end);
        if !opens_operand(t, parens, prev, n.prec()) || !closes_operand(t, next, n.prec()) {
            continue;
        }
        if let Some(new) = permutation(t, types, n, prev, next, want) {
            return Some((n.end, new));
        }
    }
    None
}

/// The call that computes the whole operand `n`, when `n` permutes the bits of one pure unsigned
/// operand `X` of width `W` as a byte swap or (for `W` of 8 or 16) a rotate.
///
/// [`Sym`] evaluation proves that every result bit below `W` copies one bit of `X` and every bit
/// above is zero, under C17 promotion: `uint16_t` operands shift as `int`, so their high bits
/// survive unless a cast to the operand type, a mask, or an assignment to a proven unsigned
/// local of width `W` truncates them. The truncation is part of `n` (or, for the assignment,
/// applied after it). The call returns the operand's type, so for `W >= 32` the operand's type
/// must be `n`'s type exactly, and for narrower `W` it must be `int` or the operand type. A value
/// that is the whole right side of `=` or `return` only needs the same value.
fn permutation(
    t: &[Token],
    types: &Types,
    n: &Node,
    prev: Option<usize>,
    next: Option<usize>,
    want: Want,
) -> Option<Vec<Token>> {
    let ev = Eval {
        t,
        model: STRICT,
        leaves: Leaves::Atom {
            types,
            atom: Cell::new(None),
        },
    };
    let mut out = ev.eval(n)?;
    let (a, b, w) = ev.atom()?;
    let whole_rhs = next.is_some_and(|x| t[x] == Token::Punct(Punct::Semi))
        && prev.is_some_and(|p| {
            t[p] == Token::Keyword(Keyword::Return) || t[p] == Token::Operator(Operator::Assign)
        });
    if whole_rhs
        && let Some(p) = prev
        && t[p] == Token::Operator(Operator::Assign)
        && let Some(d) = prev_code(t, p)
        && let Token::Local(d) = t[d]
        && let Some(it) = types.int_type(d)
        && it.unsigned
    {
        out = out.convert(CTy {
            width: it.width,
            signed: false,
        })?;
    }
    let wu = usize::from(w);
    let operand_ty = CTy {
        width: w,
        signed: false,
    };
    let ty_ok = whole_rhs
        || if w >= 32 {
            out.ty == operand_ty
        } else {
            !out.fuzzy && (out.ty == INT || out.ty == operand_ty)
        };
    if !ty_ok || out.width() < wu || out.bits[wu..].iter().any(|&x| x != Bit::Zero) {
        return None;
    }
    let src = out.bits[..wu]
        .iter()
        .map(|x| match *x {
            Bit::Src(j) => Some(usize::from(j)),
            Bit::Zero => None,
        })
        .collect::<Option<Vec<_>>>()?;
    let bytes = wu / 8;
    let swap = wu >= 16
        && src
            .iter()
            .enumerate()
            .all(|(j, &s)| s == (bytes - 1 - j / 8) * 8 + j % 8);
    let (name, amount) = match want {
        Want::ByteSwap if swap => (format!("bswap{w}"), None),
        Want::Rotate if !swap && matches!(w, 8 | 16) => {
            let k =
                (1..wu).find(|&k| src.iter().enumerate().all(|(j, &s)| s == (j + wu - k) % wu))?;
            let r = wu - k;
            if first_shift_left(n).unwrap_or(true) || k <= r {
                (format!("rotl{w}"), Some(k))
            } else {
                (format!("rotr{w}"), Some(r))
            }
        }
        _ => return None,
    };
    let mut new = vec![
        Token::SafeToken(lookup_safe_token(&name)?),
        Token::Punct(Punct::LParen),
    ];
    new.extend_from_slice(&t[a..=b]);
    if let Some(k) = amount {
        new.extend([
            Token::Punct(Punct::Comma),
            SP,
            number(u64::try_from(k).ok()?, Radix::Dec),
        ]);
    }
    new.push(Token::Punct(Punct::RParen));
    Some(new)
}

/// Whether the first shift in reading order shifts left (`<<` or a power-of-two `*`).
fn first_shift_left(n: &Node) -> Option<bool> {
    match &n.kind {
        Kind::Bin {
            op: Operator::Shl | Operator::Mul,
            ..
        } => Some(true),
        Kind::Bin {
            op: Operator::Shr, ..
        } => Some(false),
        Kind::Bin { l, r, .. } => first_shift_left(l).or_else(|| first_shift_left(r)),
        Kind::Group(i) | Kind::Cast { inner: i, .. } => first_shift_left(i),
        _ => None,
    }
}

// ===========================================================================
// Magic-constant unsigned division and modulo
// ===========================================================================

/// `floor(x * m / 2^shift)` of a 32-bit unsigned `x`, computed in a `ty` value.
#[derive(Clone, Copy, Debug)]
struct Magic {
    m: u128,
    shift: u32,
    ty: CTy,
    /// The `v<N>` holding `x`, and the span of its `(uint64_t)v<N>` widening cast.
    x: usize,
    wide: (usize, usize),
}

fn magic_of(t: &[Token], types: &Types, n: &Node) -> Option<Magic> {
    match &n.kind {
        Kind::Group(inner) => magic_of(t, types, inner),
        Kind::Bin {
            op: Operator::Mul,
            l,
            r,
        } => {
            let (x, c) = match (l.num(), r.num()) {
                (None, Some(c)) => (l.bare(), c),
                (Some(c), None) => (r.bare(), c),
                _ => return None,
            };
            let Kind::Cast { close, inner } = &x.kind else {
                return None;
            };
            let sp = spelled_int(&t[x.start + 1..*close])?;
            let Kind::Local(id) = inner.kind else {
                return None;
            };
            // `(uint64_t)x` of a proven `uint32_t`, times a constant that keeps the product in
            // `uint64_t` and below `2^64` for every `x`.
            if sp.ptr
                || sp.cty(false) != ULONG
                || types.wrapping_width(id)? != 32
                || !converts_exactly(c, 64)
            {
                return None;
            }
            let m = u128::from(c.value);
            if m < 2 || m * u128::from(u32::MAX) > u128::from(u64::MAX) {
                return None;
            }
            Some(Magic {
                m,
                shift: 0,
                ty: ULONG,
                x: inner.start,
                wide: (x.start, inner.end),
            })
        }
        Kind::Bin {
            op: Operator::Shr,
            l,
            r,
        } => {
            let k = r.num()?.value;
            let mut q = magic_of(t, types, l)?;
            if k >= u64::from(q.ty.width) {
                return None;
            }
            q.shift = q.shift.checked_add(u32::try_from(k).ok()?)?;
            if q.shift > 96 {
                return None;
            }
            Some(q)
        }
        Kind::Cast { close, inner } => {
            let sp = spelled_int(&t[n.start + 1..*close])?;
            let ty = sp.cty(true);
            if sp.ptr || (ty != UINT && ty != ULONG) {
                return None;
            }
            let mut q = magic_of(t, types, inner)?;
            // The cast must keep every quotient: the largest is at `x = UINT_MAX`.
            let max = (u128::from(u32::MAX) * q.m).checked_shr(q.shift)?;
            if ty == UINT && max > u128::from(u32::MAX) {
                return None;
            }
            q.ty = ty;
            Some(q)
        }
        _ => None,
    }
}

/// The divisor `d` with `floor(x * m / 2^s) == floor(x / d)` for every `x` in `0..=UINT_MAX`, if
/// one exists in `2..=65536`.
///
/// `d` is unique: `x = d` must give 1, so `m * d >= 2^s`, and `x = d - 1` must give 0, so
/// `(d - 1) * m < 2^s`, which makes `d = ceil(2^s / m)`. With `e = m * d - 2^s >= 0` and
/// `x = q * d + r`, `x * m / 2^s = q + (r * 2^s + x * e) / (d * 2^s)`, so the quotient is exact
/// iff `r * 2^s + x * e < d * 2^s` for every `x`. Both terms grow within a block of `d`
/// consecutive values, so the worst cases are `x = UINT_MAX` and the last `x` with
/// `r = d - 1`. The edge values are evaluated directly as well.
fn exact_divisor(m: u128, s: u32) -> Option<u64> {
    if m == 0 || s > 96 {
        return None;
    }
    let p = 1u128 << s;
    let d = p.div_ceil(m);
    if !(2..=65536).contains(&d) {
        return None;
    }
    let n = u128::from(u32::MAX);
    let e = m * d - p;
    let rn = n % d;
    let last_full = (n - rn).checked_sub(1);
    let bound = |x: u128, r: u128| r * p + x * e < d * p;
    let exact = bound(n, rn) && last_full.is_none_or(|x| bound(x, d - 1));
    let direct = [0, d - 1, d, n - rn, n]
        .into_iter()
        .chain(last_full)
        .all(|x| x * m / p == x / d);
    (exact && direct).then(|| u64::try_from(d).ok()).flatten()
}

/// Compiler strength-reduced unsigned division -> `(x / d)`.
///
/// With `x` a proven `uint32_t`, `(uint32_t)((uint64_t)x * M >> S)` and its variants
/// (`((uint64_t)x * M) >> S`, `(uint32_t)((uint64_t)x * M >> 32) >> S2`) compute
/// `floor(x * M / 2^S)`; [`exact_divisor`] proves that equals `floor(x / d)` for every `x`. The
/// result keeps the original type: `(x / d)` when it is `uint32_t`, `((uint64_t)x / d)` when it is
/// `uint64_t`. The parenthesized replacement is a primary expression, and the original must be a
/// whole operand.
fn fold_magic_division(tokens: &mut Vec<Token>) -> bool {
    let t: &[Token] = tokens;
    let parens = Parens::new(t);
    let types = Types::new(t, &parens);
    let mut reps = Vec::new();
    let mut s = 0;
    while s < t.len() {
        if let Some((end, new)) = division_at(t, &parens, &types, s) {
            reps.push((s, end, new));
            s = end + 1;
        } else {
            s += 1;
        }
    }
    apply_replacements(tokens, reps)
}

fn division_at(
    t: &[Token],
    parens: &Parens,
    types: &Types,
    s: usize,
) -> Option<(usize, Vec<Token>)> {
    if t[s] != Token::Punct(Punct::LParen) || !may_start_operand(t, parens, s) {
        return None;
    }
    let root = parse_expr(t, parens, s, 0)?;
    let prev = prev_code(t, s);
    for n in root.left_spine() {
        if matches!(n.kind, Kind::Group(_))
            || !opens_operand(t, parens, prev, n.prec())
            || !closes_operand(t, next_code(t, n.end), n.prec())
        {
            continue;
        }
        let Some(q) = magic_of(t, types, n) else {
            continue;
        };
        if q.shift == 0 {
            continue;
        }
        let Some(d) = exact_divisor(q.m, q.shift) else {
            continue;
        };
        let mut new = vec![Token::Punct(Punct::LParen)];
        if q.ty == UINT {
            new.push(t[q.x]);
        } else {
            new.extend_from_slice(&t[q.wide.0..=q.wide.1]);
        }
        new.extend([
            SP,
            Token::Operator(Operator::Div),
            SP,
            number(d, Radix::Dec),
            Token::Punct(Punct::RParen),
        ]);
        return Some((n.end, ungroup_if_filled(t, parens, s, n.end, new)));
    }
    None
}

/// Drop the outer parentheses of a parenthesized replacement for `t[s..=end]` when that span
/// already fills a group on its own.
fn ungroup_if_filled(
    t: &[Token],
    parens: &Parens,
    s: usize,
    end: usize,
    new: Vec<Token>,
) -> Vec<Token> {
    let fills = match (prev_code(t, s), next_code(t, end)) {
        (Some(p), Some(n)) => {
            t[p] == Token::Punct(Punct::LParen)
                && parens.partner[p] == Some(n)
                && parens.cast_close(t, p).is_none()
        }
        _ => false,
    };
    if fills && new.len() > 2 {
        new[1..new.len() - 1].to_vec()
    } else {
        new
    }
}

/// `X - (X / d) * d` (or `X - d * (X / d)`) -> `(X % d)`.
///
/// `X` is a pure atom of proven `W`-bit unsigned type and `d` a nonzero constant that converts
/// exactly to it, so `(X / d) * d <= X` and the subtraction never wraps: the result is the
/// remainder. The subtraction must be a whole operand; the replacement is a primary expression.
fn fold_magic_modulo(tokens: &mut Vec<Token>) -> bool {
    let t: &[Token] = tokens;
    let parens = Parens::new(t);
    let types = Types::new(t, &parens);
    let mut reps = Vec::new();
    let mut s = 0;
    while s < t.len() {
        if let Some((end, new)) = modulo_at(t, &parens, &types, s) {
            reps.push((s, end, new));
            s = end + 1;
        } else {
            s += 1;
        }
    }
    apply_replacements(tokens, reps)
}

fn modulo_at(t: &[Token], parens: &Parens, types: &Types, s: usize) -> Option<(usize, Vec<Token>)> {
    if !may_start_operand(t, parens, s) {
        return None;
    }
    let x = atom_at(t, parens, types, s)?;
    let root = parse_expr(t, parens, s, 0)?;
    let prev = prev_code(t, s);
    for n in root.left_spine() {
        let Kind::Bin {
            op: Operator::Sub,
            l,
            r,
        } = &n.kind
        else {
            continue;
        };
        if l.end != x.end
            || !opens_operand(t, parens, prev, 12)
            || !closes_operand(t, next_code(t, n.end), 12)
        {
            continue;
        }
        let Kind::Bin {
            op: Operator::Mul,
            l: ml,
            r: mr,
        } = &r.bare().kind
        else {
            continue;
        };
        let (div, d2) = match (ml.num(), mr.num()) {
            (None, Some(c)) => (ml.bare(), c),
            (Some(c), None) => (mr.bare(), c),
            _ => continue,
        };
        let Kind::Bin {
            op: Operator::Div,
            l: dl,
            r: dr,
        } = &div.kind
        else {
            continue;
        };
        let Some(d) = dr.num() else { continue };
        let Some(y) = atom_at(t, parens, types, dl.start) else {
            continue;
        };
        if y.end != dl.end
            || atom_key(t, x) != atom_key(t, y)
            || d.value == 0
            || d.value != d2.value
            || !converts_exactly(d, x.width)
            || !converts_exactly(d2, x.width)
        {
            continue;
        }
        let mut new = vec![Token::Punct(Punct::LParen)];
        new.extend_from_slice(&t[x.start..=x.end]);
        new.extend([
            SP,
            Token::Operator(Operator::Mod),
            SP,
            t[dr.bare().start],
            Token::Punct(Punct::RParen),
        ]);
        return Some((n.end, ungroup_if_filled(t, parens, s, n.end, new)));
    }
    None
}

// ===========================================================================
// SIMD byte-equality masks
// ===========================================================================

/// Where one compared byte lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Base {
    /// A local of proven integer type, read through its object representation.
    Scalar(u32),
    /// A local byte array.
    Array(u32),
    /// Program data; offsets are addresses.
    Data,
}

/// One byte operand of a lane compare: byte `off` of `base`, read as a byte type of signedness
/// `sign` (`Some(None)` for plain `char`, `None` for an untyped data reference).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ByteRef {
    base: Base,
    off: u64,
    sign: Option<Option<bool>>,
}

/// One lane statement `vK[c] = -(A == B);`.
#[derive(Clone, Copy, Debug)]
struct LaneStmt {
    start: usize,
    semi: usize,
    k: u32,
    lane: u64,
    a: ByteRef,
    b: ByteRef,
}

/// Byte arrays declared as `<byte type> v<N>[<len>];`, with their length and element
/// signedness, for locals declared exactly once.
fn byte_arrays(t: &[Token], types: &Types) -> HashMap<u32, (u64, Option<bool>)> {
    let mut out = HashMap::new();
    for (i, tok) in t.iter().enumerate() {
        let Token::Local(id) = *tok else { continue };
        let Some(lb) = next_sig(t, i) else { continue };
        let Some(n) = next_sig(t, lb) else { continue };
        let Some(rb) = next_sig(t, n) else { continue };
        let Some(semi) = next_sig(t, rb) else {
            continue;
        };
        let Some(len) = lit(&t[n]) else { continue };
        if t[lb] != Token::Punct(Punct::LBracket)
            || t[rb] != Token::Punct(Punct::RBracket)
            || t[semi] != Token::Punct(Punct::Semi)
            || !types.pure_local(id)
        {
            continue;
        }
        let mut a = i;
        while let Some(p) = prev_code(t, a)
            && is_spec_word(&t[p])
        {
            a = p;
        }
        if a == i
            || prev_code(t, a).is_some_and(|p| {
                !matches!(
                    t[p],
                    Token::Punct(Punct::Semi | Punct::LBrace | Punct::RBrace)
                )
            })
        {
            continue;
        }
        if t[a..i]
            .iter()
            .any(|tok| matches!(tok, Token::Keyword(Keyword::Extern | Keyword::Typedef)))
        {
            continue;
        }
        let Some(sp) = spelled_int(&t[a..i]) else {
            continue;
        };
        if sp.width == 8 && !sp.ptr {
            out.insert(id, (len.value, sp.signed));
        }
    }
    out
}

fn byte_ref(
    t: &[Token],
    types: &Types,
    arrays: &HashMap<u32, (u64, Option<bool>)>,
    n: &Node,
) -> Option<ByteRef> {
    let byte_sign = |open: usize, close: usize, ptr: bool| {
        spelled_int(&t[open + 1..close])
            .filter(|sp| sp.width == 8 && sp.ptr == ptr)
            .map(|sp| sp.signed)
    };
    let scalar_size = |id: u32| types.int_type(id).map(|it| u64::from(it.width / 8));
    let local = |id: u32, off: u64, sign: Option<bool>| {
        if let Some(size) = scalar_size(id) {
            (off < size).then_some(ByteRef {
                base: Base::Scalar(id),
                off,
                sign: Some(sign),
            })
        } else {
            let &(len, _) = arrays.get(&id)?;
            (off < len).then_some(ByteRef {
                base: Base::Array(id),
                off,
                sign: Some(sign),
            })
        }
    };
    match &n.kind {
        // `(char)v1` (the low byte, which is byte 0 on a little-endian target) or `(char)dat`.
        Kind::Cast { close, inner } => {
            let sign = byte_sign(n.start, *close, false)?;
            match inner.kind {
                Kind::Local(id) => {
                    scalar_size(id)?;
                    local(id, 0, sign)
                }
                Kind::Data(va) => Some(ByteRef {
                    base: Base::Data,
                    off: va,
                    sign: Some(sign),
                }),
                _ => None,
            }
        }
        Kind::Index { base, idx } => {
            let c = idx.num()?.value;
            match &base.kind {
                // `v6[c]` of a byte array.
                Kind::Local(id) => {
                    let &(len, sign) = arrays.get(id)?;
                    (c < len).then_some(ByteRef {
                        base: Base::Array(*id),
                        off: c,
                        sign: Some(sign),
                    })
                }
                // `((char *)&v1)[c]`
                Kind::Group(g) => {
                    let Kind::Cast { close, inner } = &g.kind else {
                        return None;
                    };
                    let sign = byte_sign(g.start, *close, true)?;
                    let Kind::AddrOf(x) = &inner.kind else {
                        return None;
                    };
                    let Kind::Local(id) = x.kind else {
                        return None;
                    };
                    local(id, c, sign)
                }
                _ => None,
            }
        }
        Kind::Data(va) => Some(ByteRef {
            base: Base::Data,
            off: *va,
            sign: None,
        }),
        _ => None,
    }
}

fn lane_at(
    t: &[Token],
    parens: &Parens,
    types: &Types,
    arrays: &HashMap<u32, (u64, Option<bool>)>,
    s: usize,
) -> Option<LaneStmt> {
    let Token::Local(k) = t[s] else { return None };
    if prev_code(t, s).is_some_and(|p| {
        !matches!(
            t[p],
            Token::Punct(Punct::Semi | Punct::LBrace | Punct::RBrace)
        )
    }) {
        return None;
    }
    let lb = next_sig(t, s)?;
    let c = next_sig(t, lb)?;
    let rb = next_sig(t, c)?;
    let eq = next_sig(t, rb)?;
    let neg = next_sig(t, eq)?;
    let open = next_sig(t, neg)?;
    let lane = lit(&t[c])?.value;
    if t[lb] != Token::Punct(Punct::LBracket)
        || t[rb] != Token::Punct(Punct::RBracket)
        || t[eq] != Token::Operator(Operator::Assign)
        || t[neg] != Token::Operator(Operator::Sub)
        || t[open] != Token::Punct(Punct::LParen)
    {
        return None;
    }
    let close = parens.partner[open]?;
    let a = parse_expr(t, parens, next_sig(t, open)?, 0)?;
    let cmp = next_sig(t, a.end)?;
    if t[cmp] != Token::Operator(Operator::Eq) {
        return None;
    }
    let b = parse_expr(t, parens, next_sig(t, cmp)?, 0)?;
    let semi = next_sig(t, close)?;
    if next_sig(t, b.end)? != close || t[semi] != Token::Punct(Punct::Semi) {
        return None;
    }
    let ra = byte_ref(t, types, arrays, &a)?;
    let rb = byte_ref(t, types, arrays, &b)?;
    // Two typed bytes must convert the same way, or `==` would not be byte equality.
    if let (Some(x), Some(y)) = (ra.sign, rb.sign)
        && x != y
    {
        return None;
    }
    let own = |r: ByteRef| matches!(r.base, Base::Scalar(id) | Base::Array(id) if id == k);
    if own(ra) || own(rb) {
        return None;
    }
    Some(LaneStmt {
        start: s,
        semi,
        k,
        lane,
        a: ra,
        b: rb,
    })
}

/// Only spaces and line breaks lie in `t[a..b]`: the statements around it share one block.
fn plain_gap(t: &[Token], a: usize, b: usize) -> bool {
    t[a..b].iter().all(|x| {
        matches!(
            x,
            Token::Layout(Layout::Space | Layout::Tab | Layout::Newline | Layout::BlankLine)
        )
    })
}

/// The models a SIMD mask must hold under: plain `char` either signedness, and both plausible
/// results of shifting a negative value right.
const SIMD_MODELS: [Model; 4] = [
    Model {
        char_signed: false,
        shr_negative: ShrNeg::Arithmetic,
    },
    Model {
        char_signed: false,
        shr_negative: ShrNeg::Logical,
    },
    Model {
        char_signed: true,
        shr_negative: ShrNeg::Arithmetic,
    },
    Model {
        char_signed: true,
        shr_negative: ShrNeg::Logical,
    },
];

/// The mask holds one bit of each of the `n` lanes, each lane exactly once, in bits `0..n`, and
/// nothing else: it equals `2^n - 1` exactly when every lane is all ones. A signed mask must also
/// keep its sign bit clear, so it compares by value.
fn lane_bijection(v: &Sym, n: usize) -> bool {
    let w = v.width();
    if w < n || (v.ty.signed && w == n) || v.bits[n..].iter().any(|&b| b != Bit::Zero) {
        return false;
    }
    let mut seen = vec![false; n];
    for b in &v.bits[..n] {
        let Bit::Src(j) = *b else { return false };
        let lane = usize::from(j / 8);
        if lane >= n || seen[lane] {
            return false;
        }
        seen[lane] = true;
    }
    true
}

/// SSE/AVX byte-equality checks -> `memcmp(...) == 0` (or `!= 0`).
///
/// A `pcmpeqb` + `pmovmskb` compare decompiles to `N` (16 or 32) statements
/// `vK[c] = -(A_c == B_c);`, which leave each byte of the array `vK` all ones or all zeros,
/// followed by a statement that builds a bit mask from `vK` and compares it with `2^N - 1`. The
/// rewrite holds when:
///
/// - the lane statements are consecutive in one block and assign every lane `0..N` exactly
///   once, `vK` is a byte array of exactly `N` bytes declared once, and `vK` appears nowhere but
///   its declaration, the lane statements, and the mask;
/// - every `A_c` and `B_c` reads one byte (`(char)v1`, `((char *)&v1)[c]`, `v6[c]`, or a data
///   reference) of a pure local or of program data, never `vK`, and two typed operands read the
///   same byte type, so `==` is byte equality. A data reference carries no type in the stream;
///   it is taken to read the same byte type as the lane's other operand, which is how Kuna
///   prints both sides of one lifted `pcmpeqb` lane;
/// - the next statement is `return M OP C;`, `if (M OP C)`, or `v = M OP C;` with `OP` `==` or
///   `!=`, `C = 2^N - 1` (or `(M ^ C) OP 0`), so nothing between the lanes and the compare runs;
/// - [`Sym`] evaluation of `M` under every model in [`SIMD_MODELS`] shows each of its bits
///   `0..N` copies a bit of a distinct lane and every other bit is zero ([`lane_bijection`]).
///
/// Then `M == C` holds iff `A_c == B_c` for every lane, which is `memcmp` of the byte runs. The
/// lanes split into runs that are contiguous on both sides within one object; each run becomes
/// one `memcmp`, joined by `&&` (or, for `!=`, `!= 0` joined by `||`). At most four runs fold.
/// The lane statements go, and with them every use of `vK`, so its declaration is pruned.
fn fold_simd_equality_masks(tokens: &mut Vec<Token>) -> bool {
    let t: &[Token] = tokens;
    if !t.contains(&Token::Operator(Operator::Eq)) {
        return false;
    }
    let parens = Parens::new(t);
    let types = Types::new(t, &parens);
    let arrays = byte_arrays(t, &types);
    if arrays.is_empty() {
        return false;
    }
    let mut reps = Vec::new();
    let mut s = 0;
    while s < t.len() {
        if let Some((mut found, next)) = simd_mask_at(t, &parens, &types, &arrays, s) {
            reps.append(&mut found);
            s = next;
        } else {
            s += 1;
        }
    }
    apply_replacements(tokens, reps)
}

type Rep = (usize, usize, Vec<Token>);

fn simd_mask_at(
    t: &[Token],
    parens: &Parens,
    types: &Types,
    arrays: &HashMap<u32, (u64, Option<bool>)>,
    s: usize,
) -> Option<(Vec<Rep>, usize)> {
    let first = lane_at(t, parens, types, arrays, s)?;
    let k = first.k;
    let &(len, elem) = arrays.get(&k)?;
    let mut lanes = vec![first];
    let stmt = loop {
        let last = lanes[lanes.len() - 1];
        let n = next_code(t, last.semi)?;
        if !plain_gap(t, last.semi + 1, n) {
            return None;
        }
        match lane_at(t, parens, types, arrays, n) {
            Some(l) if l.k == k => lanes.push(l),
            _ => break n,
        }
        if lanes.len() > 32 {
            return None;
        }
    };
    let n = lanes.len();
    if !matches!(n, 16 | 32) || len != n as u64 {
        return None;
    }
    lanes.sort_by_key(|l| l.lane);
    if lanes.iter().enumerate().any(|(i, l)| l.lane != i as u64) {
        return None;
    }

    // The compare statement.
    let (node_start, terminator) = match t[stmt] {
        Token::Keyword(Keyword::Return) => (next_sig(t, stmt)?, None),
        Token::Keyword(Keyword::If) => {
            let open = next_sig(t, stmt)?;
            if t[open] != Token::Punct(Punct::LParen) {
                return None;
            }
            (next_sig(t, open)?, Some(parens.partner[open]?))
        }
        Token::Local(y) if y != k => {
            let eq = next_sig(t, stmt)?;
            if t[eq] != Token::Operator(Operator::Assign) {
                return None;
            }
            (next_sig(t, eq)?, None)
        }
        _ => return None,
    };
    let m = parse_expr(t, parens, node_start, PREC_RELATIONAL)?;
    let op = next_sig(t, m.end)?;
    let eq = match t[op] {
        Token::Operator(Operator::Eq) => true,
        Token::Operator(Operator::Ne) => false,
        _ => return None,
    };
    let cn = next_sig(t, op)?;
    let c = lit(&t[cn])?;
    let after = next_sig(t, cn)?;
    match terminator {
        Some(close) if after != close => return None,
        None if t[after] != Token::Punct(Punct::Semi) => return None,
        _ => {}
    }
    let all = (1u64 << n) - 1;
    let (mask, want) = match &m.bare().kind {
        Kind::Bin {
            op: Operator::BitXor,
            l,
            r,
        } => match (l.num(), r.num()) {
            (None, Some(x)) if x.value == all && lit_type(x).is_some() => (l.as_ref(), 0),
            (Some(x), None) if x.value == all && lit_type(x).is_some() => (r.as_ref(), 0),
            _ => return None,
        },
        _ => (&m, all),
    };
    if c.value != want || lit_type(c).is_none() {
        return None;
    }

    // `vK` is dead once the mask is read.
    let uses = |a: usize, b: usize| t[a..b].iter().filter(|x| **x == Token::Local(k)).count();
    if uses(0, t.len()) != 1 + n + uses(m.start, m.end + 1) {
        return None;
    }
    for model in SIMD_MODELS {
        let ev = Eval {
            t,
            model,
            leaves: Leaves::Lanes { k, len, elem },
        };
        if !ev.eval(mask).is_some_and(|v| lane_bijection(&v, n)) {
            return None;
        }
    }

    // Byte runs, contiguous on both sides.
    let mut runs: Vec<(ByteRef, ByteRef, u64)> = Vec::new();
    for l in &lanes {
        if let Some(last) = runs.last_mut()
            && last.0.base == l.a.base
            && last.1.base == l.b.base
            && last.0.off.checked_add(last.2) == Some(l.a.off)
            && last.1.off.checked_add(last.2) == Some(l.b.off)
        {
            last.2 += 1;
        } else {
            runs.push((l.a, l.b, 1));
        }
    }
    if runs.len() > 4 {
        return None;
    }
    let memcmp = Token::SafeToken(lookup_safe_token("memcmp")?);
    let mut new = Vec::new();
    for (i, (a, b, count)) in runs.iter().enumerate() {
        if i > 0 {
            new.extend([
                SP,
                Token::Operator(if eq {
                    Operator::LogAnd
                } else {
                    Operator::LogOr
                }),
                SP,
            ]);
        }
        new.extend([memcmp, Token::Punct(Punct::LParen)]);
        new.extend(byte_address(*a));
        new.extend([Token::Punct(Punct::Comma), SP]);
        new.extend(byte_address(*b));
        new.extend([
            Token::Punct(Punct::Comma),
            SP,
            number(*count, Radix::Dec),
            Token::Punct(Punct::RParen),
            SP,
            Token::Operator(if eq { Operator::Eq } else { Operator::Ne }),
            SP,
            number(0, Radix::Dec),
        ]);
    }
    let reps = vec![
        (lanes_start(&lanes), stmt - 1, Vec::new()),
        (node_start, cn, new),
    ];
    Some((reps, cn + 1))
}

fn lanes_start(lanes: &[LaneStmt]) -> usize {
    lanes.iter().map(|l| l.start).min().unwrap_or(0)
}

/// The address of a byte run's first byte.
fn byte_address(r: ByteRef) -> Vec<Token> {
    let plus = |mut v: Vec<Token>| {
        if r.off != 0 {
            v.extend([
                SP,
                Token::Operator(Operator::Add),
                SP,
                number(r.off, Radix::Dec),
            ]);
        }
        v
    };
    match r.base {
        Base::Scalar(id) if r.off == 0 => vec![Token::Operator(Operator::AddrOf), Token::Local(id)],
        Base::Scalar(id) => plus(vec![
            Token::Punct(Punct::LParen),
            Token::Keyword(Keyword::Char),
            SP,
            Token::Operator(Operator::Deref),
            Token::Punct(Punct::RParen),
            Token::Operator(Operator::AddrOf),
            Token::Local(id),
        ]),
        Base::Array(id) => plus(vec![Token::Local(id)]),
        Base::Data => vec![Token::Operator(Operator::AddrOf), Token::DataRef(r.off)],
    }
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

    // -----------------------------------------------------------------------
    // SIMD byte-equality masks
    // -----------------------------------------------------------------------

    /// The exact `pmovmskb` mask Kuna printed for `canary-crypto-flag` `sub_401000`.
    const CANARY_MASK: &str = "(unsigned short)((unsigned short)(SUB161(*(unsigned __int128 *)v6 >> 7,0) & 1) | (unsigned short)(SUB161(*(unsigned __int128 *)v6 >> 0xf,0) & 1) << 1 | (unsigned short)(SUB161(*(unsigned __int128 *)v6 >> 0x17,0) & 1) << 2 | (unsigned short)(SUB161(*(unsigned __int128 *)v6 >> 0x1f,0) & 1) << 3 | (unsigned short)(SUB161(*(unsigned __int128 *)v6 >> 0x27,0) & 1) << 4 | (unsigned short)(SUB161(*(unsigned __int128 *)v6 >> 0x2f,0) & 1) << 5 | (unsigned short)(SUB161(*(unsigned __int128 *)v6 >> 0x37,0) & 1) << 6 | (unsigned short)(SUB161(*(unsigned __int128 *)v6 >> 0x3f,0) & 1) << 7 | (unsigned short)(SUB161(*(unsigned __int128 *)v6 >> 0x47,0) & 1) << 8 | (unsigned short)(SUB161(*(unsigned __int128 *)v6 >> 0x4f,0) & 1) << 9 | (unsigned short)(SUB161(*(unsigned __int128 *)v6 >> 0x57,0) & 1) << 10 | (unsigned short)(SUB161(*(unsigned __int128 *)v6 >> 0x5f,0) & 1) << 0xb | (unsigned short)(SUB161(*(unsigned __int128 *)v6 >> 0x67,0) & 1) << 0xc | (unsigned short)(SUB161(*(unsigned __int128 *)v6 >> 0x6f,0) & 1) << 0xd | (unsigned short)(SUB161(*(unsigned __int128 *)v6 >> 0x77,0) & 1) << 0xe | (unsigned short)(v6[0xf] >> 7) << 0xf)";

    fn idx(i: usize) -> String {
        if i < 10 {
            i.to_string()
        } else {
            format!("{i:#x}")
        }
    }

    /// The lane statement Kuna printed for lane `i` of `sub_401000`: bytes of `v1` then `v2`
    /// against consecutive data bytes.
    fn canary_lane(i: usize) -> String {
        let (var, byte) = if i < 8 { ("v1", i) } else { ("v2", i - 8) };
        let lhs = if byte == 0 {
            format!("(char){var}")
        } else {
            format!("((char *)&{var})[{byte}]")
        };
        format!(
            "v6[{}] = -({lhs} == DAT_{:08x}); /* [{:#x}] = u32:0x0 */",
            idx(i),
            0x402010 + i,
            0x402010 + i
        )
    }

    /// `sub_401000` with the lane statements and the compare statement given.
    fn canary_fn(lanes: &[String], tail: &str) -> String {
        let mut code = String::from(concat!(
            "bool FUN_00401000(ulong *a1)\n{\n",
            "  unsigned long v1;\n  char v6 [16];\n  unsigned long v2;\n\n",
            "  if (a1) {\n    v1 = *a1;\n    v2 = a1[1];\n    FUN_00401100(&v1,0);\n",
        ));
        for l in lanes {
            code.push_str(&format!("    {l}\n"));
        }
        code.push_str(&format!("    {tail}\n  }}\n  return 0;\n}}\n"));
        code
    }

    fn canary_lanes() -> Vec<String> {
        (0..16).map(canary_lane).collect()
    }

    #[test]
    fn canary_crypto_flag_sse_compare_becomes_memcmp() {
        let code = canary_fn(&canary_lanes(), &format!("return {CANARY_MASK} == 0xffff;"));
        let toks = simplified(&code);
        assert_balanced(&toks);
        assert_eq!(
            show(&toks),
            concat!(
                "bool fn_401000(unsigned long *v0)\n",
                "{\n",
                "  unsigned long v1;\n",
                "  unsigned long v3;\n",
                "\n",
                "  if (v0) {\n",
                "    v1 = *v0;\n",
                "    v3 = v0[1];\n",
                "    fn_401100(&v1,0);\n",
                "    return memcmp(&v1, &dat_402010, 8) == 0 && memcmp(&v3, &dat_402018, 8) == 0;\n",
                "  }\n",
                "  return 0;\n",
                "}\n",
            )
        );
        // The same through the Kuna document path, which also validates every token.
        let doc = format!(
            r#"{{"functions": [{{"name": "sub_401000", "address": 4198400, "code": {}}}]}}"#,
            json_str(&code)
        );
        let toks =
            crate::translate::translate_kuna_json(doc.as_bytes(), 0x401000, &HandleIndex::new())
                .unwrap();
        assert!(toks.iter().all(|t| t.validate().is_ok()));
        assert!(show(&toks).contains("return memcmp(&v1, &dat_402010, 8) == 0 && "));
    }

    fn json_str(s: &str) -> String {
        let mut out = String::from("\"");
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }

    #[test]
    fn simd_compare_polarity_and_statement_forms() {
        let lanes = canary_lanes();
        let both = "memcmp(&v1, &dat_402010, 8) == 0 && memcmp(&v3, &dat_402018, 8) == 0";
        let either = "memcmp(&v1, &dat_402010, 8) != 0 || memcmp(&v3, &dat_402018, 8) != 0";
        for (tail, want) in [
            (
                format!("return {CANARY_MASK} != 0xffff;"),
                format!("return {either};"),
            ),
            (
                format!("return ({CANARY_MASK} ^ 0xffff) == 0;"),
                format!("return {both};"),
            ),
            (
                format!("return (0xffff ^ {CANARY_MASK}) != 0;"),
                format!("return {either};"),
            ),
            (
                format!("v1 = {CANARY_MASK} == 0xffff;"),
                format!("v1 = {both};"),
            ),
            (
                format!("if ({CANARY_MASK} == 0xffff) v2 = 1;"),
                format!("if ({both}) v3 = 1;"),
            ),
        ] {
            let out = show(&simplified(&canary_fn(&lanes, &tail)));
            assert!(out.contains(&want), "{tail}\n{out}");
            assert!(!out.contains("v2"), "{out}");
        }
    }

    /// A generic `pmovmskb` mask over `n` lanes of `v3`: `(T)(v3[i] >> 7 & 1) << i` terms.
    fn index_mask(n: usize, ty: &str, skip: Option<usize>) -> String {
        let terms: Vec<String> = (0..n)
            .filter(|&i| Some(i) != skip)
            .map(|i| format!("({ty})(v3[{i}] >> 7 & 1) << {i}"))
            .collect();
        format!("({ty})({})", terms.join(" | "))
    }

    /// Two byte arrays `v1`, `v2` and the lane array `v3`, all of `n` bytes.
    fn array_fn(n: usize, lanes: &[String], tail: &str) -> String {
        let mut code = format!(
            "int FUN_00401000(void)\n{{\n  char v1[{n}];\n  char v2[{n}];\n  char v3[{n}];\n\n  f(v1, v2);\n"
        );
        for l in lanes {
            code.push_str(&format!("  {l}\n"));
        }
        code.push_str(&format!("  {tail}\n}}\n"));
        code
    }

    fn array_lanes(n: usize) -> Vec<String> {
        (0..n)
            .map(|i| format!("v3[{i}] = -(v1[{i}] == v2[{i}]);"))
            .collect()
    }

    #[test]
    fn simd_compare_of_byte_arrays_16_and_32_lanes() {
        let out = simplify_show(&array_fn(
            16,
            &array_lanes(16),
            &format!(
                "return {} == 0xffff;",
                index_mask(16, "unsigned short", None)
            ),
        ));
        assert!(out.contains("  return memcmp(v0, v1, 16) == 0;\n"), "{out}");
        assert!(!out.contains("v2"), "{out}");

        let out = simplify_show(&array_fn(
            32,
            &array_lanes(32),
            &format!(
                "return {} == 0xffffffff;",
                index_mask(32, "unsigned int", None)
            ),
        ));
        assert!(out.contains("  return memcmp(v0, v1, 32) == 0;\n"), "{out}");

        // The 32-byte form through two 128-bit halves, and lanes in any statement order.
        let mut terms = Vec::new();
        for i in 0..32 {
            let (half, bit) = if i < 16 {
                ("v3", 8 * i + 7)
            } else {
                ("(v3 + 16)", 8 * (i - 16) + 7)
            };
            terms.push(format!(
                "(unsigned int)(SUB161(*(unsigned __int128 *){half} >> {bit},0) & 1) << {i}"
            ));
        }
        let mut lanes = array_lanes(32);
        lanes.reverse();
        let out = simplify_show(&array_fn(
            32,
            &lanes,
            &format!(
                "return (unsigned int)({}) != 0xffffffff;",
                terms.join(" | ")
            ),
        ));
        assert!(out.contains("  return memcmp(v0, v1, 32) != 0;\n"), "{out}");
    }

    #[test]
    fn simd_compare_fails_closed() {
        let lanes = canary_lanes();
        let ok = format!("return {CANARY_MASK} == 0xffff;");
        let stays = |code: String| {
            let out = simplify_show(&code);
            assert!(!out.contains("memcmp"), "{code}\n{out}");
            assert!(out.contains("v2[0]"), "{out}");
        };
        // A missing lane.
        stays(canary_fn(&lanes[..15], &ok));
        // A duplicated lane.
        let mut dup = lanes.clone();
        dup[5] = canary_lane(4);
        stays(canary_fn(&dup, &ok));
        // A lane that reads the wrong byte breaks the runs into more than four pieces.
        let mut shuffled = lanes.clone();
        for (i, l) in shuffled.iter_mut().enumerate() {
            let j = i ^ 1;
            let (var, byte) = if j < 8 { ("v1", j) } else { ("v2", j - 8) };
            *l = format!(
                "v6[{}] = -(((char *)&{var})[{byte}] == DAT_{:08x});",
                idx(i),
                0x402010 + i
            );
        }
        stays(canary_fn(&shuffled, &ok));
        // A partial constant, or a compare against zero.
        stays(canary_fn(
            &lanes,
            &format!("return {CANARY_MASK} == 0x7fff;"),
        ));
        stays(canary_fn(&lanes, &format!("return {CANARY_MASK} == 0;")));
        // A mask term without `& 1` reads two lanes.
        let two = CANARY_MASK.replacen("0x27,0) & 1)", "0x27,0))", 1);
        stays(canary_fn(&lanes, &format!("return {two} == 0xffff;")));
        // The top-lane term `(v6[i] >> 7) << i` is only one bit for the top lane.
        let low = CANARY_MASK.replace("(v6[0xf] >> 7) << 0xf", "(v6[0xf] >> 7) << 0xe");
        stays(canary_fn(&lanes, &format!("return {low} == 0xffff;")));
        // The lane array is read again after the compare.
        let live = canary_fn(
            &lanes,
            &format!("v1 = {CANARY_MASK} == 0xffff;\n    v2 = v6[3];"),
        );
        let out = simplify_show(&live);
        assert!(!out.contains("memcmp"), "{out}");
        // A statement between the lanes and the compare.
        let mut gap = lanes.clone();
        gap.push("v1 = 0;".into());
        stays(canary_fn(&gap, &ok));
        // Bytes of different declared signedness do not compare as bytes.
        let mut mixed = lanes.clone();
        mixed[3] = "v6[3] = -(((unsigned char *)&v1)[3] == ((char *)&v2)[3]);".into();
        stays(canary_fn(&mixed, &ok));
        // A byte read past the end of an 8-byte local.
        let mut past = lanes.clone();
        past[7] = "v6[7] = -(((char *)&v1)[8] == DAT_00402017);".into();
        stays(canary_fn(&past, &ok));
        // A `while` re-reads the operands on every iteration.
        let code = canary_fn(&lanes, &format!("while ({CANARY_MASK} == 0xffff) v1 = 1;"));
        stays(code);
        // A mask that leaves out lane 9, or covers 16 lanes of a 32-byte array.
        let out = simplify_show(&array_fn(
            16,
            &array_lanes(16),
            &format!(
                "return {} == 0xffff;",
                index_mask(16, "unsigned short", Some(9))
            ),
        ));
        assert!(!out.contains("memcmp"), "{out}");
        let out = simplify_show(&array_fn(
            32,
            &array_lanes(16),
            &format!(
                "return {} == 0xffff;",
                index_mask(16, "unsigned short", None)
            ),
        ));
        assert!(!out.contains("memcmp"), "{out}");
    }

    // -----------------------------------------------------------------------
    // Narrow rotates
    // -----------------------------------------------------------------------

    #[test]
    fn narrow_rotates_need_a_truncation() {
        let u8s = "  uint8_t v1;\n  uint8_t v2;";
        let u16s = "  uint16_t v1;\n  uint16_t v2;";
        for (decls, body, want) in [
            (
                u8s,
                "v2 = (uint8_t)(v1 << 3 | v1 >> 5);",
                "v2 = rotl8(v1, 3);",
            ),
            (
                u8s,
                "v2 = (unsigned char)((v1 >> 5) + (v1 << 3));",
                "v2 = rotl8(v1, 3);",
            ),
            (u8s, "v2 = v1 << 3 | v1 >> 5;", "v2 = rotl8(v1, 3);"),
            (u8s, "v2 = v1 >> 1 | v1 << 7;", "v2 = rotr8(v1, 1);"),
            (u8s, "v2 = v1 * 2 | v1 >> 7;", "v2 = rotl8(v1, 1);"),
            (
                u16s,
                "v2 = (uint16_t)(v1 << 3 | v1 >> 13);",
                "v2 = rotl16(v1, 3);",
            ),
            (
                u16s,
                "v2 = (v1 >> 3 | v1 << 13) & 0xffff;",
                "v2 = rotr16(v1, 3);",
            ),
            (
                "  uint16_t v1;\n  int v2;",
                "v2 = (unsigned short)(v1 << 3 | v1 >> 13) ^ v2;",
                "v2 = rotl16(v1, 3) ^ v2;",
            ),
            (
                "  int v1;\n  uint8_t v2;",
                "v2 = (uint8_t)v1 << 1 | (uint8_t)v1 >> 7;",
                "v2 = rotl8((uint8_t)v1, 1);",
            ),
        ] {
            assert_eq!(body_of(decls, body), want, "{body}");
        }
    }

    #[test]
    fn narrow_rotates_fail_closed() {
        for (decls, body) in [
            // `int` promotion keeps the bits shifted past the width.
            ("  uint8_t v1;\n  int v2;", "v2 = v1 << 3 | v1 >> 5;"),
            ("  uint8_t v1;\n  uint16_t v2;", "v2 = v1 << 3 | v1 >> 5;"),
            (
                "  uint8_t v1;\n  int v2;",
                "v2 = (uint16_t)(v1 << 3 | v1 >> 5);",
            ),
            (
                "  uint16_t v1;\n  int v2;",
                "v2 = (v1 << 3 | v1 >> 13) & 0x7fff;",
            ),
            // `0xffff` may be `0xffffu`, which would make the masked value `unsigned int`.
            (
                "  uint16_t v1;\n  int v2;",
                "v2 = ((v1 << 3 | v1 >> 13) & 0xffff) < -v2;",
            ),
            // Signed or plain-`char` operands.
            (
                "  int8_t v1;\n  int8_t v2;",
                "v2 = (int8_t)(v1 << 3 | v1 >> 5);",
            ),
            ("  char v1;\n  char v2;", "v2 = v1 << 3 | v1 >> 5;"),
            (
                "  short v1;\n  short v2;",
                "v2 = (short)(v1 << 3 | v1 >> 13);",
            ),
            // Amounts that do not sum to the width, or different operands.
            (
                "  uint8_t v1;\n  uint8_t v2;",
                "v2 = (uint8_t)(v1 << 3 | v1 >> 4);",
            ),
            (
                "  uint8_t v1;\n  uint8_t v2;",
                "v2 = (uint8_t)(v1 << 3 | v2 >> 5);",
            ),
        ] {
            unchanged(decls, body);
        }
    }

    // -----------------------------------------------------------------------
    // Byte swaps
    // -----------------------------------------------------------------------

    fn bswap64_expr(x: &str, order: &[usize]) -> String {
        let terms: Vec<String> = order
            .iter()
            .map(|&lane| {
                let to = 7 - lane;
                let m = format!("{:#x}", 0xffu64 << (8 * lane));
                if to > lane {
                    format!("(({x} & {m}) << {})", 8 * (to - lane))
                } else {
                    format!("(({x} & {m}) >> {})", 8 * (lane - to))
                }
            })
            .collect();
        terms.join(" | ")
    }

    #[test]
    fn byte_swaps_become_builtins() {
        let u16s = "  uint16_t v1;\n  uint16_t v2;";
        let c32 = "((v1 & 0xff) << 24) | ((v1 & 0xff00) << 8) | ((v1 >> 8) & 0xff00) | (v1 >> 24)";
        for (decls, body, want) in [
            (
                u16s,
                "v2 = (uint16_t)(v1 << 8 | v1 >> 8);",
                "v2 = bswap16(v1);",
            ),
            (u16s, "v2 = v1 >> 8 | v1 << 8;", "v2 = bswap16(v1);"),
            (
                u16s,
                "v2 = (v1 & 0xff) << 8 | v1 >> 8;",
                "v2 = bswap16(v1);",
            ),
            (
                u16s,
                "v2 = (unsigned short)((v1 << 8 & 0xff00) + (v1 >> 8 & 0xff));",
                "v2 = bswap16(v1);",
            ),
            (
                "  uint16_t v1;\n  int v2;",
                "v2 = (uint16_t)(v1 << 8 | v1 >> 8) + 1;",
                "v2 = bswap16(v1) + 1;",
            ),
            (U32, &format!("v2 = {c32};"), "v2 = bswap32(v1);"),
            (
                U32,
                "v2 = v1 >> 24 | (v1 >> 8 & 0xff00) | (v1 << 8 & 0xff0000) | v1 << 24;",
                "v2 = bswap32(v1);",
            ),
            (
                U32,
                "v2 = (v1 << 24) | ((v1 << 8) & 0xff0000) | ((v1 & 0xff0000) >> 8) | (v1 >> 24);",
                "v2 = bswap32(v1);",
            ),
            (
                U32,
                &format!("v2 = v2 ^ ({c32});"),
                "v2 = v2 ^ (bswap32(v1));",
            ),
            (U32, &format!("v2 = {c32} | v2;"), "v2 = bswap32(v1) | v2;"),
            (
                "  int v1;\n  uint32_t v2;",
                "v2 = (uint32_t)v1 << 24 | ((uint32_t)v1 & 0xff00) << 8 | (uint32_t)v1 >> 8 & 0xff00 | (uint32_t)v1 >> 24;",
                "v2 = bswap32((uint32_t)v1);",
            ),
            (
                U64,
                &format!("v2 = {};", bswap64_expr("v1", &[0, 1, 2, 3, 4, 5, 6, 7])),
                "v2 = bswap64(v1);",
            ),
            (
                U64,
                &format!("v2 = {};", bswap64_expr("v1", &[7, 3, 5, 1, 0, 6, 2, 4])),
                "v2 = bswap64(v1);",
            ),
        ] {
            assert_eq!(body_of(decls, body), want, "{body}");
        }
        // The calc built-in's own spelling of `bswap16` folds too.
        assert_eq!(
            body_of(
                u16s,
                "v2 = (uint16_t)((((unsigned)v1 & 0xffu) << 8) | ((unsigned)v1 >> 8));"
            ),
            "v2 = bswap16(v1);"
        );
    }

    #[test]
    fn byte_swaps_fail_closed() {
        let c32 = "((v1 & 0xff) << 24) | ((v1 & 0xff00) << 8) | ((v1 >> 8) & 0xff00) | (v1 >> 24)";
        for (decls, body) in [
            // A missing mask leaves extra bits.
            (U32, "v2 = (v1 << 24) | (v1 << 8) | ((v1 >> 8) & 0xff00) | (v1 >> 24);".to_string()),
            // An overlapping mask.
            (U32, "v2 = (v1 << 24) | ((v1 & 0xffff00) << 8) | ((v1 >> 8) & 0xff00) | (v1 >> 24);".to_string()),
            // A missing lane.
            (U32, "v2 = ((v1 & 0xff) << 24) | ((v1 & 0xff00) << 8) | (v1 >> 24);".to_string()),
            // Two lanes exchanged.
            (U32, "v2 = ((v1 & 0xff) << 16) | ((v1 & 0xff00) << 16) | ((v1 >> 8) & 0xff00) | (v1 >> 24);".to_string()),
            // Signed operands.
            ("  int v1;\n  int v2;", format!("v2 = {c32};")),
            ("  long v1;\n  long v2;", format!("v2 = {};", bswap64_expr("v1", &[0, 1, 2, 3, 4, 5, 6, 7]))),
            // The 16-bit swap of `int`-promoted bits without a truncation.
            ("  uint16_t v1;\n  int v2;", "v2 = v1 << 8 | v1 >> 8;".to_string()),
            // A 64-bit swap missing one lane.
            (U64, format!("v2 = {};", bswap64_expr("v1", &[0, 1, 2, 3, 4, 5, 6]))),
            // A 32-bit operand mixed with a `long` constant changes the type.
            (U32, "v2 = f(((v1 & 0xffL) << 24) | ((v1 & 0xff00) << 8) | ((v1 >> 8) & 0xff00) | (v1 >> 24));".to_string()),
            // Different operands.
            (U32, "v2 = ((v1 & 0xff) << 24) | ((v2 & 0xff00) << 8) | ((v1 >> 8) & 0xff00) | (v1 >> 24);".to_string()),
        ] {
            unchanged(decls, &body);
        }
    }

    // -----------------------------------------------------------------------
    // Magic-constant division and modulo
    // -----------------------------------------------------------------------

    #[test]
    fn magic_division_and_modulo_fold() {
        let u = "  uint32_t v1;\n  uint32_t v2;\n  uint64_t v3;";
        for (body, want) in [
            (
                "v2 = (uint32_t)((uint64_t)v1 * 0xcccccccd >> 0x23);",
                "v2 = (v1 / 10);",
            ),
            (
                "v2 = (uint)((ulong)v1 * 0xaaaaaaab >> 0x21);",
                "v2 = (v1 / 3);",
            ),
            // `5 * 0xcccccccd == 2^34 + 1`: the same multiplier is exact for 5 as well.
            (
                "v2 = (uint32_t)((uint64_t)v1 * 0xcccccccd >> 0x22);",
                "v2 = (v1 / 5);",
            ),
            (
                "v2 = (uint32_t)((uint64_t)v1 * 0xcccccccd >> 0x20) >> 3;",
                "v2 = (v1 / 10);",
            ),
            (
                "v2 = (uint32_t)(0x51eb851f * (uint64_t)v1 >> 0x25);",
                "v2 = (v1 / 100);",
            ),
            (
                "v3 = ((uint64_t)v1 * 0xcccccccd) >> 35;",
                "v3 = ((uint64_t)v1 / 10);",
            ),
            (
                "v3 = v3 + ((uint64_t)v1 * 0x80008001 >> 47);",
                "v3 = v3 + ((uint64_t)v1 / 65535);",
            ),
            (
                "v2 = v1 - (uint32_t)((uint64_t)v1 * 0xcccccccd >> 0x23) * 10;",
                "v2 = (v1 % 10);",
            ),
            ("v2 = v1 - (v1 / 7) * 7;", "v2 = (v1 % 7);"),
            ("v2 = v1 - 0x1c * (v1 / 0x1c) + 1;", "v2 = (v1 % 0x1c) + 1;"),
        ] {
            assert_eq!(body_of(u, body), want, "{body}");
        }
    }

    #[test]
    fn magic_division_fails_closed() {
        let u = "  uint32_t v1;\n  uint32_t v2;\n  uint64_t v3;";
        for body in [
            // Not exact: off by one in the multiplier or the shift.
            "v2 = (uint32_t)((uint64_t)v1 * 0xcccccccc >> 0x23);",
            "v2 = (uint32_t)((uint64_t)v1 * 0xcccccccd >> 0x21);",
            "v2 = (uint32_t)((uint64_t)v1 * 0xaaaaaaaa >> 0x21);",
            // The 33-bit magic for 7 wraps the 64-bit product.
            "v2 = (uint32_t)((uint64_t)v1 * 0x124924925 >> 0x23);",
            // A 64-bit operand is not bounded by `UINT_MAX`.
            "v3 = v3 * 0xcccccccd >> 0x23;",
            // A quotient that does not fit the cast.
            "v2 = (uint32_t)((uint64_t)v1 * 0xcccccccd >> 0x1f);",
            // No shift, or a remainder against a different divisor or operand.
            "v3 = (uint64_t)v1 * 0xcccccccd;",
            "v2 = v1 - (v1 / 7) * 6;",
            "v2 = v2 - (v1 / 7) * 7;",
            "v2 = v3 - (v1 / 7) * 7;",
            // `-` would bind to the product of a tighter left operand.
            "v2 = v2 * v1 - (v1 / 7) * 7;",
        ] {
            unchanged(u, body);
        }
        for (decls, body) in [
            (
                "  int v1;\n  int v2;",
                "v2 = (int)((long)v1 * 0x66666667 >> 0x22);",
            ),
            (
                "  int v1;\n  int v2;",
                "v2 = (uint32_t)((uint64_t)v1 * 0xcccccccd >> 0x23);",
            ),
            ("  int v1;\n  int v2;", "v2 = v1 - (v1 / 7) * 7;"),
            // Above the 65536 divisor bound.
            (u, "v2 = (uint32_t)((uint64_t)v1 * 0x7fff8 >> 0x24);"),
        ] {
            unchanged(decls, body);
        }
    }

    /// The closed-form check agrees with direct evaluation at every point where an inexact
    /// multiplier first goes wrong: the error grows with `x`, and both worst cases lie within
    /// the last `d` values below `2^32`, so checking the top `2^17` values decides exactness.
    #[test]
    fn exact_divisor_matches_direct_evaluation() {
        let n = u128::from(u32::MAX);
        let top = |m: u128, s: u32, d: u128| {
            (n - (1 << 17)..=n)
                .chain([0, 1, d - 1, d, d + 1])
                .all(|x| (x * m) >> s == x / d)
        };
        let mut found = 0;
        for d in 2u128..=600 {
            for s in 32..=40 {
                let base = (1u128 << s).div_ceil(d);
                for m in [base - 1, base, base + 1] {
                    if m * n > u128::from(u64::MAX) {
                        continue;
                    }
                    let got = exact_divisor(m, s);
                    let cand = (1u128 << s).div_ceil(m);
                    let truth = (2..=65536).contains(&cand) && top(m, s, cand);
                    assert_eq!(got.is_some(), truth, "d={d} s={s} m={m:#x}");
                    if let Some(g) = got {
                        assert_eq!(u128::from(g), cand);
                        found += 1;
                    }
                }
            }
        }
        assert!(found > 500, "{found}");
        // Well-known compiler constants.
        assert_eq!(exact_divisor(0xcccccccd, 35), Some(10));
        assert_eq!(exact_divisor(0xaaaaaaab, 33), Some(3));
        assert_eq!(exact_divisor(0x51eb851f, 37), Some(100));
        assert_eq!(exact_divisor(0xcccccccc, 35), None);
        assert_eq!(exact_divisor(1, 0), None);
        assert_eq!(exact_divisor(0, 35), None);
    }

    #[test]
    fn new_idioms_are_idempotent_and_valid() {
        let code = func(
            "  uint32_t v1;\n  uint32_t v2;\n  uint16_t v3;\n  uint8_t v4;",
            concat!(
                "v2 = v1 >> 24 | (v1 >> 8 & 0xff00) | (v1 << 8 & 0xff0000) | v1 << 24;\n",
                "  v3 = (uint16_t)(v3 << 8 | v3 >> 8);\n",
                "  v4 = (uint8_t)(v4 << 3 | v4 >> 5);\n",
                "  v2 = v1 - (uint32_t)((uint64_t)v1 * 0xcccccccd >> 0x23) * 10;",
            ),
        );
        let once = simplified(&code);
        let mut twice = once.clone();
        simplify_tokens(&mut twice);
        assert_eq!(once, twice);
        assert_eq!(
            show(&once).lines().skip(7).collect::<Vec<_>>().join("\n"),
            concat!(
                "  v2 = bswap32(v1);\n",
                "  v3 = bswap16(v3);\n",
                "  v4 = rotl8(v4, 3);\n",
                "  v2 = (v1 % 10);\n",
                "}",
            )
        );
    }

    #[test]
    fn overflow_and_extern_edge_cases_fail_closed() {
        // S1: huge SUBnm offset inside a 16-lane mask compare must reach lane_leaf and
        // fail closed without panicking.
        let mut s1_body = String::new();
        for i in 0..16 {
            s1_body.push_str(&format!(
                "v1[{i}] = -(v2[{i}] == dat_{:x});\n  ",
                0x402010 + i
            ));
        }
        s1_body.push_str("return (");
        for i in 0..16 {
            if i > 0 {
                s1_body.push_str(" | ");
            }
            let off = if i == 0 { "0xffffffffffffffff" } else { "0" };
            s1_body.push_str(&format!(
                "((SUB161(*(unsigned __int128 *)v1 >> {}, {off}) & 0x80) >> 7) << {i}",
                i * 8
            ));
        }
        s1_body.push_str(") == 0xffff;");
        let sub_overflow = func("  char v1[16];\n  uint8_t v2[16];", &s1_body);
        let out = show(&simplified(&sub_overflow));
        assert!(out.contains("0xffffffffffffffff"), "{out}");
        assert!(!out.contains("memcmp"), "{out}");

        // S2: chained right shifts accumulating > 96 must fail closed without shift overflow.
        let shift_overflow = func(
            "  uint32_t v1;\n  uint32_t v2;",
            "v2 = (uint32_t)((((uint64_t)v1 * 0xcccccccd >> 63) >> 63) >> 2);",
        );
        let out = show(&simplified(&shift_overflow));
        assert!(out.contains("0xcccccccd"), "{out}");

        // S4: `extern char v1[16];` is not a dead local array and must not be removed.
        let mut body = String::new();
        for i in 0..16 {
            body.push_str(&format!(
                "v1[{i}] = -(v2[{i}] == dat_{:x});\n  ",
                0x402010 + i
            ));
        }
        body.push_str("return (");
        for i in 0..16 {
            if i > 0 {
                body.push_str(" | ");
            }
            body.push_str(&format!(
                "((SUB161(*(unsigned __int128 *)v1 >> {}, 0) & 0x80) >> 7) << {i}",
                i * 8
            ));
        }
        body.push_str(") == 0xffff;");
        let ext_decl = func("  extern char v1[16];\n  uint8_t v2[16];", &body);
        let out = show(&simplified(&ext_decl));
        assert!(out.contains("extern char v1[16];"), "{out}");
        assert!(out.contains("v1[0] ="), "{out}");
        assert!(!out.contains("memcmp"), "{out}");
    }
}
