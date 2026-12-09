#![forbid(unsafe_code)]

//! Deterministic cleanup of a translated C token stream (closed Token IR only).
//!
//! Optimized and SIMD code decompiles to pseudocode full of noise that carries no meaning: dozens
//! of declarations for stack slots the body never touches, `x + 0` identities, and stacked
//! identical casts. [`simplify_tokens`] removes that noise. It only deletes tokens; it never
//! creates one, so the output holds the same closed variants as the input and passes
//! [`Token::validate`] whenever the input does (INV-RED-1..4).
//!
//! Every rewrite preserves the meaning of the C program. When the token stream does not prove a
//! rewrite safe (an ambiguous cast or call, a line that may not be a declaration), the tokens stay.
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
//! 4. Unused declarations in the function's leading declaration block go: `char v57 [16];` is
//!    removed when `v57` appears nowhere else. Declarations with an initializer, parameters, and
//!    any line that is not plainly a declaration stay.

use std::collections::HashMap;

use lyse_proto::token::{DiagCode, Keyword, Layout, Operator, Punct, Token};

/// Upper bound on rewrite rounds. Each round removes at least one token or stops the loop, so the
/// bound only caps the work on adversarial input.
const MAX_ROUNDS: usize = 16;

/// Simplify a translated C token stream in place.
pub fn simplify_tokens(tokens: &mut Vec<Token>) {
    for _ in 0..MAX_ROUNDS {
        let mut changed = collapse_identical_casts(tokens);
        changed |= fold_trivial_identities(tokens);
        changed |= drop_redundant_parens(tokens);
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
        if matches!(op, Operator::Add | Operator::Sub)
            && t[p] == Token::Punct(Punct::RParen)
            && let Some(open) = parens.partner[p]
        {
            let inner = &t[open + 1..p];
            if !inner.iter().all(|x| *x == SP) && inner.iter().all(is_typeish) {
                continue;
            }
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
    let mut depth = 0usize;
    let Some(lbrace) = t.iter().position(|x| match x {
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
    }) else {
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
