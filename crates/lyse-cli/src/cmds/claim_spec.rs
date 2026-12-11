#![forbid(unsafe_code)]

//! `impl` claim helpers for `lyse claim impl`: `--domain` and `--stub` spec parsing, and
//! inference of a default input domain from the candidate's C signature (§7.1, §7.3).
//!
//! Everything here is pure `std` (INV-CLI-1): the C reader only strips comments,
//! literals, and preprocessor lines, then reads the parameter list of the first
//! function definition.

use std::collections::BTreeMap;

use lyse_proto::claim::{
    DomainParamType, InputParamDomain, MAX_INPUT_PARAMS, StubBehavior, StubEntry, StubTarget,
};
use lyse_proto::token::{lookup_safe_token, safe_token_name};

use crate::error::CliError;

/// Buffer length bounds used for pointer parameters (the verifier's own clamp).
const PTR_MAX_LEN: i64 = 4096;

fn usage(msg: impl Into<String>) -> CliError {
    CliError::usage(format!("E_INVALID_REQUEST: {}", msg.into()))
}

/// Full-width inclusive bounds of a parameter type, as the verifier interprets them.
pub fn full_width(t: DomainParamType) -> (i64, i64) {
    match t {
        DomainParamType::U8 => (0, i64::from(u8::MAX)),
        DomainParamType::I8 => (i64::from(i8::MIN), i64::from(i8::MAX)),
        DomainParamType::U16 => (0, i64::from(u16::MAX)),
        DomainParamType::I16 => (i64::from(i16::MIN), i64::from(i16::MAX)),
        DomainParamType::U32 => (0, i64::from(u32::MAX)),
        DomainParamType::I32 => (i64::from(i32::MIN), i64::from(i32::MAX)),
        // Bounds are `i64`; the verifier reads `U64` as `0..=i64::MAX`.
        DomainParamType::U64 => (0, i64::MAX),
        DomainParamType::I64 => (i64::MIN, i64::MAX),
        DomainParamType::PtrConstBuf | DomainParamType::PtrMutBuf => (0, PTR_MAX_LEN),
    }
}

fn param(
    index: usize,
    t: DomainParamType,
    bounds: (i64, i64),
    allow_null: bool,
) -> InputParamDomain {
    InputParamDomain {
        param_index: index as u8,
        param_type: t,
        min_val: bounds.0,
        max_val: bounds.1,
        allow_null,
        boundary_values: Vec::new(),
    }
}

fn parse_type_name(s: &str) -> Option<DomainParamType> {
    Some(match s {
        "u8" => DomainParamType::U8,
        "i8" => DomainParamType::I8,
        "u16" => DomainParamType::U16,
        "i16" => DomainParamType::I16,
        "u32" => DomainParamType::U32,
        "i32" => DomainParamType::I32,
        "u64" => DomainParamType::U64,
        "i64" => DomainParamType::I64,
        "ptr_const" | "ptr_const_buf" | "cbuf" => DomainParamType::PtrConstBuf,
        "ptr_mut" | "ptr_mut_buf" | "buf" => DomainParamType::PtrMutBuf,
        _ => return None,
    })
}

/// Parse a signed integer in decimal or `0x` hex (optionally negative).
fn parse_i64(s: &str) -> Option<i64> {
    let (neg, body) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let mag: i128 = if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        i128::from_str_radix(hex, 16).ok()?
    } else {
        body.parse::<i128>().ok()?
    };
    i64::try_from(if neg { -mag } else { mag }).ok()
}

/// Parse `--domain`: comma-separated `type[:bounds][:null]` entries, or `void` for none.
///
/// Types: `u8 i8 u16 i16 u32 i32 u64 i64 ptr_const ptr_mut`. Bounds are inclusive:
/// `lo..hi` or `lo..=hi`, `lo..` (up to the type's maximum), or one value `N` for exactly
/// `N`. For pointers they bound the buffer length, so `ptr_const:16` is a fixed 16-byte
/// block. Example: `u32:0..100,ptr_const:16,ptr_mut:16..:null`.
#[cfg(test)]
pub fn parse_domain_spec(spec: &str) -> Result<Vec<InputParamDomain>, CliError> {
    parse_domain_spec_with_source(spec, None)
}

/// [`parse_domain_spec`], where a pointer entry without bounds takes the buffer length
/// [`infer_buf_lens`] reads from the candidate `source` (when given) instead of
/// `0..=4096`, so a fixed-block routine is never fed a buffer shorter than it reads.
pub fn parse_domain_spec_with_source(
    spec: &str,
    source: Option<&str>,
) -> Result<Vec<InputParamDomain>, CliError> {
    let spec = spec.trim();
    if spec.is_empty() || spec == "void" {
        return Ok(Vec::new());
    }
    let inferred = source.map(infer_buf_lens).unwrap_or_default();
    let mut out = Vec::new();
    for (i, item) in spec.split(',').enumerate() {
        if i >= MAX_INPUT_PARAMS {
            return Err(usage(format!(
                "--domain allows at most {MAX_INPUT_PARAMS} params"
            )));
        }
        let mut fields = item.trim().split(':');
        let tname = fields.next().unwrap_or("");
        let t = parse_type_name(tname).ok_or_else(|| {
            usage(format!(
                "--domain: unknown type '{tname}' (u8..i64, ptr_const, ptr_mut)"
            ))
        })?;
        let full = full_width(t);
        let mut bounds: Option<(i64, i64)> = None;
        let mut allow_null = false;
        for f in fields {
            if f == "null" {
                allow_null = true;
            } else if let Some((lo, hi)) = f.split_once("..") {
                let hi = hi.strip_prefix('=').unwrap_or(hi);
                let lo =
                    parse_i64(lo).ok_or_else(|| usage(format!("--domain: bad bound '{lo}'")))?;
                let hi = if hi.is_empty() {
                    full.1
                } else {
                    parse_i64(hi).ok_or_else(|| usage(format!("--domain: bad bound '{hi}'")))?
                };
                bounds = Some((lo, hi));
            } else if let Some(n) = parse_i64(f) {
                bounds = Some((n, n));
            } else {
                return Err(usage(format!("--domain: unknown field '{f}' in '{item}'")));
            }
        }
        let is_ptr = matches!(t, DomainParamType::PtrConstBuf | DomainParamType::PtrMutBuf);
        if is_ptr
            && let Some((lo, hi)) = bounds
            && (lo < 0 || hi > PTR_MAX_LEN || lo > hi)
        {
            return Err(usage(format!(
                "--domain: buffer length '{item}' must be within 0..={PTR_MAX_LEN} with lo <= hi"
            )));
        }
        let bounds = bounds.unwrap_or_else(|| match inferred.get(i).copied().flatten() {
            Some(len) if is_ptr => len.bounds(),
            _ => full,
        });
        out.push(param(i, t, bounds, allow_null));
    }
    Ok(out)
}

/// Parse one `--stub target:arity:behavior[:name]` entry.
///
/// `target` is a `0x` VA or an allowlisted safe-token import name. `behavior` is
/// `const(N)`/`const=N`, `arg(N)`/`arg=N`, `hash`, or `trap`. `name` is the C symbol the
/// candidate calls; it defaults to the safe token, or `sub_<va>` for a VA target.
pub fn parse_stub_spec(spec: &str) -> Result<StubEntry, CliError> {
    let fields: Vec<&str> = spec.trim().split(':').collect();
    if !(3..=4).contains(&fields.len()) {
        return Err(usage(format!(
            "--stub '{spec}': expected target:arity:behavior[:name]"
        )));
    }
    let (target, default_name) = if fields[0].starts_with("0x") || fields[0].starts_with("0X") {
        let va = crate::cmds::parse_hex_va(fields[0])?;
        (StubTarget::TargetVa(va), format!("sub_{va:x}"))
    } else {
        let idx = lookup_safe_token(fields[0]).ok_or_else(|| {
            usage(format!(
                "--stub: '{}' is not an allowlisted import",
                fields[0]
            ))
        })?;
        let name = safe_token_name(idx).unwrap_or(fields[0]).to_string();
        (StubTarget::SafeToken(idx), name)
    };
    let arity = fields[1]
        .parse::<u8>()
        .map_err(|_| usage(format!("--stub: bad arity '{}'", fields[1])))?;
    let behavior = parse_stub_behavior(fields[2])?;
    let candidate_name = fields.get(3).map_or(default_name, |s| s.to_string());
    Ok(StubEntry {
        target,
        candidate_name,
        arity,
        behavior,
    })
}

fn parse_stub_behavior(s: &str) -> Result<StubBehavior, CliError> {
    let arg_of = |prefix: &str| -> Option<&str> {
        s.strip_prefix(prefix).and_then(|rest| {
            rest.strip_prefix('=')
                .or_else(|| rest.strip_prefix('(').and_then(|r| r.strip_suffix(')')))
        })
    };
    if s == "hash" {
        return Ok(StubBehavior::PureHash);
    }
    if s == "trap" {
        return Ok(StubBehavior::Trap);
    }
    if let Some(n) = arg_of("const") {
        let v = parse_i64(n)
            .map(|v| v as u64)
            .or_else(|| {
                n.strip_prefix("0x")
                    .and_then(|h| u64::from_str_radix(h, 16).ok())
                    .or_else(|| n.parse::<u64>().ok())
            })
            .ok_or_else(|| usage(format!("--stub: bad constant '{n}'")))?;
        return Ok(StubBehavior::ReturnConst(v));
    }
    if let Some(n) = arg_of("arg") {
        let v = n
            .parse::<u8>()
            .map_err(|_| usage(format!("--stub: bad argument index '{n}'")))?;
        return Ok(StubBehavior::ReturnArg(v));
    }
    Err(usage(format!(
        "--stub: unknown behavior '{s}' (const(N), arg(N), hash, trap)"
    )))
}

// ---------------------------------------------------------------------------
// C signature -> default input domain
// ---------------------------------------------------------------------------

/// Infer the input domain from the first C function definition in `source`.
///
/// Each parameter gets its type's full-width bounds; pointers become
/// `PtrConstBuf`/`PtrMutBuf` buffers of up to 4096 bytes. `(void)` and `()` give an
/// empty domain. Struct/union values, floats, function pointers, and variadic
/// functions cannot be inferred and need an explicit `--domain`.
pub fn infer_domain_from_c(source: &str) -> Result<Vec<InputParamDomain>, CliError> {
    let cleaned = strip_c(source);
    let tokens = tokenize_c(&cleaned);
    let user_typedefs = collect_typedefs(&tokens);
    let (params, body) = first_definition(&tokens).ok_or_else(|| {
        usage("cannot find a C function definition to infer the input domain; pass --domain")
    })?;
    let groups = split_params(params);
    if groups.is_empty() || (groups.len() == 1 && groups[0] == ["void"]) {
        return Ok(Vec::new());
    }
    if groups.len() > MAX_INPUT_PARAMS {
        return Err(usage(format!(
            "C signature has more than {MAX_INPUT_PARAMS} parameters"
        )));
    }
    let mut out = Vec::with_capacity(groups.len());
    for (i, g) in groups.iter().enumerate() {
        let (t, mut bounds) = classify_param(g, &user_typedefs).map_err(|why| {
            usage(format!(
                "cannot infer domain for parameter {i} ({why}); pass --domain"
            ))
        })?;
        if matches!(t, DomainParamType::PtrConstBuf | DomainParamType::PtrMutBuf)
            && let Some(len) = buf_len_of(g, body, &user_typedefs)
        {
            bounds = len.bounds();
        }
        out.push(param(i, t, bounds, false));
    }
    Ok(out)
}

/// Resolved parameter domain type and its inclusive bounds.
type ResolvedParam = (DomainParamType, (i64, i64));

/// Collect simple top-level `typedef <type> <alias>;` declarations so signatures written
/// with local aliases (`typedef unsigned long long u64; u64 f(u64 a)`) infer domains.
/// If the same alias is declared twice with different resolutions (for example across
/// `#if`/`#else` branches), it is poisoned and omitted so inference fails closed.
fn collect_typedefs(tokens: &[String]) -> BTreeMap<&str, ResolvedParam> {
    let mut raw: BTreeMap<&str, Option<ResolvedParam>> = BTreeMap::new();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    while i < tokens.len() {
        match tokens[i].as_str() {
            "{" => {
                brace_depth += 1;
                i += 1;
            }
            "}" => {
                brace_depth = brace_depth.saturating_sub(1);
                i += 1;
            }
            "typedef" if brace_depth == 0 => {
                let start = i + 1;
                let mut j = start;
                let mut inner_braces = 0usize;
                let mut complex = false;
                while j < tokens.len() {
                    match tokens[j].as_str() {
                        "{" => {
                            inner_braces += 1;
                            complex = true;
                        }
                        "}" => {
                            inner_braces = inner_braces.saturating_sub(1);
                        }
                        ";" if inner_braces == 0 => break,
                        "(" | ")" | "[" | "]" | "," if inner_braces == 0 => {
                            complex = true;
                        }
                        _ => {}
                    }
                    j += 1;
                }
                if !complex && j > start + 1 && j < tokens.len() {
                    let alias = tokens[j - 1].as_str();
                    if is_ident(alias) {
                        let base: Vec<&str> =
                            tokens[start..j - 1].iter().map(String::as_str).collect();
                        let active: BTreeMap<&str, ResolvedParam> = raw
                            .iter()
                            .filter_map(|(&k, &v)| v.map(|r| (k, r)))
                            .collect();
                        let resolved = classify_param(&base, &active).ok();
                        match raw.get(alias) {
                            None => {
                                raw.insert(alias, resolved);
                            }
                            Some(&prev) if prev == resolved => {}
                            Some(_) => {
                                raw.insert(alias, None);
                            }
                        }
                    }
                }
                i = (j + 1).min(tokens.len());
            }
            _ => i += 1,
        }
    }
    raw.into_iter()
        .filter_map(|(k, v)| v.map(|r| (k, r)))
        .collect()
}

/// Remove comments, preprocessor lines, and the contents of string/char literals.
fn strip_c(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(b.len());
    let mut i = 0usize;
    let mut line_start = true;
    while i < b.len() {
        let c = b[i];
        if line_start && c == b'#' {
            // Skip the directive, honoring backslash line continuations.
            while i < b.len() && b[i] != b'\n' {
                if b[i] == b'\\' && i + 1 < b.len() && b[i + 1] == b'\n' {
                    i += 1;
                }
                i += 1;
            }
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
            out.push(' ');
            continue;
        }
        if c == b'"' || c == b'\'' {
            let q = c;
            i += 1;
            while i < b.len() && b[i] != q && b[i] != b'\n' {
                if b[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
            out.push(q as char);
            out.push(q as char);
            line_start = false;
            continue;
        }
        if c == b'\n' {
            line_start = true;
        } else if !c.is_ascii_whitespace() {
            line_start = false;
        }
        out.push(if c.is_ascii() { c as char } else { ' ' });
        i += 1;
    }
    out
}

fn tokenize_c(s: &str) -> Vec<String> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c.is_ascii_alphanumeric() || c == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push(s[start..i].to_string());
        } else {
            out.push((c as char).to_string());
            i += 1;
        }
    }
    out
}

fn is_ident(t: &str) -> bool {
    t.bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
}

/// Words that can precede `(` at file scope without naming a function.
const NOT_A_FN_NAME: &[&str] = &[
    "__attribute__",
    "__declspec",
    "__asm__",
    "asm",
    "sizeof",
    "_Alignas",
    "_Static_assert",
    "typeof",
    "__typeof__",
];

/// Parameter and body tokens of the first global (non-`static`) `name ( params ) { body }`
/// at brace depth 0, matching `w-verify`'s symbol selection; falls back to the first
/// `static` definition if no non-`static` definition exists.
fn first_definition(tokens: &[String]) -> Option<(&[String], &[String])> {
    let mut depth = 0usize;
    let mut i = 0usize;
    let mut first_static: Option<(&[String], &[String])> = None;
    while i < tokens.len() {
        match tokens[i].as_str() {
            "{" => depth += 1,
            "}" => depth = depth.saturating_sub(1),
            "(" if depth == 0
                && i > 0
                && is_ident(&tokens[i - 1])
                && !NOT_A_FN_NAME.contains(&tokens[i - 1].as_str())
                && !is_type_word(&tokens[i - 1]) =>
            {
                let close = matching_paren(tokens, i)?;
                let mut j = close + 1;
                // Skip trailing `__attribute__((...))` and similar annotations.
                while j < tokens.len() && is_ident(&tokens[j]) {
                    if tokens.get(j + 1).map(String::as_str) == Some("(") {
                        j = matching_paren(tokens, j + 1)? + 1;
                    } else {
                        j += 1;
                    }
                }
                if tokens.get(j).map(String::as_str) == Some("{") {
                    let params = &tokens[i + 1..close];
                    let body = &tokens[j + 1..matching_brace(tokens, j).unwrap_or(tokens.len())];
                    // Scan backwards to the start of this top-level declaration for `static`.
                    let mut k = i - 1;
                    let mut is_static = false;
                    while k > 0 {
                        k -= 1;
                        match tokens[k].as_str() {
                            ";" | "}" => break,
                            "static" => {
                                is_static = true;
                                break;
                            }
                            _ => {}
                        }
                    }
                    if !is_static {
                        return Some((params, body));
                    }
                    if first_static.is_none() {
                        first_static = Some((params, body));
                    }
                }
                i = close;
            }
            _ => {}
        }
        i += 1;
    }
    first_static
}

fn matching_paren(tokens: &[String], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (k, t) in tokens.iter().enumerate().skip(open) {
        match t.as_str() {
            "(" => depth += 1,
            ")" => {
                depth -= 1;
                if depth == 0 {
                    return Some(k);
                }
            }
            _ => {}
        }
    }
    None
}

/// Index of the `}` closing the `{` at `open`.
fn matching_brace(tokens: &[String], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (k, t) in tokens.iter().enumerate().skip(open) {
        match t.as_str() {
            "{" => depth += 1,
            "}" => {
                depth -= 1;
                if depth == 0 {
                    return Some(k);
                }
            }
            _ => {}
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Buffer lengths of pointer parameters
// ---------------------------------------------------------------------------

/// Byte length of a pointer parameter's buffer read from the candidate source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufLen {
    /// A sized array declarator (`uint8_t in[16]`): exactly this many bytes.
    Exact(i64),
    /// The body reads or writes at least this many bytes.
    AtLeast(i64),
}

impl BufLen {
    /// Inclusive domain bounds for this length.
    pub fn bounds(self) -> (i64, i64) {
        match self {
            Self::Exact(n) => (n, n),
            Self::AtLeast(n) => (n, PTR_MAX_LEN),
        }
    }
}

/// [`BufLen`] of each parameter of the first C function definition in `source`, by
/// parameter index; `None` for integers and for buffers without a fixed size or constant
/// access. Empty when no definition is found.
pub fn infer_buf_lens(source: &str) -> Vec<Option<BufLen>> {
    let cleaned = strip_c(source);
    let tokens = tokenize_c(&cleaned);
    let user_typedefs = collect_typedefs(&tokens);
    let Some((params, body)) = first_definition(&tokens) else {
        return Vec::new();
    };
    split_params(params)
        .iter()
        .map(|g| {
            let pointer = matches!(
                classify_param(g, &user_typedefs),
                Ok((DomainParamType::PtrConstBuf | DomainParamType::PtrMutBuf, _))
            );
            if pointer {
                buf_len_of(g, body, &user_typedefs)
            } else {
                None
            }
        })
        .collect()
}

/// An integer literal (`16`, `0x10`, `16u`, `0x10UL`).
fn int_literal(t: &str) -> Option<i64> {
    if !t.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        return None;
    }
    let is_hex = t.starts_with("0x") || t.starts_with("0X");
    let trimmed = t.trim_end_matches(['u', 'U', 'l', 'L']);
    let v = if is_hex {
        i64::from_str_radix(&trimmed[2..], 16).ok()?
    } else {
        trimmed.parse::<i64>().ok()?
    };
    (v >= 0).then_some(v)
}

/// Byte width of one element behind the pointer parameter `group`: 8 for a pointer to
/// pointers, the integer width for an integer pointee, else 1.
fn elem_width(group: &[&str], user_typedefs: &BTreeMap<&str, ResolvedParam>) -> i64 {
    let Some(first) = group.iter().position(|t| *t == "*" || *t == "[") else {
        return 1;
    };
    let stars = group.iter().filter(|t| **t == "*").count();
    let arrays = group.iter().filter(|t| **t == "[").count();
    if stars + arrays > 1 {
        return 8;
    }
    match classify_param(&group[..first], user_typedefs) {
        Ok((DomainParamType::U16 | DomainParamType::I16, _)) => 2,
        Ok((DomainParamType::U32 | DomainParamType::I32, _)) => 4,
        Ok((DomainParamType::U64 | DomainParamType::I64, _)) => 8,
        _ => 1,
    }
}

/// The parameter name of a declarator group: the last identifier before any `[`, if it
/// is neither a type word nor a qualifier.
fn param_name<'a>(
    group: &[&'a str],
    user_typedefs: &BTreeMap<&str, ResolvedParam>,
) -> Option<&'a str> {
    let end = group.iter().position(|t| *t == "[").unwrap_or(group.len());
    let name = *group[..end].last()?;
    let typeish =
        is_type_word(name) || QUALIFIERS.contains(&name) || user_typedefs.contains_key(name);
    (is_ident(name) && !typeish).then_some(name)
}

/// [`BufLen`] of one pointer parameter: a sized array declarator gives an exact length;
/// otherwise the largest byte extent the body touches through the parameter name with
/// constant offsets (`p[15]`, `p[i]` under `i < 16`, `p + 12`, `memcpy(x, p, 16)`).
fn buf_len_of(
    group: &[&str],
    body: &[String],
    user_typedefs: &BTreeMap<&str, ResolvedParam>,
) -> Option<BufLen> {
    let elem = elem_width(group, user_typedefs);
    let clamp = |n: i64| n.saturating_mul(elem).clamp(1, PTR_MAX_LEN);
    // `T name[N]` / `T name[static N]` / `T name[const N]`.
    if let Some(open) = group.iter().position(|t| *t == "[") {
        let inner: Vec<&str> = group[open + 1..]
            .iter()
            .copied()
            .take_while(|t| *t != "]")
            .filter(|t| !QUALIFIERS.contains(t))
            .collect();
        if let [n] = inner.as_slice()
            && let Some(n) = int_literal(n).filter(|&n| n > 0)
        {
            return Some(BufLen::Exact(clamp(n)));
        }
    }
    let name = param_name(group, user_typedefs)?;
    let body: Vec<&str> = body.iter().map(String::as_str).collect();
    let extent = body_extent(&body, name, elem)?;
    Some(BufLen::AtLeast(extent.clamp(1, PTR_MAX_LEN)))
}

/// Upper bound one past the largest value `var` takes in a `var < N` / `var <= N` /
/// `var != N` loop condition in `body`.
fn loop_bound(body: &[&str], var: &str) -> Option<i64> {
    let mut best: Option<i64> = None;
    for w in body.windows(4) {
        if w[0] != var {
            continue;
        }
        let n = match (w[1], w[2]) {
            ("<", "=") => int_literal(w[3]).map(|n| n.saturating_add(1)),
            ("!", "=") => int_literal(w[3]),
            ("<", rhs) if rhs != "<" && rhs != "=" => int_literal(rhs),
            _ => None,
        };
        if let Some(n) = n {
            best = Some(best.map_or(n, |b: i64| b.max(n)));
        }
    }
    best
}

/// Elements one past the largest constant offset of `expr` (subscript or pointer offset
/// tokens): a literal, a loop variable with a literal bound, or their sum.
fn expr_extent(body: &[&str], expr: &[&str]) -> Option<i64> {
    let term = |t: &str| {
        int_literal(t)
            .map(|n| n.saturating_add(1))
            .or_else(|| loop_bound(body, t))
    };
    match expr {
        [t] => term(t),
        [a, "+", b] => match (int_literal(a), int_literal(b)) {
            (Some(x), _) => loop_bound(body, b).map(|n| n.saturating_add(x)),
            (_, Some(y)) => loop_bound(body, a).map(|n| n.saturating_add(y)),
            _ => None,
        },
        _ => None,
    }
}

/// Bytes the body touches through the pointer `name` with constant offsets.
fn body_extent(body: &[&str], name: &str, elem: i64) -> Option<i64> {
    let mut best: Option<i64> = None;
    let mut note = |bytes: i64| best = Some(best.map_or(bytes, |b: i64| b.max(bytes)));
    for (k, &t) in body.iter().enumerate() {
        if t != name || (k > 0 && matches!(body[k - 1], "." | ">")) {
            continue;
        }
        match body.get(k + 1).copied() {
            // `name[expr]`
            Some("[") => {
                let expr: Vec<&str> = body[k + 2..]
                    .iter()
                    .copied()
                    .take_while(|t| *t != "]")
                    .collect();
                if let Some(n) = expr_extent(body, &expr) {
                    note(n.saturating_mul(elem));
                }
            }
            // `name + K`: at least one element at offset `K`.
            Some("+") => {
                if let Some(off) = body.get(k + 2).and_then(|t| int_literal(t))
                    && !matches!(body.get(k + 3).copied(), Some("*" | "/" | "<" | ">"))
                {
                    note(off.saturating_add(1).saturating_mul(elem));
                }
            }
            _ => {}
        }
    }
    // `memcpy(dst, src, N)` / `memmove` / `memcmp` / `memset(p, v, N)` with `name` as a
    // whole pointer argument and a literal byte count.
    for (k, &t) in body.iter().enumerate() {
        if !matches!(t, "memcpy" | "memmove" | "memcmp" | "memset") || body.get(k + 1) != Some(&"(")
        {
            continue;
        }
        let mut depth = 0usize;
        let mut args: Vec<Vec<&str>> = vec![Vec::new()];
        for &a in &body[k + 1..] {
            match a {
                "(" => {
                    depth += 1;
                    if depth == 1 {
                        continue;
                    }
                }
                ")" => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                "," if depth == 1 => {
                    args.push(Vec::new());
                    continue;
                }
                _ => {}
            }
            if let Some(last) = args.last_mut() {
                last.push(a);
            }
        }
        if let [first, second, .., len] = args.as_slice()
            && args.len() == 3
            && (first.as_slice() == [name] || (t != "memset" && second.as_slice() == [name]))
            && let [n] = len.as_slice()
            && let Some(n) = int_literal(n)
        {
            note(n);
        }
    }
    best.filter(|&b| b > 0)
}

fn split_params(tokens: &[String]) -> Vec<Vec<&str>> {
    let mut out: Vec<Vec<&str>> = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    let mut depth = 0usize;
    for t in tokens {
        match t.as_str() {
            "(" | "[" => {
                depth += 1;
                cur.push(t);
            }
            ")" | "]" => {
                depth = depth.saturating_sub(1);
                cur.push(t);
            }
            "," if depth == 0 => out.push(std::mem::take(&mut cur)),
            _ => cur.push(t),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

const QUALIFIERS: &[&str] = &[
    "const",
    "volatile",
    "restrict",
    "__restrict",
    "__restrict__",
    "register",
    "static",
    "_Nonnull",
    "_Nullable",
    "__unused",
];

const BUILTIN_TYPE_WORDS: &[&str] = &[
    "void", "char", "short", "int", "long", "signed", "unsigned", "float", "double", "_Bool",
    "bool", "struct", "union", "enum",
];

/// `(name, type)` for fixed-width and common `typedef` names.
const TYPEDEFS: &[(&str, DomainParamType)] = &[
    ("uint8_t", DomainParamType::U8),
    ("int8_t", DomainParamType::I8),
    ("uint16_t", DomainParamType::U16),
    ("int16_t", DomainParamType::I16),
    ("uint32_t", DomainParamType::U32),
    ("int32_t", DomainParamType::I32),
    ("uint64_t", DomainParamType::U64),
    ("int64_t", DomainParamType::I64),
    ("size_t", DomainParamType::U64),
    ("uintptr_t", DomainParamType::U64),
    ("ssize_t", DomainParamType::I64),
    ("intptr_t", DomainParamType::I64),
    ("ptrdiff_t", DomainParamType::I64),
    ("off_t", DomainParamType::I64),
    ("wchar_t", DomainParamType::I32),
    ("char16_t", DomainParamType::U16),
    ("char32_t", DomainParamType::U32),
];

fn is_type_word(w: &str) -> bool {
    BUILTIN_TYPE_WORDS.contains(&w) || TYPEDEFS.iter().any(|(n, _)| *n == w)
}

/// Map one parameter's tokens to a domain type with full-width bounds.
fn classify_param(
    tokens: &[&str],
    user_typedefs: &BTreeMap<&str, ResolvedParam>,
) -> Result<ResolvedParam, &'static str> {
    if tokens.windows(3).any(|w| w == [".", ".", "."]) {
        return Err("variadic");
    }
    if tokens.contains(&"(") {
        return Err("function pointer");
    }
    let first_ptr = tokens.iter().position(|t| *t == "*" || *t == "[");
    if let Some(p) = first_ptr {
        let pointee_const = tokens[..p].contains(&"const");
        let t = if pointee_const {
            DomainParamType::PtrConstBuf
        } else {
            DomainParamType::PtrMutBuf
        };
        return Ok((t, full_width(t)));
    }

    let mut words: Vec<&str> = tokens
        .iter()
        .copied()
        .filter(|t| is_ident(t) && !QUALIFIERS.contains(t))
        .collect();
    if words.len() >= 2 && !is_type_word(words[words.len() - 1]) {
        words.pop();
    }
    if words.iter().any(|w| *w == "struct" || *w == "union") {
        return Err("struct or union passed by value");
    }
    if words.iter().any(|w| *w == "float" || *w == "double") {
        return Err("floating point");
    }
    if words.first() == Some(&"enum") {
        return Ok((DomainParamType::I32, full_width(DomainParamType::I32)));
    }
    if words.iter().any(|w| *w == "bool" || *w == "_Bool") {
        return Ok((DomainParamType::U8, (0, 1)));
    }
    if words.len() == 1 {
        if let Some(&resolved) = user_typedefs.get(words[0]) {
            return Ok(resolved);
        }
        if let Some((_, t)) = TYPEDEFS.iter().find(|(n, _)| *n == words[0]) {
            return Ok((*t, full_width(*t)));
        }
    }
    if words.is_empty() || words.iter().any(|w| !BUILTIN_TYPE_WORDS.contains(w)) {
        return Err("unknown type");
    }
    if words == ["void"] {
        return Err("void parameter");
    }
    let unsigned = words.contains(&"unsigned");
    let longs = words.iter().filter(|w| **w == "long").count();
    let t = if words.contains(&"char") {
        if unsigned {
            DomainParamType::U8
        } else {
            DomainParamType::I8
        }
    } else if words.contains(&"short") {
        if unsigned {
            DomainParamType::U16
        } else {
            DomainParamType::I16
        }
    } else if longs > 0 {
        if unsigned {
            DomainParamType::U64
        } else {
            DomainParamType::I64
        }
    } else if unsigned {
        DomainParamType::U32
    } else {
        DomainParamType::I32
    };
    Ok((t, full_width(t)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use DomainParamType::*;

    fn types(src: &str) -> Vec<DomainParamType> {
        infer_domain_from_c(src)
            .unwrap_or_else(|e| panic!("{src}: {}", e.message))
            .iter()
            .map(|p| p.param_type)
            .collect()
    }

    #[test]
    fn infers_integer_widths_and_signedness() {
        assert_eq!(
            types("uint64_t f(uint64_t a, unsigned long b, size_t c) { return a; }"),
            [U64, U64, U64]
        );
        assert_eq!(
            types("long f(int64_t a, long b, long long c, signed long int d) { return 0; }"),
            [I64, I64, I64, I64]
        );
        assert_eq!(
            types("int f(uint32_t a, unsigned int b, unsigned c) { return 0; }"),
            [U32, U32, U32]
        );
        assert_eq!(
            types("int f(int32_t a, int b, signed c, const int d) { return 0; }"),
            [I32, I32, I32, I32]
        );
        assert_eq!(
            types(
                "int f(uint16_t a, unsigned short b, int16_t c, short d, short int e) { return 0; }"
            ),
            [U16, U16, I16, I16, I16]
        );
        assert_eq!(
            types(
                "int f(uint8_t a, unsigned char b, int8_t c, char d, signed char e) { return 0; }"
            ),
            [U8, U8, I8, I8, I8]
        );
    }

    #[test]
    fn infers_pointer_constness() {
        assert_eq!(
            types(
                "size_t f(const char *s, char *out, const uint8_t *const p, void *ctx) { return 0; }"
            ),
            [PtrConstBuf, PtrMutBuf, PtrConstBuf, PtrMutBuf]
        );
        assert_eq!(
            types("int f(char *const p, int a[]) { return 0; }"),
            [PtrMutBuf, PtrMutBuf]
        );
        assert_eq!(types("int f(char **argv) { return 0; }"), [PtrMutBuf]);
    }

    #[test]
    fn full_width_bounds_are_set_and_validate() {
        let d = infer_domain_from_c(
            "int f(uint64_t a, int64_t b, uint8_t c, const void *p) { return 0; }",
        )
        .unwrap();
        assert_eq!((d[0].min_val, d[0].max_val), (0, i64::MAX));
        assert_eq!((d[1].min_val, d[1].max_val), (i64::MIN, i64::MAX));
        assert_eq!((d[2].min_val, d[2].max_val), (0, 255));
        assert_eq!((d[3].min_val, d[3].max_val), (0, 4096));
        assert_eq!(
            d.iter().map(|p| p.param_index).collect::<Vec<_>>(),
            [0, 1, 2, 3]
        );
        assert!(d.iter().all(|p| !p.allow_null));
        let value = lyse_proto::claim::ImplClaimValue {
            source: "int f(uint64_t a, int64_t b, uint8_t c, const void *p) { return 0; }"
                .to_string(),
            stub_spec: Vec::new(),
            input_domain: d,
        };
        lyse_proto::claim::validate_impl(&value).expect("inferred domain validates");
    }

    #[test]
    fn void_and_empty_parameter_lists_give_empty_domains() {
        assert!(types("int f(void) { return 1; }").is_empty());
        assert!(types("int f() { return 1; }").is_empty());
    }

    #[test]
    fn skips_prototypes_comments_macros_and_structs() {
        let src = r#"
#include <stdint.h>
#define MAX(a, b) ((a) > (b) ? (a) : (b))
/* int decoy(double x) { } */
// int decoy2(float y) { }
struct hdr { uint32_t len; };
static const char *msg = "int fake(double d) {";
int helper(int x);
static inline uint32_t local_helper(uint8_t k) { return k; }
__attribute__((noinline)) uint32_t
target(uint32_t a, const struct hdr *h) __attribute__((nonnull))
{
    return helper((int)a) + local_helper((uint8_t)a) + h->len;
}
uint64_t later(uint64_t z) { return z; }
"#;
        assert_eq!(types(src), [U32, PtrConstBuf]);
    }

    #[test]
    fn bool_and_enum_parameters() {
        let d = infer_domain_from_c("int f(bool b, _Bool c, enum mode m) { return 0; }").unwrap();
        assert_eq!(
            d.iter().map(|p| p.param_type).collect::<Vec<_>>(),
            [U8, U8, I32]
        );
        assert_eq!((d[0].min_val, d[0].max_val), (0, 1));
    }

    #[test]
    fn rejects_uninferable_signatures() {
        for src in [
            "int f(double x) { return 0; }",
            "int f(struct pt p) { return 0; }",
            "int f(int n, ...) { return 0; }",
            "int f(int (*cb)(int)) { return 0; }",
            "int f(my_handle_t h) { return 0; }",
            "int only_a_prototype(int x);",
            "",
        ] {
            assert!(infer_domain_from_c(src).is_err(), "should reject: {src}");
        }
    }

    #[test]
    fn unnamed_parameters_keep_their_type() {
        assert_eq!(
            types("int f(unsigned, long, uint8_t, const char *) { return 0; }"),
            [U32, I64, U8, PtrConstBuf]
        );
    }

    #[test]
    fn parses_domain_specs() {
        let d = parse_domain_spec("u32:0..100,ptr_const:0..64,i64,ptr_mut:0..256:null").unwrap();
        assert_eq!(d.len(), 4);
        assert_eq!((d[0].param_type, d[0].min_val, d[0].max_val), (U32, 0, 100));
        assert_eq!(
            (d[1].param_type, d[1].min_val, d[1].max_val),
            (PtrConstBuf, 0, 64)
        );
        assert_eq!(
            (d[2].param_type, d[2].min_val, d[2].max_val),
            (I64, i64::MIN, i64::MAX)
        );
        assert!(d[3].allow_null && d[3].param_type == PtrMutBuf);
        assert_eq!(parse_domain_spec("i32:-5..=0x10").unwrap()[0].max_val, 16);
        assert!(parse_domain_spec("void").unwrap().is_empty());
        assert!(parse_domain_spec("f32").is_err());
        assert!(parse_domain_spec("u8:1..x").is_err());
    }

    #[test]
    fn parses_fixed_block_and_open_ended_buffer_lengths() {
        let d =
            parse_domain_spec("ptr_const:16,ptr_mut:16,ptr_mut:32..:null,u8:7,u16:1..").unwrap();
        let b: Vec<(DomainParamType, i64, i64)> = d
            .iter()
            .map(|p| (p.param_type, p.min_val, p.max_val))
            .collect();
        assert_eq!(
            b,
            [
                (PtrConstBuf, 16, 16),
                (PtrMutBuf, 16, 16),
                (PtrMutBuf, 32, PTR_MAX_LEN),
                (U8, 7, 7),
                (U16, 1, 65535),
            ]
        );
        assert!(d[2].allow_null);
        assert_eq!(parse_domain_spec("ptr_const:0x20").unwrap()[0].min_val, 32);
        for bad in [
            "ptr_const:4097",
            "ptr_mut:-1",
            "ptr_const:32..16",
            "ptr_const:16:x",
        ] {
            assert!(parse_domain_spec(bad).is_err(), "{bad}");
        }
        // Fixed-block domains validate as impl claims.
        let value = lyse_proto::claim::ImplClaimValue {
            source: "void f(const uint8_t *in, uint8_t *out) { out[0] = in[0]; }".to_string(),
            stub_spec: Vec::new(),
            input_domain: parse_domain_spec("ptr_const:16,ptr_mut:16").unwrap(),
        };
        lyse_proto::claim::validate_impl(&value).expect("fixed-block domain validates");
    }

    fn lens(src: &str) -> Vec<(i64, i64)> {
        infer_domain_from_c(src)
            .unwrap_or_else(|e| panic!("{src}: {}", e.message))
            .iter()
            .map(|p| (p.min_val, p.max_val))
            .collect()
    }

    #[test]
    fn infers_fixed_block_buffer_lengths_from_the_source() {
        // Sized array declarators are exact, scaled by the element width.
        assert_eq!(
            lens(
                "void enc(const uint8_t in[16], uint8_t out[static 16], const uint32_t rk[44]) { }"
            ),
            [(16, 16), (16, 16), (176, 176)]
        );
        // Constant subscripts, loop bounds, offsets, and mem* lengths give a minimum.
        let src = r#"
            void blk(const uint8_t *in, uint8_t *out, const uint32_t *w, uint8_t *tmp,
                     const uint8_t *key, size_t n, const uint8_t *data) {
                uint8_t s[16];
                for (int i = 0; i < 16; i++) out[i] = in[i] ^ (uint8_t)w[3];
                memcpy(tmp, key, 32);
                s[0] = data[n];
                (void)load_le32(key + 28);
            }
        "#;
        assert_eq!(
            lens(src),
            [
                (16, PTR_MAX_LEN),
                (16, PTR_MAX_LEN),
                (16, PTR_MAX_LEN),
                (32, PTR_MAX_LEN),
                (32, PTR_MAX_LEN),
                (0, u64_max()),
                (0, PTR_MAX_LEN),
            ]
        );
        // `<=` bounds, `i + K` subscripts, and member access with the same name.
        let src = "uint32_t f(const uint8_t *p, struct s *q) { uint32_t a = 0; \
                   for (unsigned i = 0; i <= 3; i++) a += p[i + 4]; return a + q->p; }";
        assert_eq!(lens(src), [(8, PTR_MAX_LEN), (0, PTR_MAX_LEN)]);

        // The same inference fills a bare pointer entry of `--domain` when the source is
        // given; explicit lengths always win.
        let src = "void f(const uint8_t *in, uint8_t *out, uint32_t r) { out[15] = in[15] + r; }";
        let d = parse_domain_spec_with_source("ptr_const,ptr_mut:0..4096,u32", Some(src)).unwrap();
        assert_eq!(
            d.iter().map(|p| (p.min_val, p.max_val)).collect::<Vec<_>>(),
            [
                (16, PTR_MAX_LEN),
                (0, PTR_MAX_LEN),
                (0, i64::from(u32::MAX))
            ]
        );
        assert_eq!(
            infer_buf_lens(src),
            [Some(BufLen::AtLeast(16)), Some(BufLen::AtLeast(16)), None]
        );
        assert!(infer_buf_lens("int only_a_prototype(int x);").is_empty());
    }

    #[test]
    fn huge_literal_offsets_saturate_instead_of_overflowing() {
        // Every extent site adds one or a literal to an `i64::MAX` literal; each saturates
        // and clamps to the buffer cap instead of panicking or wrapping negative.
        let src = "void f(uint8_t *a, uint8_t *b, uint8_t *c, uint8_t *d, uint8_t *e) { \
                   a[0x7fffffffffffffff] = 1; \
                   for (long j = 0; j <= 0x7fffffffffffffff; j++) b[j] = 0; \
                   for (int i = 0; i < 16; i++) { c[i + 0x7fffffffffffffff] = 0; \
                   d[0x7fffffffffffffff + i] = 0; } \
                   (void)load_le32(e + 0x7fffffffffffffff); }";
        assert_eq!(lens(src), [(PTR_MAX_LEN, PTR_MAX_LEN); 5]);
    }

    fn u64_max() -> i64 {
        full_width(U64).1
    }

    #[test]
    fn parses_stub_specs() {
        let s = parse_stub_spec("0x401000:2:const(0)").unwrap();
        assert_eq!(s.target, StubTarget::TargetVa(0x401000));
        assert_eq!((s.arity, s.behavior), (2, StubBehavior::ReturnConst(0)));
        assert_eq!(s.candidate_name, "sub_401000");

        let m = parse_stub_spec("malloc:1:hash").unwrap();
        assert!(matches!(m.target, StubTarget::SafeToken(_)));
        assert_eq!(m.candidate_name, "malloc");
        assert_eq!(m.behavior, StubBehavior::PureHash);

        assert_eq!(
            parse_stub_spec("0x10:3:arg=1:helper").unwrap().behavior,
            StubBehavior::ReturnArg(1)
        );
        assert_eq!(
            parse_stub_spec("0x10:3:arg=1:helper")
                .unwrap()
                .candidate_name,
            "helper"
        );
        assert_eq!(
            parse_stub_spec("0x10:0:trap").unwrap().behavior,
            StubBehavior::Trap
        );
        assert_eq!(
            parse_stub_spec("0x10:0:const=-1").unwrap().behavior,
            StubBehavior::ReturnConst(u64::MAX)
        );
        assert!(parse_stub_spec("not_an_allowlisted_import_xyz:1:hash").is_err());
        assert!(parse_stub_spec("0x10:1:explode").is_err());
        assert!(parse_stub_spec("0x10:1").is_err());
    }

    #[test]
    fn infers_domain_from_first_global_skipping_leading_static_helper() {
        let src = r#"
            static uint32_t helper(uint8_t a) { return a + 1u; }
            uint64_t target(uint32_t x, int64_t y) { return helper((uint8_t)x) + (uint64_t)y; }
        "#;
        let dom = infer_domain_from_c(src).unwrap();
        assert_eq!(dom.len(), 2);
        assert_eq!(dom[0].param_type, U32);
        assert_eq!(dom[1].param_type, I64);

        let static_only = "static int only_static(uint16_t z) { return z; }";
        let dom_static = infer_domain_from_c(static_only).unwrap();
        assert_eq!(dom_static.len(), 1);
        assert_eq!(dom_static[0].param_type, U16);
    }

    #[test]
    fn resolves_local_typedef_aliases_in_parameter_types() {
        let src = r#"
            typedef unsigned char u8;
            typedef unsigned int u32;
            typedef unsigned long long u64;
            typedef u64 word_t;
            typedef const u8 *cbytes_t;
            typedef struct { int x; } pair_t;
            u64 target(word_t a, u32 b, cbytes_t p, u8 *out) {
                out[0] = p[0];
                return a + b;
            }
        "#;
        let dom = infer_domain_from_c(src).unwrap();
        assert_eq!(dom.len(), 4);
        assert_eq!(dom[0].param_type, U64);
        assert_eq!(dom[1].param_type, U32);
        assert_eq!(dom[2].param_type, PtrConstBuf);
        assert_eq!(dom[3].param_type, PtrMutBuf);

        // Struct typedefs still require explicit `--domain`.
        let bad = "typedef struct { int x; } pair_t; int f(pair_t p) { return p.x; }";
        assert!(infer_domain_from_c(bad).is_err());

        // Parameter named after a typedef still infers its declared type, and
        // conflicting typedefs (e.g. from `#if`/`#else`) fail closed.
        let shadowed = "typedef unsigned char u8; int f(int u8) { return u8; }";
        assert_eq!(infer_domain_from_c(shadowed).unwrap()[0].param_type, I32);
        let conflict = "#if 1\ntypedef uint64_t w;\n#else\ntypedef uint32_t w;\n#endif\nw f(w x) { return x; }";
        assert!(infer_domain_from_c(conflict).is_err());
    }
}
