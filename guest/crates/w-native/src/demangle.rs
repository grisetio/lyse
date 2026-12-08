#![forbid(unsafe_code)]

//! Display- and allowlist-only symbol demanglers behind a trait (`INV-RED-2/3`).
//!
//! Demangled strings are NEVER transmitted across the worker boundary. They are
//! used only internally inside `w-native` to match `lyse_proto::token::SAFE_TOKENS`
//! and identify known non-returning library calls for `lyse-disasm`. Everything
//! else falls back unconditionally to canonical `sym@...#...` handles.

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::token::lookup_safe_token;

/// Trait for symbol demanglers used strictly for internal allowlist and ABI matching.
pub trait Demangler: Send + Sync {
    /// Attempt to demangle a raw symbol name. Returns `None` if the symbol is not
    /// recognized or cannot be demangled.
    fn demangle(&self, raw: &str) -> Option<String>;
}

/// Composite demangler covering Rust (`rustc-demangle`), Itanium C++ (`cpp_demangle`),
/// and Swift (`swift-demangler`).
#[derive(Debug, Default, Clone, Copy)]
pub struct CompositeDemangler;

impl Demangler for CompositeDemangler {
    fn demangle(&self, raw: &str) -> Option<String> {
        if raw.is_empty() || raw.len() > 4096 {
            return None;
        }

        // Strip ELF symbol version suffix (`foo@GLIBC_2.2.5`) before demangling.
        let base = raw.split('@').next().unwrap_or(raw);

        // 1. Rust symbols (`_R...` v0 or `_ZN...17h...E` legacy).
        if let Ok(demangled) = rustc_demangle::try_demangle(base) {
            let rendered = format!("{demangled:#}");
            if rendered != base {
                return Some(rendered);
            }
        }
        // Mach-O prepends an extra `_` to `_ZN...` / `_R...`.
        if let Some(stripped) = base.strip_prefix('_')
            && (stripped.starts_with("_R") || stripped.starts_with("_ZN"))
            && let Ok(demangled) = rustc_demangle::try_demangle(stripped)
        {
            let rendered = format!("{demangled:#}");
            if rendered != stripped {
                return Some(rendered);
            }
        }

        // 2. Pure-Rust Swift 5 symbol decoder (`$s` / `_$s` / `$S` / `_$S` length-prefixed identifiers).
        let swift_candidate = base.strip_prefix('_').unwrap_or(base);
        if let Some(rest) = swift_candidate
            .strip_prefix("$s")
            .or_else(|| swift_candidate.strip_prefix("$S"))
            && let Some(decoded) = demangle_swift5_path(rest)
        {
            return Some(decoded);
        }

        // 3. Itanium C++ symbols (`_Z...` or Mach-O `__Z...`).
        let cpp_candidate = if base.starts_with("__Z") {
            &base[1..]
        } else {
            base
        };
        if cpp_candidate.starts_with("_Z")
            && let Ok(sym) = cpp_demangle::Symbol::new(cpp_candidate)
            && let Ok(rendered) = sym.demangle()
            && rendered != cpp_candidate
        {
            return Some(rendered);
        }

        None
    }
}

/// Pure-Rust minimal Swift 5 mangled path decoder for leading length-prefixed
/// module/type/function identifiers (e.g. `$s4main5hello...` -> `main.hello`).
/// Used strictly for internal allowlist/no-return matching.
fn demangle_swift5_path(mut rest: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    while !rest.is_empty() && parts.len() < 8 {
        let bytes = rest.as_bytes();
        if !bytes[0].is_ascii_digit() {
            break;
        }
        let mut len = 0usize;
        let mut digits = 0usize;
        while digits < bytes.len() && bytes[digits].is_ascii_digit() && digits < 4 {
            len = len
                .saturating_mul(10)
                .saturating_add((bytes[digits] - b'0') as usize);
            digits += 1;
        }
        if len == 0 || digits + len > rest.len() {
            break;
        }
        let ident = &rest[digits..digits + len];
        if !ident.is_ascii() {
            break;
        }
        parts.push(ident);
        rest = &rest[digits + len..];
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("."))
    }
}

/// Construct a canonical `sym@...#...` handle for raw symbol bytes (INV-RED-2/3).
pub fn canonical_sym_handle(loc: HandleLoc, raw_bytes: &[u8]) -> Handle {
    Handle::from_raw_bytes(HandleKind::Sym, loc, raw_bytes)
}

/// Strip platform ABI prefixes/suffixes (Mach-O leading `_`, ELF `@VER`, PE `__imp_`,
/// Darwin `$UNIX2003` / `$INODE64` suffixes) for internal allowlist matching.
pub(crate) fn strip_platform_decorations(raw: &str) -> &str {
    // Strip ELF version suffix (`malloc@GLIBC_2.2.5`, `malloc@@GLIBC_2.2.5`).
    let s = raw.split('@').next().unwrap_or(raw);
    // Strip Darwin symbol variant suffix (`_open$NOCANCEL`, `_stat$INODE64`).
    let s = s.split('$').next().unwrap_or(s);
    // Strip PE import prefix.
    s.strip_prefix("__imp_")
        .or_else(|| s.strip_prefix("_imp_"))
        .unwrap_or(s)
}

/// Strip glibc source-compatibility and fortify wrappers to the function they wrap:
/// `__isoc99_sscanf` / `__isoc23_strtol` -> `sscanf` / `strtol`, and
/// `__memcpy_chk` / `__longjmp_chk` -> `memcpy` / `longjmp`.
///
/// Returns `None` when `name` is not such a wrapper.
pub(crate) fn strip_libc_wrapper(name: &str) -> Option<&str> {
    if let Some(base) = name
        .strip_prefix("__isoc99_")
        .or_else(|| name.strip_prefix("__isoc23_"))
    {
        return (!base.is_empty()).then_some(base);
    }
    let base = name.strip_prefix("__")?.strip_suffix("_chk")?;
    (!base.is_empty() && !base.starts_with('_')).then_some(base)
}

/// Candidate allowlist spellings of a raw symbol, most exact first: the decorated-stripped
/// name, without its Mach-O leading `_`, then the same two with glibc wrappers removed.
///
/// Exact spellings win so allowlisted wrappers such as `__memcpy_chk` keep their own token
/// (their argument lists differ from the wrapped function).
fn allowlist_candidates(raw: &str) -> impl Iterator<Item = &str> {
    let cleaned = strip_platform_decorations(raw);
    let unprefixed = cleaned.strip_prefix('_');
    [
        Some(cleaned),
        unprefixed,
        strip_libc_wrapper(cleaned),
        unprefixed.and_then(strip_libc_wrapper),
    ]
    .into_iter()
    .flatten()
}

/// Match a raw symbol name (or its demangled form) against `lyse_proto::token::SAFE_TOKENS`.
///
/// Always returns an index into the host-owned allowlist or `None`; raw symbol bytes
/// are never returned (INV-RED-3).
pub fn match_safe_token(raw: &str, demangler: &dyn Demangler) -> Option<u16> {
    if raw.is_empty() {
        return None;
    }

    // Exact match first (handles `_exit`, `_start`, `_Unwind_Resume`, `__stack_chk_fail`, etc.),
    // then Mach-O C symbols without their leading underscore (`_malloc` -> `malloc`,
    // `___stack_chk_fail` -> `__stack_chk_fail`, `__exit` -> `_exit`), then glibc
    // fortify / ISO C wrappers (`__read_chk` -> `read`, `__isoc99_sscanf` -> `sscanf`).
    if let Some(idx) = allowlist_candidates(raw).find_map(lookup_safe_token) {
        return Some(idx);
    }

    // Try demangled form (for example Rust/C++ symbols whose leaf matches an allowlisted entry).
    if let Some(demangled) = demangler.demangle(raw) {
        if let Some(idx) = lookup_safe_token(&demangled) {
            return Some(idx);
        }
        let no_params = demangled.split('(').next().unwrap_or(&demangled).trim();
        if let Some(idx) = lookup_safe_token(no_params) {
            return Some(idx);
        }
        if let Some(leaf) = no_params.rsplit("::").next()
            && let Some(idx) = lookup_safe_token(leaf)
        {
            return Some(idx);
        }
    }

    None
}

/// Known non-returning C/POSIX/runtime/Win32 functions used as `noreturn` hints
/// for `lyse-disasm` (A4 integration note).
const KNOWN_NORETURN: &[&str] = &[
    "exit",
    "_exit",
    "_Exit",
    "quick_exit",
    "abort",
    "__stack_chk_fail",
    "__chk_fail",
    "_Unwind_Resume",
    "__assert_fail",
    "__assert_rtn",
    "__cxa_throw",
    "__cxa_rethrow",
    "__cxa_pure_virtual",
    "err",
    "errx",
    "verr",
    "verrx",
    "longjmp",
    "siglongjmp",
    "_longjmp",
    "pthread_exit",
    "ExitProcess",
    "FatalExit",
    "__fastfail",
    "_CxxThrowException",
];

/// Return `true` when `raw` (or its demangled form) names a known non-returning function.
pub fn is_known_noreturn(raw: &str, demangler: &dyn Demangler) -> bool {
    if raw.is_empty() {
        return false;
    }
    if allowlist_candidates(raw).any(|name| KNOWN_NORETURN.contains(&name)) {
        return true;
    }
    if let Some(demangled) = demangler.demangle(raw) {
        let head = demangled.split('(').next().unwrap_or(&demangled).trim();
        if matches!(
            head,
            "std::terminate"
                | "std::abort"
                | "core::panicking::panic"
                | "core::panicking::panic_fmt"
                | "std::process::abort"
                | "std::process::exit"
        ) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use lyse_proto::token::safe_token_name;

    #[test]
    fn matches_platform_decorated_safe_tokens() {
        let d = CompositeDemangler;
        assert_eq!(
            match_safe_token("_malloc", &d).and_then(safe_token_name),
            Some("malloc")
        );
        assert_eq!(
            match_safe_token("printf@GLIBC_2.2.5", &d).and_then(safe_token_name),
            Some("printf")
        );
        assert_eq!(
            match_safe_token("___stack_chk_fail", &d).and_then(safe_token_name),
            Some("__stack_chk_fail")
        );
        assert_eq!(
            match_safe_token("__imp_exit", &d).and_then(safe_token_name),
            Some("exit")
        );
        assert_eq!(
            match_safe_token("_open$NOCANCEL", &d).and_then(safe_token_name),
            Some("open")
        );
        assert_eq!(match_safe_token("_my_secret_canary_fn", &d), None);
    }

    #[test]
    fn matches_glibc_fortify_and_isoc_wrappers() {
        let d = CompositeDemangler;
        let name = |raw: &str| match_safe_token(raw, &d).and_then(safe_token_name);
        // Allowlisted wrappers keep their own exact token.
        assert_eq!(name("__snprintf_chk"), Some("__snprintf_chk"));
        assert_eq!(name("__memcpy_chk@GLIBC_2.3.4"), Some("__memcpy_chk"));
        assert_eq!(name("___memcpy_chk"), Some("__memcpy_chk"));
        // Unlisted wrappers fall back to the wrapped function.
        assert_eq!(name("__read_chk"), Some("read"));
        assert_eq!(name("__strncpy_chk@GLIBC_2.3.4"), Some("strncpy"));
        assert_eq!(name("___strncpy_chk"), Some("strncpy"));
        assert_eq!(name("__isoc99_sscanf"), Some("sscanf"));
        assert_eq!(name("__isoc99_sscanf@GLIBC_2.7"), Some("sscanf"));
        assert_eq!(name("__isoc23_sscanf"), Some("sscanf"));
        // Non-wrappers are untouched.
        assert_eq!(name("__stack_chk_fail"), Some("__stack_chk_fail"));
        assert_eq!(strip_libc_wrapper("__chk"), None);
        assert_eq!(strip_libc_wrapper("___chk"), None);
        assert_eq!(strip_libc_wrapper("__isoc99_"), None);
        assert_eq!(name("__my_secret_chk"), None);
        assert!(is_known_noreturn("__longjmp_chk", &d));
        assert!(is_known_noreturn("__longjmp_chk@GLIBC_2.11", &d));
    }

    #[test]
    fn demangles_rust_cpp_and_swift() {
        let d = CompositeDemangler;
        assert!(
            d.demangle("_ZN4core3fmt5write17h1234567890abcdefE")
                .is_some()
        );
        assert_eq!(
            d.demangle("_ZSt9terminatev").as_deref(),
            Some("std::terminate()")
        );
        assert!(is_known_noreturn("_ZSt9terminatev", &d));
        assert!(is_known_noreturn("___stack_chk_fail", &d));
        assert!(is_known_noreturn("_abort", &d));
        assert!(!is_known_noreturn("_my_normal_func", &d));
        assert!(d.demangle("$s4main5helloSSyYaKF").is_some());
    }
}
