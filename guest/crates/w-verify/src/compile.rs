#![forbid(unsafe_code)]

//! Candidate C compilation via `clang` and clean-room `.o` object extraction/relocation
//! for both `bytes` mode (§7.4) and `equiv` mode (INV-2B-5, INV-2B-6).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use lyse_disasm::{AnalysisInput, Isa, Seed, SeedKind};
use lyse_proto::attest::TargetArchAbi;
use lyse_proto::claim::StubEntry;
use object::macho;
use object::{
    Architecture, BinaryFormat, File, Object, ObjectSection, ObjectSymbol, RelocationFlags,
    RelocationTarget, SectionFlags, SectionIndex, SectionKind, SymbolKind,
};

use crate::abi::{CANDIDATE_CODE_BASE, STUB_TRAMPOLINE_BASE};
use crate::ipc::MappedSegment;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);
static RESOURCE_INCLUDE_CACHE: OnceLock<Mutex<HashMap<PathBuf, PathBuf>>> = OnceLock::new();

#[derive(Debug, Clone)]
pub enum CompileError {
    ClangNotFound(String),
    DisallowedSource(String),
    CompileFailed(String),
    ObjectParseFailed(String),
    NoFunctionFound,
    UnsupportedRelocation(String),
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ClangNotFound(s) => write!(f, "clang not found: {s}"),
            Self::DisallowedSource(s) => write!(f, "disallowed candidate C source: {s}"),
            Self::CompileFailed(s) => write!(f, "clang compilation failed: {s}"),
            Self::ObjectParseFailed(s) => write!(f, "failed to parse candidate .o: {s}"),
            Self::NoFunctionFound => f.write_str("no compiled function found in candidate object"),
            Self::UnsupportedRelocation(s) => write!(f, "unsupported relocation: {s}"),
        }
    }
}

impl std::error::Error for CompileError {}

/// Extracted candidate function bytes and relocation ranges for `check --mode bytes` (§7.4).
#[derive(Debug, Clone)]
pub struct CompiledFunctionBytes {
    pub bytes: Vec<u8>,
    /// Relocation byte ranges `(offset_from_fn_start, byte_len)` within `bytes`.
    pub reloc_ranges: Vec<(usize, usize)>,
}

/// Relocated candidate `.o` image ready to map into `candidate-emu` (INV-2B-6).
#[derive(Debug, Clone)]
pub struct RelocatedCandidate {
    pub entry_va: u64,
    pub segments: Vec<MappedSegment>,
}

/// Discover an unwrapped `clang` executable suitable for freestanding cross-target `-c` builds.
///
/// Order: `explicit` (`--clang`), then `$LYSE_CLANG`, then the first `clang` on `$PATH`.
/// Whichever is chosen, a Nix `cc-wrapper` shell script is replaced by the real `clang` it
/// execs, so cross-target `--target=...` builds get no host-target wrapper flags
/// (`-mmacos-version-min`, `-fPIC` on MSVC, the host libc include path).
pub fn resolve_clang_path(explicit: Option<&Path>) -> PathBuf {
    resolve_tool_path(
        explicit,
        std::env::var_os("LYSE_CLANG").as_deref(),
        std::env::var_os("PATH").as_deref(),
        "clang",
    )
}

/// Discover the `ld.lld` executable to link with.
///
/// Order: `explicit` (`--lld`), then `$LYSE_LLD`, then `$LYSE_VERIFY_LLD`, then the first
/// `ld.lld` on `$PATH`. A Nix wrapper script is replaced by the real `ld.lld` it execs.
pub fn resolve_lld_path(explicit: Option<&Path>) -> PathBuf {
    let env = [
        std::env::var_os("LYSE_LLD"),
        std::env::var_os("LYSE_VERIFY_LLD"),
    ]
    .into_iter()
    .flatten()
    .find(|v| !v.is_empty());
    resolve_tool_path(
        explicit,
        env.as_deref(),
        std::env::var_os("PATH").as_deref(),
        "ld.lld",
    )
}

/// Pick `tool` from `explicit`, then `env`, then the first `tool` in the `path_var` directories,
/// then the bare name; then unwrap a Nix wrapper script around it.
pub fn resolve_tool_path(
    explicit: Option<&Path>,
    env: Option<&std::ffi::OsStr>,
    path_var: Option<&std::ffi::OsStr>,
    tool: &str,
) -> PathBuf {
    let chosen = explicit
        .map(Path::to_path_buf)
        .or_else(|| env.filter(|v| !v.is_empty()).map(PathBuf::from))
        .or_else(|| {
            std::env::split_paths(path_var?)
                .map(|dir| dir.join(tool))
                .find(|c| c.is_file())
        })
        .unwrap_or_else(|| PathBuf::from(tool));
    extract_unwrapped_nix_tool(&chosen, tool).unwrap_or(chosen)
}

/// If `wrapper` is a shell script that names an existing `/nix/store/.../bin/<tool>`, that path.
fn extract_unwrapped_nix_tool(wrapper: &Path, tool: &str) -> Option<PathBuf> {
    let bytes = std::fs::read(wrapper).ok()?;
    // ELF / Mach-O binary: not a shell wrapper.
    if bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
    {
        return None;
    }
    let text = std::str::from_utf8(&bytes).ok()?;
    let suffix = format!("/bin/{tool}");
    text.split_whitespace()
        .map(|token| token.trim_matches(|c| c == '"' || c == '\'' || c == ';'))
        .find(|t| {
            t.starts_with("/nix/store/")
                && t.ends_with(&suffix)
                && Path::new(t) != wrapper
                && Path::new(t).is_file()
        })
        .map(PathBuf::from)
}

fn clear_ambient_compiler_env(cmd: &mut Command) {
    cmd.env_remove("NIX_CFLAGS_COMPILE")
        .env_remove("NIX_LDFLAGS")
        .env_remove("NIX_CC_WRAPPER_TARGET_HOST_arm64_apple_darwin")
        .env_remove("CPATH")
        .env_remove("C_INCLUDE_PATH")
        .env_remove("CPLUS_INCLUDE_PATH")
        .env_remove("OBJC_INCLUDE_PATH");
}

fn resolve_clang_resource_include_dir(clang: &Path) -> Result<PathBuf, CompileError> {
    let cache = RESOURCE_INCLUDE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(cached) = guard.get(clang)
    {
        return Ok(cached.clone());
    }

    let mut cmd = Command::new(clang);
    clear_ambient_compiler_env(&mut cmd);
    cmd.arg("-print-resource-dir");

    let output = cmd
        .output()
        .map_err(|e| CompileError::ClangNotFound(format!("{}: {e}", clang.display())))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CompileError::CompileFailed(format!(
            "clang -print-resource-dir failed: {stderr}"
        )));
    }
    let dir_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if dir_str.is_empty() {
        return Err(CompileError::CompileFailed(
            "clang -print-resource-dir returned empty output".into(),
        ));
    }
    let include_dir = PathBuf::from(dir_str).join("include");
    if !include_dir.is_dir() {
        return Err(CompileError::CompileFailed(format!(
            "clang freestanding include dir missing: {}",
            include_dir.display()
        )));
    }

    if let Ok(mut guard) = cache.lock() {
        guard.insert(clang.to_path_buf(), include_dir.clone());
    }
    Ok(include_dir)
}

/// Apply C translation phase 2 backslash-newline splicing so tokens or
/// preprocessor directives cannot be split across physical lines.
fn splice_line_continuations(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut seg_start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if bytes.get(i + 1) == Some(&b'\n') {
                out.push_str(&source[seg_start..i]);
                i += 2;
                seg_start = i;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                out.push_str(&source[seg_start..i]);
                i += 3;
                seg_start = i;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&source[seg_start..]);
    out
}

fn is_disallowed_ident(ident: &str) -> bool {
    matches!(
        ident,
        "asm"
            | "__asm"
            | "__asm__"
            | "naked"
            | "__naked__"
            | "_Pragma"
            | "__has_include"
            | "__has_include_next"
            | "__has_embed"
    )
}

/// Encoding prefixes allowed directly before a string or character literal.
const CANDIDATE_LITERAL_PREFIXES: [&str; 4] = ["L", "u", "U", "u8"];

fn is_allowed_freestanding_include(target: &str) -> bool {
    matches!(
        target,
        "<stdint.h>" | "<stddef.h>" | "<stdbool.h>" | "<limits.h>"
    )
}

fn skip_quoted_literal(src: &str, i: &mut usize) -> Result<(), CompileError> {
    let bytes = src.as_bytes();
    let quote = bytes[*i];
    *i += 1;
    while *i < bytes.len() {
        let b = bytes[*i];
        if b == b'\n' {
            return Err(CompileError::DisallowedSource(
                "unterminated string or character literal".into(),
            ));
        }
        if b == b'\\' {
            *i += 1;
            let Some(ch) = src[*i..].chars().next() else {
                return Err(CompileError::DisallowedSource(
                    "unterminated escape sequence in literal".into(),
                ));
            };
            *i += ch.len_utf8();
            continue;
        }
        if b == quote {
            *i += 1;
            return Ok(());
        }
        *i += 1;
    }
    Err(CompileError::DisallowedSource(
        "unterminated string or character literal".into(),
    ))
}

fn skip_block_comment(bytes: &[u8], i: &mut usize) -> Result<(), CompileError> {
    *i += 2; // consume `/*`
    while *i + 1 < bytes.len() {
        if bytes[*i] == b'*' && bytes[*i + 1] == b'/' {
            *i += 2;
            return Ok(());
        }
        *i += 1;
    }
    Err(CompileError::DisallowedSource(
        "unterminated block comment".into(),
    ))
}

fn check_single_code_token(src: &str, i: &mut usize) -> Result<(), CompileError> {
    let bytes = src.as_bytes();
    let b = bytes[*i];
    if b == b'"' || b == b'\'' {
        return skip_quoted_literal(src, i);
    }
    if b.is_ascii_alphabetic() || b == b'_' {
        let start = *i;
        *i += 1;
        while *i < bytes.len() && (bytes[*i].is_ascii_alphanumeric() || bytes[*i] == b'_') {
            *i += 1;
        }
        let ident = &src[start..*i];
        if is_disallowed_ident(ident) {
            return Err(CompileError::DisallowedSource(format!(
                "disallowed identifier `{ident}`"
            )));
        }
        // Mirrors `lyse-proto` `scan_impl_source`: Clang accepts raw strings (`R"(...)"`)
        // in GNU modes, which this scanner cannot lex, so only the standard C
        // encoding prefixes may touch a quote.
        if matches!(bytes.get(*i), Some(b'"' | b'\''))
            && !CANDIDATE_LITERAL_PREFIXES.contains(&ident)
        {
            return Err(CompileError::DisallowedSource(format!(
                "identifier-prefixed literal `{ident}` is disallowed"
            )));
        }
        return Ok(());
    }
    if b.is_ascii_digit() || (b == b'.' && bytes.get(*i + 1).is_some_and(u8::is_ascii_digit)) {
        // pp-number: digits, identifier characters, `.`, and signed exponents.
        *i += 1;
        while *i < bytes.len() {
            let d = bytes[*i];
            if matches!(d, b'e' | b'E' | b'p' | b'P')
                && matches!(bytes.get(*i + 1), Some(b'+' | b'-'))
            {
                *i += 2;
            } else if d.is_ascii_alphanumeric() || matches!(d, b'_' | b'$' | b'.') || d >= 0x80 {
                *i += 1;
            } else {
                break;
            }
        }
        // C23 digit separators make `'` ambiguous between a number and a char literal.
        if bytes.get(*i) == Some(&b'\'') {
            return Err(CompileError::DisallowedSource(
                "digit separators in numeric literals are disallowed".into(),
            ));
        }
        return Ok(());
    }
    if (b == b'#' && bytes.get(*i + 1) == Some(&b'#')) || bytes[*i..].starts_with(b"%:%:") {
        return Err(CompileError::DisallowedSource(
            "preprocessor token pasting is disallowed".into(),
        ));
    }
    if bytes[*i..].starts_with(b"??=") || bytes[*i..].starts_with(b"??/") {
        return Err(CompileError::DisallowedSource(
            "trigraphs are disallowed".into(),
        ));
    }
    if b == b'\\' {
        return Err(CompileError::DisallowedSource(
            "backslash outside string or character literal is disallowed".into(),
        ));
    }
    *i += 1;
    Ok(())
}

fn validate_code_fragment(fragment: &str) -> Result<(), CompileError> {
    let bytes = fragment.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c) {
            i += 1;
            continue;
        }
        check_single_code_token(fragment, &mut i)?;
    }
    Ok(())
}

/// Extract the remainder of a preprocessor directive line (after `#` or `%:`),
/// replacing comments with single spaces while leaving string/char literals intact.
fn extract_directive_line(src: &str, i: &mut usize) -> Result<String, CompileError> {
    let bytes = src.as_bytes();
    let mut out = String::new();
    let mut seg_start = *i;
    while *i < bytes.len() {
        let b = bytes[*i];
        if b == b'\n' {
            out.push_str(&src[seg_start..*i]);
            return Ok(out);
        }
        if b == b'"' || b == b'\'' {
            skip_quoted_literal(src, i)?;
            continue;
        }
        if b == b'/' && bytes.get(*i + 1) == Some(&b'/') {
            out.push_str(&src[seg_start..*i]);
            out.push(' ');
            *i += 2;
            while *i < bytes.len() && bytes[*i] != b'\n' {
                *i += 1;
            }
            return Ok(out);
        }
        if b == b'/' && bytes.get(*i + 1) == Some(&b'*') {
            out.push_str(&src[seg_start..*i]);
            out.push(' ');
            skip_block_comment(bytes, i)?;
            seg_start = *i;
            continue;
        }
        *i += 1;
    }
    out.push_str(&src[seg_start..*i]);
    Ok(out)
}

fn validate_directive_line(dir_line: &str) -> Result<(), CompileError> {
    let trimmed = dir_line.trim();
    if trimmed.is_empty() {
        // Null directive (`#`).
        return Ok(());
    }
    let bytes = trimmed.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return Err(CompileError::DisallowedSource(format!(
            "malformed preprocessor directive: #{trimmed}"
        )));
    }
    let mut name_end = 1;
    while name_end < bytes.len()
        && (bytes[name_end].is_ascii_alphanumeric() || bytes[name_end] == b'_')
    {
        name_end += 1;
    }
    let name = &trimmed[..name_end];
    let rest = trimmed[name_end..].trim();

    match name {
        "include" => {
            if !is_allowed_freestanding_include(rest) {
                return Err(CompileError::DisallowedSource(format!(
                    "disallowed #include target `{rest}`"
                )));
            }
            Ok(())
        }
        "define" | "undef" | "if" | "ifdef" | "ifndef" | "elif" | "elifdef" | "elifndef"
        | "else" | "endif" => validate_code_fragment(rest),
        other => Err(CompileError::DisallowedSource(format!(
            "disallowed preprocessor directive #{other}"
        ))),
    }
}

/// Independent Zone 2B defense-in-depth source check enforced before invoking `clang`
/// (A3 threat model: never rely solely on Zone 1B / `lyse-proto` validation).
///
/// Rejects inline assembly (`asm`/`__asm`/`__asm__`), `naked`/`__naked__`,
/// `#embed`, `#include_next`, `#pragma`/`_Pragma`, `__has_include`/`__has_embed`,
/// token pasting (`##`/`%:%:`), trigraphs, universal character escapes, and any
/// `#include` outside `<stdint.h>`, `<stddef.h>`, `<stdbool.h>`, `<limits.h>`.
pub fn validate_candidate_source(source: &str) -> Result<(), CompileError> {
    if source.is_empty() || source.as_bytes().contains(&0) {
        return Err(CompileError::DisallowedSource(
            "candidate source must be non-empty and contain no NUL bytes".into(),
        ));
    }

    let spliced = splice_line_continuations(source);
    let bytes = spliced.as_bytes();
    let mut i = 0;
    let mut at_line_start = true;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            at_line_start = true;
            i += 1;
            continue;
        }
        if matches!(b, b' ' | b'\t' | b'\r' | 0x0b | 0x0c) {
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            skip_block_comment(bytes, &mut i)?;
            continue;
        }
        if at_line_start && (b == b'#' || (b == b'%' && bytes.get(i + 1) == Some(&b':'))) {
            i += if b == b'#' { 1 } else { 2 };
            let dir_line = extract_directive_line(&spliced, &mut i)?;
            validate_directive_line(&dir_line)?;
            continue;
        }
        at_line_start = false;
        check_single_code_token(&spliced, &mut i)?;
    }

    Ok(())
}

/// Prepended to every candidate before it is compiled, so a claim may use the
/// fixed-width and boolean types and the integer limits (`uint64_t`, `size_t`,
/// `bool`, `INT_MAX`) without spelling the includes itself.
pub const CANDIDATE_PREAMBLE: &str = "#include <stdint.h>\n\
                                      #include <stddef.h>\n\
                                      #include <stdbool.h>\n\
                                      #include <limits.h>\n";

/// Compile candidate C source into a freestanding object file `.o` for the exact
/// target triple and data model (INV-2B-5, §7.4).
///
/// [`validate_candidate_source`] checks `source` as given; [`CANDIDATE_PREAMBLE`]
/// is prepended only to the text handed to clang.
pub fn compile_candidate_object(
    source: &str,
    arch_abi: TargetArchAbi,
    clang_path: Option<&Path>,
    scratch_dir: Option<&Path>,
) -> Result<Vec<u8>, CompileError> {
    validate_candidate_source(source)?;

    let clang = resolve_clang_path(clang_path);
    let resource_include_dir = resolve_clang_resource_include_dir(&clang)?;
    let base_dir = scratch_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(std::env::temp_dir);
    let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let src_path = base_dir.join(format!("lyse-cand-{pid}-{id}.c"));
    let obj_path = base_dir.join(format!("lyse-cand-{pid}-{id}.o"));

    // Validation above saw only the caller's text; the preamble is fixed and uses only
    // allowlisted freestanding headers (all include-guarded, so a candidate that also
    // includes them still compiles).
    let mut text = String::with_capacity(CANDIDATE_PREAMBLE.len() + source.len());
    text.push_str(CANDIDATE_PREAMBLE);
    text.push_str(source);
    std::fs::write(&src_path, text.as_bytes())
        .map_err(|e| CompileError::CompileFailed(format!("failed to write temp source: {e}")))?;

    let mut cmd = Command::new(&clang);
    clear_ambient_compiler_env(&mut cmd);
    cmd.arg(format!("--target={}", arch_abi.triple.as_str()))
        // Pin the dialect both source scanners assume (no C23 digit separators, no
        // GNU raw strings) instead of inheriting Clang's default `gnu17`/`gnu23`.
        .arg("-std=c17")
        .arg("-ffreestanding")
        .arg("-nostdinc")
        .arg("-isystem")
        .arg(&resource_include_dir)
        .arg("-fno-gnu-inline-asm")
        .arg("-fno-ms-extensions")
        .arg("-fno-stack-protector")
        .arg("-fno-asynchronous-unwind-tables")
        .arg("-fno-exceptions")
        .arg("-O2")
        .arg("-c")
        .arg(&src_path)
        .arg("-o")
        .arg(&obj_path);

    let output = cmd.output();
    let _ = std::fs::remove_file(&src_path);

    let output = match output {
        Ok(o) => o,
        Err(e) => {
            let _ = std::fs::remove_file(&obj_path);
            return Err(CompileError::ClangNotFound(format!(
                "{}: {e}",
                clang.display()
            )));
        }
    };

    if !output.status.success() {
        let _ = std::fs::remove_file(&obj_path);
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CompileError::CompileFailed(stderr.into_owned()));
    }

    let obj_bytes = std::fs::read(&obj_path)
        .map_err(|e| CompileError::CompileFailed(format!("failed to read object output: {e}")));
    let _ = std::fs::remove_file(&obj_path);
    obj_bytes
}

/// Extract the primary compiled function's bytes and relocation ranges from a `.o`
/// object for `check --mode bytes` (§7.4).
pub fn extract_candidate_function_bytes(
    obj_bytes: &[u8],
    isa: Isa,
) -> Result<CompiledFunctionBytes, CompileError> {
    let file =
        File::parse(obj_bytes).map_err(|e| CompileError::ObjectParseFailed(e.to_string()))?;

    // Find the first defined text function symbol (preferring global symbols).
    let mut best_sym: Option<(SectionIndex, u64, u64, bool)> = None;
    for sym in file.symbols() {
        if !sym.is_definition() {
            continue;
        }
        let Some(sec_idx) = sym.section_index() else {
            continue;
        };
        let Ok(sec) = file.section_by_index(sec_idx) else {
            continue;
        };
        if sec.kind() != SectionKind::Text {
            continue;
        }
        if sym.kind() != SymbolKind::Text && sym.kind() != SymbolKind::Unknown {
            continue;
        }
        if sym.name().map(|n| n.is_empty()).unwrap_or(true) {
            continue;
        }
        let is_global = sym.is_global();
        let entry = (sec_idx, sym.address(), sym.size(), is_global);
        match best_sym {
            None => best_sym = Some(entry),
            Some((_, _, _, prev_global)) if !prev_global && is_global => best_sym = Some(entry),
            _ => {}
        }
    }

    let (sec_idx, sym_addr, sym_size) = if let Some((idx, addr, sz, _)) = best_sym {
        (idx, addr, sz)
    } else {
        let text_sec = file
            .sections()
            .find(|s| s.kind() == SectionKind::Text && s.size() > 0)
            .ok_or(CompileError::NoFunctionFound)?;
        (text_sec.index(), text_sec.address(), text_sec.size())
    };

    let sec = file
        .section_by_index(sec_idx)
        .map_err(|e| CompileError::ObjectParseFailed(e.to_string()))?;
    let sec_data = sec
        .data()
        .map_err(|e| CompileError::ObjectParseFailed(e.to_string()))?;
    let func_off = sym_addr.saturating_sub(sec.address()) as usize;
    if func_off >= sec_data.len() {
        return Err(CompileError::NoFunctionFound);
    }

    let func_len = if sym_size > 0 && func_off + (sym_size as usize) <= sec_data.len() {
        sym_size as usize
    } else {
        // Mach-O `.o` symbols report size 0; determine exact function span via `lyse-disasm`
        // so trailing section alignment padding is not included.
        let base_va = 0x10_0000u64;
        let mut input = AnalysisInput::new(isa, base_va, sec_data);
        input.seeds.push(Seed {
            va: base_va + func_off as u64,
            kind: SeedKind::Symbol,
        });
        let analysis = lyse_disasm::analyze(&input);
        if let Some(func) = analysis.function(base_va + func_off as u64) {
            let (lo, hi) = func.span();
            (hi.saturating_sub(lo) as usize).min(sec_data.len() - func_off)
        } else {
            sec_data.len() - func_off
        }
    };

    let func_bytes = sec_data[func_off..func_off + func_len].to_vec();
    let mut reloc_ranges = Vec::new();
    for (rel_off, reloc) in sec.relocations() {
        let off_usize = rel_off as usize;
        if off_usize >= func_off && off_usize < func_off + func_len {
            let rel_in_fn = off_usize - func_off;
            let byte_len = ((reloc.size() as usize) / 8).clamp(1, 16);
            reloc_ranges.push((rel_in_fn, byte_len));
        }
    }

    Ok(CompiledFunctionBytes {
        bytes: func_bytes,
        reloc_ranges,
    })
}

fn align_up_64k(v: u64) -> u64 {
    (v + 0xffff) & !0xffff
}

fn page_range(va: u64, size: u64) -> (u64, u64) {
    let lo = va & !0xfff;
    let hi = (va.saturating_add(size).saturating_add(0xfff)) & !0xfff;
    (lo, hi)
}

/// Choose a candidate code base VA disjoint from all existing data segments.
fn pick_candidate_base(existing_data: &[MappedSegment]) -> u64 {
    let mut base = CANDIDATE_CODE_BASE;
    let window = 0x0100_0000u64; // 16 MiB window
    while existing_data.iter().any(|s| {
        let (a0, a1) = page_range(s.va, s.mem_size);
        a0 < base + window && base < a1
    }) {
        base = base.wrapping_add(window);
    }
    base
}

fn is_candidate_alloc_section(sec: &object::Section<'_, '_>) -> bool {
    match sec.kind() {
        SectionKind::Text
        | SectionKind::Data
        | SectionKind::ReadOnlyData
        | SectionKind::ReadOnlyDataWithRel
        | SectionKind::ReadOnlyString
        | SectionKind::UninitializedData => true,
        _ => match sec.flags() {
            SectionFlags::Elf { sh_flags, .. } => (sh_flags.0 & object::elf::SHF_ALLOC.0) != 0,
            SectionFlags::Coff { characteristics } => {
                (characteristics.0
                    & (object::pe::IMAGE_SCN_MEM_READ.0
                        | object::pe::IMAGE_SCN_MEM_WRITE.0
                        | object::pe::IMAGE_SCN_MEM_EXECUTE.0))
                    != 0
            }
            _ => false,
        },
    }
}

/// Relocate a compiled candidate `.o` object into a disjoint VA range for `candidate-emu`,
/// resolving local section references and binding external stub symbols to their
/// deterministic trampoline VAs (`STUB_TRAMPOLINE_BASE + idx * 0x1000`).
pub fn relocate_candidate_object(
    obj_bytes: &[u8],
    existing_data: &[MappedSegment],
    stubs: &[StubEntry],
) -> Result<RelocatedCandidate, CompileError> {
    let file =
        File::parse(obj_bytes).map_err(|e| CompileError::ObjectParseFailed(e.to_string()))?;
    let base_va = pick_candidate_base(existing_data);

    let mut stub_va_by_name: HashMap<String, u64> = HashMap::new();
    for (idx, stub) in stubs.iter().enumerate() {
        let va = STUB_TRAMPOLINE_BASE + (idx as u64) * 0x1000;
        stub_va_by_name.insert(stub.candidate_name.clone(), va);
        stub_va_by_name.insert(format!("_{}", stub.candidate_name), va);
    }

    // Layout each allocatable section at 64 KiB-aligned offsets from `base_va`.
    let mut cursor = base_va;
    let mut sec_va: HashMap<SectionIndex, u64> = HashMap::new();
    let mut sec_buffers: HashMap<SectionIndex, (u64, Vec<u8>, bool, bool)> = HashMap::new();
    let mut sec_order: Vec<SectionIndex> = Vec::new();

    for sec in file.sections() {
        if sec.size() == 0 || !is_candidate_alloc_section(&sec) {
            continue;
        }
        let va = cursor;
        cursor = align_up_64k(cursor + sec.size().max(1));
        let mut buf = vec![0u8; sec.size() as usize];
        if let Ok(raw) = sec.data() {
            let n = raw.len().min(buf.len());
            buf[..n].copy_from_slice(&raw[..n]);
        }
        let exec = sec.kind() == SectionKind::Text
            || match sec.flags() {
                SectionFlags::Elf { sh_flags, .. } => {
                    (sh_flags.0 & object::elf::SHF_EXECINSTR.0) != 0
                }
                SectionFlags::Coff { characteristics } => {
                    (characteristics.0 & object::pe::IMAGE_SCN_MEM_EXECUTE.0) != 0
                }
                _ => false,
            };
        let write = matches!(
            sec.kind(),
            SectionKind::Data | SectionKind::UninitializedData
        ) || match sec.flags() {
            SectionFlags::Elf { sh_flags, .. } => (sh_flags.0 & object::elf::SHF_WRITE.0) != 0,
            SectionFlags::Coff { characteristics } => {
                (characteristics.0 & object::pe::IMAGE_SCN_MEM_WRITE.0) != 0
            }
            _ => false,
        };
        sec_va.insert(sec.index(), va);
        sec_buffers.insert(sec.index(), (va, buf, write, exec));
        sec_order.push(sec.index());
    }

    // Reserve a GOT page right after the sections for GOT-relative relocations.
    let got_base = cursor;
    let mut got_entries: Vec<u64> = Vec::new();
    let mut got_map: HashMap<u64, u64> = HashMap::new();
    let mut alloc_got = |target_va: u64| -> u64 {
        if let Some(&slot_va) = got_map.get(&target_va) {
            return slot_va;
        }
        let slot_va = got_base + (got_entries.len() as u64) * 8;
        got_entries.push(target_va);
        got_map.insert(target_va, slot_va);
        slot_va
    };

    // Determine entry VA: first defined global text symbol (falling back to first text section).
    let mut entry_va: Option<(u64, bool)> = None;
    for sym in file.symbols() {
        if !sym.is_definition() {
            continue;
        }
        let Some(sidx) = sym.section_index() else {
            continue;
        };
        let Some(&(sva, _, _, exec)) = sec_buffers.get(&sidx) else {
            continue;
        };
        if !exec {
            continue;
        }
        if sym.kind() != SymbolKind::Text && sym.kind() != SymbolKind::Unknown {
            continue;
        }
        if sym.name().map(|n| n.is_empty()).unwrap_or(true) {
            continue;
        }
        let orig_sec_addr = file
            .section_by_index(sidx)
            .map(|s| s.address())
            .unwrap_or(0);
        let va = sva.wrapping_add(sym.address().saturating_sub(orig_sec_addr));
        let is_global = sym.is_global();
        match entry_va {
            None => entry_va = Some((va, is_global)),
            Some((_, prev_global)) if !prev_global && is_global => entry_va = Some((va, is_global)),
            _ => {}
        }
    }
    let entry_va = entry_va
        .map(|(va, _)| va)
        .or_else(|| {
            sec_order
                .iter()
                .find_map(|idx| sec_buffers.get(idx).filter(|s| s.3).map(|s| s.0))
        })
        .ok_or(CompileError::NoFunctionFound)?;

    // Resolve relocations across all loaded sections.
    let format = file.format();
    let arch = file.architecture();
    for &sidx in &sec_order {
        let Ok(sec) = file.section_by_index(sidx) else {
            continue;
        };
        let relocs: Vec<(u64, object::Relocation)> = sec.relocations().collect();
        let Some(&(place_base, _, _, _)) = sec_buffers.get(&sidx) else {
            continue;
        };

        for (offset, reloc) in relocs {
            let place_va = place_base.wrapping_add(offset);
            let target_va = match reloc.target() {
                RelocationTarget::Symbol(sym_idx) => {
                    let sym = file
                        .symbol_by_index(sym_idx)
                        .map_err(|e| CompileError::ObjectParseFailed(e.to_string()))?;
                    if let Some(target_sec_idx) = sym.section_index() {
                        let &tbase = sec_va.get(&target_sec_idx).ok_or_else(|| {
                            CompileError::UnsupportedRelocation(format!(
                                "relocation to unmapped section {target_sec_idx:?}"
                            ))
                        })?;
                        let orig_addr = file
                            .section_by_index(target_sec_idx)
                            .map(|s| s.address())
                            .unwrap_or(0);
                        tbase.wrapping_add(sym.address().saturating_sub(orig_addr))
                    } else {
                        let name = sym.name().unwrap_or("");
                        let stripped = name.strip_prefix('_').unwrap_or(name);
                        stub_va_by_name
                            .get(name)
                            .or_else(|| stub_va_by_name.get(stripped))
                            .copied()
                            .ok_or_else(|| {
                                CompileError::UnsupportedRelocation(format!(
                                    "unresolved external symbol `{name}` (not in stub_spec)"
                                ))
                            })?
                    }
                }
                RelocationTarget::Section(target_sec_idx) => {
                    *sec_va.get(&target_sec_idx).ok_or_else(|| {
                        CompileError::UnsupportedRelocation(format!(
                            "relocation to unmapped section {target_sec_idx:?}"
                        ))
                    })?
                }
                RelocationTarget::Absolute => 0,
                _ => {
                    return Err(CompileError::UnsupportedRelocation(format!(
                        "unknown relocation target {:?}",
                        reloc.target()
                    )));
                }
            };

            let (_, buf, _, _) = sec_buffers.get_mut(&sidx).expect("section exists");
            apply_relocation(
                format,
                arch,
                buf,
                offset as usize,
                place_va,
                target_va,
                &reloc,
                &mut alloc_got,
            )?;
        }
    }

    let mut segments = Vec::with_capacity(sec_order.len() + 1);
    for sidx in sec_order {
        if let Some((va, buf, write, exec)) = sec_buffers.remove(&sidx) {
            let mem_size = buf.len() as u64;
            segments.push(MappedSegment {
                va,
                mem_size,
                data: buf,
                read: true,
                write,
                exec,
            });
        }
    }

    if !got_entries.is_empty() {
        let mut got_bytes = Vec::with_capacity(got_entries.len() * 8);
        for val in got_entries {
            got_bytes.extend_from_slice(&val.to_le_bytes());
        }
        segments.push(MappedSegment {
            va: got_base,
            mem_size: got_bytes.len() as u64,
            data: got_bytes,
            read: true,
            write: false,
            exec: false,
        });
    }

    Ok(RelocatedCandidate { entry_va, segments })
}

#[allow(clippy::too_many_arguments)]
fn apply_relocation(
    format: BinaryFormat,
    arch: Architecture,
    buf: &mut [u8],
    off: usize,
    place_va: u64,
    target_va: u64,
    reloc: &object::Relocation,
    alloc_got: &mut dyn FnMut(u64) -> u64,
) -> Result<(), CompileError> {
    let addend = reloc.addend();
    match (format, arch, reloc.flags()) {
        // ELF x86-64
        (BinaryFormat::Elf, Architecture::X86_64, RelocationFlags::Elf { r_type }) => {
            match r_type {
                object::elf::R_X86_64_NONE => Ok(()),
                object::elf::R_X86_64_64 => {
                    let val = (target_va as i64).wrapping_add(addend) as u64;
                    write_u64(buf, off, val)
                }
                object::elf::R_X86_64_32 | object::elf::R_X86_64_32S => {
                    let val = (target_va as i64).wrapping_add(addend) as u32;
                    write_u32(buf, off, val)
                }
                object::elf::R_X86_64_PC32 | object::elf::R_X86_64_PLT32 => {
                    let delta = (target_va as i64)
                        .wrapping_add(addend)
                        .wrapping_sub(place_va as i64);
                    let val = i32::try_from(delta).map_err(|_| {
                        CompileError::UnsupportedRelocation(format!(
                            "ELF x86_64 PC32/PLT32 out of range: delta={delta:#x}"
                        ))
                    })?;
                    write_u32(buf, off, val as u32)
                }
                object::elf::R_X86_64_GOTPCREL
                | object::elf::R_X86_64_GOTPCRELX
                | object::elf::R_X86_64_REX_GOTPCRELX => {
                    let got_va = alloc_got(target_va);
                    let val = (got_va as i64)
                        .wrapping_add(addend)
                        .wrapping_sub(place_va as i64) as i32;
                    write_u32(buf, off, val as u32)
                }
                other => Err(CompileError::UnsupportedRelocation(format!(
                    "ELF x86_64 r_type={other}"
                ))),
            }
        }
        // ELF AArch64
        (BinaryFormat::Elf, Architecture::Aarch64, RelocationFlags::Elf { r_type }) => {
            let sym_val = (target_va as i64).wrapping_add(addend) as u64;
            match r_type {
                object::elf::R_AARCH64_NONE => Ok(()),
                object::elf::R_AARCH64_ABS64 => write_u64(buf, off, sym_val),
                object::elf::R_AARCH64_CALL26 | object::elf::R_AARCH64_JUMP26 => {
                    patch_arm64_branch26(buf, off, place_va, sym_val)
                }
                object::elf::R_AARCH64_ADR_PREL_PG_HI21 => {
                    patch_arm64_adrp(buf, off, place_va, sym_val)
                }
                object::elf::R_AARCH64_ADD_ABS_LO12_NC => patch_arm64_add_lo12(buf, off, sym_val),
                object::elf::R_AARCH64_LDST8_ABS_LO12_NC => {
                    patch_arm64_ldst_lo12(buf, off, sym_val, 0)
                }
                object::elf::R_AARCH64_LDST16_ABS_LO12_NC => {
                    patch_arm64_ldst_lo12(buf, off, sym_val, 1)
                }
                object::elf::R_AARCH64_LDST32_ABS_LO12_NC => {
                    patch_arm64_ldst_lo12(buf, off, sym_val, 2)
                }
                object::elf::R_AARCH64_LDST64_ABS_LO12_NC => {
                    patch_arm64_ldst_lo12(buf, off, sym_val, 3)
                }
                // NEON `ldr qN, [xM, :lo12:.LCPI]` constant-pool loads in vectorized code.
                object::elf::R_AARCH64_LDST128_ABS_LO12_NC => {
                    patch_arm64_ldst_lo12(buf, off, sym_val, 4)
                }
                object::elf::R_AARCH64_PREL32 => {
                    let delta = (sym_val as i64).wrapping_sub(place_va as i64);
                    let val = i32::try_from(delta).map_err(|_| {
                        CompileError::UnsupportedRelocation(format!(
                            "ELF aarch64 PREL32 out of range: delta={delta:#x}"
                        ))
                    })?;
                    write_u32(buf, off, val as u32)
                }
                object::elf::R_AARCH64_PREL64 => {
                    write_u64(buf, off, sym_val.wrapping_sub(place_va))
                }
                object::elf::R_AARCH64_ADR_GOT_PAGE => {
                    let got_va = alloc_got(target_va);
                    patch_arm64_adrp(buf, off, place_va, got_va)
                }
                object::elf::R_AARCH64_LD64_GOT_LO12_NC => {
                    let got_va = alloc_got(target_va);
                    patch_arm64_ldst_lo12(buf, off, got_va, 3)
                }
                other => Err(CompileError::UnsupportedRelocation(format!(
                    "ELF aarch64 r_type={other}"
                ))),
            }
        }
        // Mach-O x86-64
        (
            BinaryFormat::MachO,
            Architecture::X86_64,
            RelocationFlags::MachO {
                r_type,
                r_pcrel,
                r_length,
            },
        ) => {
            let implicit = if reloc.has_implicit_addend() {
                read_implicit(buf, off, r_length)?
            } else {
                0
            };
            let full_addend = addend.wrapping_add(implicit);
            match r_type {
                macho::X86_64_RELOC_UNSIGNED => {
                    let val = (target_va as i64).wrapping_add(full_addend) as u64;
                    if r_length == 3 {
                        write_u64(buf, off, val)
                    } else {
                        write_u32(buf, off, val as u32)
                    }
                }
                macho::X86_64_RELOC_BRANCH
                | macho::X86_64_RELOC_SIGNED
                | macho::X86_64_RELOC_SIGNED_1
                | macho::X86_64_RELOC_SIGNED_2
                | macho::X86_64_RELOC_SIGNED_4 => {
                    let adjust = match r_type {
                        macho::X86_64_RELOC_SIGNED_1 => 1,
                        macho::X86_64_RELOC_SIGNED_2 => 2,
                        macho::X86_64_RELOC_SIGNED_4 => 4,
                        _ => 0,
                    };
                    let val = if r_pcrel {
                        (target_va as i64)
                            .wrapping_add(full_addend)
                            .wrapping_sub((place_va + 4 + adjust) as i64)
                    } else {
                        (target_va as i64).wrapping_add(full_addend)
                    };
                    write_u32(buf, off, val as i32 as u32)
                }
                macho::X86_64_RELOC_GOT_LOAD | macho::X86_64_RELOC_GOT => {
                    let got_va = alloc_got(target_va);
                    let val = (got_va as i64)
                        .wrapping_add(full_addend)
                        .wrapping_sub((place_va + 4) as i64) as i32;
                    write_u32(buf, off, val as u32)
                }
                other => Err(CompileError::UnsupportedRelocation(format!(
                    "Mach-O x86_64 r_type={other}"
                ))),
            }
        }
        // Mach-O ARM64
        (
            BinaryFormat::MachO,
            Architecture::Aarch64,
            RelocationFlags::MachO {
                r_type, r_length, ..
            },
        ) => {
            let sym_val = (target_va as i64).wrapping_add(addend) as u64;
            match r_type {
                macho::ARM64_RELOC_UNSIGNED => {
                    if r_length == 3 {
                        write_u64(buf, off, sym_val)
                    } else {
                        write_u32(buf, off, sym_val as u32)
                    }
                }
                macho::ARM64_RELOC_BRANCH26 => patch_arm64_branch26(buf, off, place_va, sym_val),
                macho::ARM64_RELOC_PAGE21 => patch_arm64_adrp(buf, off, place_va, sym_val),
                macho::ARM64_RELOC_PAGEOFF12 => patch_arm64_macho_pageoff12(buf, off, sym_val),
                macho::ARM64_RELOC_GOT_LOAD_PAGE21 => {
                    let got_va = alloc_got(target_va);
                    patch_arm64_adrp(buf, off, place_va, got_va)
                }
                macho::ARM64_RELOC_GOT_LOAD_PAGEOFF12 => {
                    let got_va = alloc_got(target_va);
                    patch_arm64_ldst_lo12(buf, off, got_va, 3)
                }
                macho::ARM64_RELOC_ADDEND => Ok(()),
                other => Err(CompileError::UnsupportedRelocation(format!(
                    "Mach-O arm64 r_type={other}"
                ))),
            }
        }
        // COFF / PE x86-64
        (
            BinaryFormat::Coff | BinaryFormat::Pe,
            Architecture::X86_64,
            RelocationFlags::Coff { typ },
        ) => match typ {
            object::pe::IMAGE_REL_AMD64_ABSOLUTE => Ok(()),
            object::pe::IMAGE_REL_AMD64_ADDR64 => {
                let implicit = read_u64(buf, off)?;
                let val = target_va.wrapping_add(implicit);
                write_u64(buf, off, val)
            }
            object::pe::IMAGE_REL_AMD64_ADDR32 | object::pe::IMAGE_REL_AMD64_ADDR32NB => {
                let implicit = read_u32(buf, off)? as u64;
                let val = target_va.wrapping_add(implicit) as u32;
                write_u32(buf, off, val)
            }
            object::pe::IMAGE_REL_AMD64_REL32
            | object::pe::IMAGE_REL_AMD64_REL32_1
            | object::pe::IMAGE_REL_AMD64_REL32_2
            | object::pe::IMAGE_REL_AMD64_REL32_3
            | object::pe::IMAGE_REL_AMD64_REL32_4
            | object::pe::IMAGE_REL_AMD64_REL32_5 => {
                let extra = (typ.0 - object::pe::IMAGE_REL_AMD64_REL32.0) as u64;
                let implicit = read_u32(buf, off)? as i32 as i64;
                let val = (target_va as i64)
                    .wrapping_add(implicit)
                    .wrapping_sub((place_va + 4 + extra) as i64) as i32;
                write_u32(buf, off, val as u32)
            }
            other => Err(CompileError::UnsupportedRelocation(format!(
                "COFF x86_64 typ={other}"
            ))),
        },
        _ => Err(CompileError::UnsupportedRelocation(format!(
            "relocation {:?} on {:?}/{:?}",
            reloc.flags(),
            format,
            arch
        ))),
    }
}

fn read_u32(buf: &[u8], off: usize) -> Result<u32, CompileError> {
    let s = buf
        .get(off..off + 4)
        .ok_or_else(|| CompileError::UnsupportedRelocation("relocation out of bounds".into()))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(buf: &[u8], off: usize) -> Result<u64, CompileError> {
    let s = buf
        .get(off..off + 8)
        .ok_or_else(|| CompileError::UnsupportedRelocation("relocation out of bounds".into()))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_implicit(buf: &[u8], off: usize, r_length: u8) -> Result<i64, CompileError> {
    if r_length == 3 {
        Ok(read_u64(buf, off)? as i64)
    } else {
        Ok(read_u32(buf, off)? as i32 as i64)
    }
}

fn write_u32(buf: &mut [u8], off: usize, val: u32) -> Result<(), CompileError> {
    let dst = buf
        .get_mut(off..off + 4)
        .ok_or_else(|| CompileError::UnsupportedRelocation("relocation out of bounds".into()))?;
    dst.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn write_u64(buf: &mut [u8], off: usize, val: u64) -> Result<(), CompileError> {
    let dst = buf
        .get_mut(off..off + 8)
        .ok_or_else(|| CompileError::UnsupportedRelocation("relocation out of bounds".into()))?;
    dst.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn patch_arm64_branch26(
    buf: &mut [u8],
    off: usize,
    place_va: u64,
    target_va: u64,
) -> Result<(), CompileError> {
    let insn = read_u32(buf, off)?;
    let byte_delta = (target_va as i64).wrapping_sub(place_va as i64);
    let delta = byte_delta >> 2;
    if !(-(1i64 << 25)..(1i64 << 25)).contains(&delta) {
        return Err(CompileError::UnsupportedRelocation(format!(
            "ARM64 branch26 out of range: delta={byte_delta:#x}"
        )));
    }
    let imm26 = (delta as u32) & 0x03ff_ffff;
    write_u32(buf, off, (insn & 0xfc00_0000) | imm26)
}

fn patch_arm64_adrp(
    buf: &mut [u8],
    off: usize,
    place_va: u64,
    target_va: u64,
) -> Result<(), CompileError> {
    let insn = read_u32(buf, off)?;
    let page_delta = ((target_va & !0xfff) as i64 - (place_va & !0xfff) as i64) >> 12;
    let immlo = ((page_delta as u32) & 0x3) << 29;
    let immhi = (((page_delta as u32) >> 2) & 0x7_ffff) << 5;
    let cleared = insn & !((0x3 << 29) | (0x7_ffff << 5));
    write_u32(buf, off, cleared | immlo | immhi)
}

fn patch_arm64_add_lo12(buf: &mut [u8], off: usize, target_va: u64) -> Result<(), CompileError> {
    let insn = read_u32(buf, off)?;
    let imm12 = ((target_va as u32) & 0xfff) << 10;
    write_u32(buf, off, (insn & !(0xfff << 10)) | imm12)
}

fn patch_arm64_ldst_lo12(
    buf: &mut [u8],
    off: usize,
    target_va: u64,
    shift: u32,
) -> Result<(), CompileError> {
    let insn = read_u32(buf, off)?;
    let imm12 = (((target_va as u32) & 0xfff) >> shift) << 10;
    write_u32(buf, off, (insn & !(0xfff << 10)) | imm12)
}

fn patch_arm64_macho_pageoff12(
    buf: &mut [u8],
    off: usize,
    target_va: u64,
) -> Result<(), CompileError> {
    let insn = read_u32(buf, off)?;
    // Distinguish ADD immediate (bits 28..24 == 0b10001) vs unsigned load/store.
    if ((insn >> 24) & 0x1f) == 0x11 {
        patch_arm64_add_lo12(buf, off, target_va)
    } else {
        // Unsigned scaled offset load/store: scale is `size = insn[31:30]` (and V=1, opc=1x -> 16B).
        let size = (insn >> 30) & 0x3;
        let is_simd = ((insn >> 26) & 1) == 1;
        let opc = (insn >> 22) & 0x3;
        let shift = if is_simd && size == 0 && (opc & 2) != 0 {
            4
        } else {
            size
        };
        patch_arm64_ldst_lo12(buf, off, target_va, shift)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lyse_proto::attest::{DataModel, TargetTriple};

    /// A real unwrapped `clang` from the Nix store, when the dev shell provides one.
    fn store_clang() -> Option<PathBuf> {
        let c = resolve_clang_path(None);
        (c.starts_with("/nix/store/") && c.is_file()).then_some(c)
    }

    #[test]
    fn explicit_and_env_tool_paths_are_unwrapped_too() {
        let Some(real) = store_clang() else {
            eprintln!("skipped: no Nix store clang in this environment");
            return;
        };
        let dir = std::env::temp_dir().join(format!("lyse-wrap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let wrapper = dir.join("clang");
        std::fs::write(
            &wrapper,
            format!(
                "#! /bin/sh\nexport X=1\nexec \"{}\" -isystem /x \"$@\"\n",
                real.display()
            ),
        )
        .unwrap();

        // `--clang <wrapper>` and `LYSE_CLANG=<wrapper>` both resolve to the real clang.
        assert_eq!(resolve_tool_path(Some(&wrapper), None, None, "clang"), real);
        assert_eq!(
            resolve_tool_path(None, Some(wrapper.as_os_str()), None, "clang"),
            real
        );
        // `$PATH` lookup, as before.
        assert_eq!(
            resolve_tool_path(None, None, Some(dir.as_os_str()), "clang"),
            real
        );
        // Explicit wins over env; an empty env value is ignored.
        let other = dir.join("other");
        assert_eq!(
            resolve_tool_path(Some(&other), Some(wrapper.as_os_str()), None, "clang"),
            other
        );
        assert_eq!(
            resolve_tool_path(
                None,
                Some(std::ffi::OsStr::new("")),
                Some(dir.as_os_str()),
                "clang"
            ),
            real
        );
        // A real binary is kept as is.
        assert_eq!(resolve_tool_path(Some(&real), None, None, "clang"), real);
        // Nothing found: the bare name.
        assert_eq!(
            resolve_tool_path(None, None, Some(other.as_os_str()), "ld.lld"),
            PathBuf::from("ld.lld")
        );
        // A wrapper for another tool does not unwrap to clang.
        assert_eq!(
            resolve_tool_path(Some(&wrapper), None, None, "ld.lld"),
            wrapper
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_candidate_source_allows_freestanding_c() {
        let src = r#"
#include <stdint.h>
#include /* inline comment */ <stddef.h>
#  include <stdbool.h> // trailing comment
#include <limits.h>
#define MASK 0xffffULL
#ifdef MASK
/* Mentioning asm and naked in comments is fine. */
uint64_t f(uint64_t a, size_t n, bool flag) {
    const char *tag = "asm naked #include /dev/vdb";
    (void)tag;
    return flag ? ((a & MASK) + n + (uint64_t)UINT_MAX) : a;
}
#endif
"#;
        validate_candidate_source(src).expect("clean freestanding C should pass");
    }

    #[test]
    fn validate_candidate_source_allows_standard_literal_prefixes_and_numbers() {
        let src = r#"
#include <stddef.h>
#define BIG 1e+10
const char *a = "plain";
const char *b = u8"utf8";
const int *c = (const int *)L"wide";
const void *d = u"u16";
const void *e = U"u32";
int g = L'x' + u'y' + U'z' + 'q';
double h = .5e-3 + 0x1p+4 + 1.0f + BIG;
unsigned long long k = 0xFFFFull + 10 + '0';
"#;
        validate_candidate_source(src).expect("standard prefixes and pp-numbers should pass");
    }

    #[test]
    fn validate_candidate_source_rejects_asm_naked_and_preprocessor_escapes() {
        let bad_cases = [
            ("asm keyword", "void f(void) { asm(\"nop\"); }"),
            ("__asm keyword", "void f(void) { __asm(\"nop\"); }"),
            (
                "__asm__ keyword",
                "void f(void) { __asm__(\".byte 0xc3\"); }",
            ),
            ("naked attr", "__attribute__((naked)) void f(void) {}"),
            (
                "__naked__ attr",
                "__attribute__((__naked__)) void f(void) {}",
            ),
            ("c23 naked attr", "[[gnu::naked]] void f(void) {}"),
            ("#embed", "#embed \"/dev/vdb\"\nvoid f(void) {}"),
            ("#include_next", "#include_next <stdint.h>\nvoid f(void) {}"),
            ("#pragma", "#pragma message(\"leak\")\nvoid f(void) {}"),
            (
                "_Pragma",
                "_Pragma(\"GCC diagnostic ignored\")\nvoid f(void) {}",
            ),
            ("#import", "#import \"/etc/passwd\"\nvoid f(void) {}"),
            (
                "#include /dev/vdb",
                "#include \"/dev/vdb\"\nvoid f(void) {}",
            ),
            (
                "#include /etc/passwd",
                "#include \"/etc/passwd\"\nvoid f(void) {}",
            ),
            ("#include <stdio.h>", "#include <stdio.h>\nvoid f(void) {}"),
            (
                "#include quoted stdint",
                "#include \"stdint.h\"\nvoid f(void) {}",
            ),
            (
                "macro #include",
                "#define H \"/dev/vdb\"\n#include H\nvoid f(void) {}",
            ),
            (
                "line-spliced #include",
                "#inc\\\nlude \"/dev/vdb\"\nvoid f(void) {}",
            ),
            (
                "commented #include",
                "#/* x */include \"/dev/vdb\"\nvoid f(void) {}",
            ),
            (
                "digraph %:include",
                "%:include \"/dev/vdb\"\nvoid f(void) {}",
            ),
            (
                "trigraph ??=include",
                "??=include \"/dev/vdb\"\nvoid f(void) {}",
            ),
            ("line-spliced asm", "void f(void) { __as\\\nm__(\"nop\"); }"),
            ("token pasting ##", "#define CAT(a,b) a##b\nvoid f(void) {}"),
            (
                "digraph token pasting",
                "#define CAT(a,b) a%:%:b\nvoid f(void) {}",
            ),
            (
                "__has_include",
                "#if __has_include(\"/dev/vdb\")\n#endif\nvoid f(void) {}",
            ),
            (
                "__has_embed",
                "#if __has_embed(\"/dev/vdb\")\n#endif\nvoid f(void) {}",
            ),
            ("ucn escape", "void f(void) { \\u0061sm(\"nop\"); }"),
            (
                "raw string literal",
                "const char *s = R\"x(\"); __asm__(\"nop\"); //)x\";\nvoid f(void) {}",
            ),
            (
                "u8R raw string literal",
                "const char *s = u8R\"(x)\";\nvoid f(void) {}",
            ),
            (
                "unknown literal prefix",
                "const char *s = x\"y\";\nvoid f(void) {}",
            ),
            (
                "digit separator",
                "int x = 1'000; void g(void) { __asm__(\"nop\"); } int y = 2'0;",
            ),
            ("hex digit separator", "int x = 0xff'ff;\nvoid f(void) {}"),
            (
                "digit separator in #define",
                "#define N 1'000\nvoid f(void) {}",
            ),
        ];

        for (label, src) in bad_cases {
            let err = validate_candidate_source(src)
                .expect_err(&format!("expected rejection for case: {label}"));
            assert!(
                matches!(err, CompileError::DisallowedSource(_)),
                "expected DisallowedSource for {label}, got {err:?}"
            );
        }
    }

    #[test]
    fn compile_candidate_object_freestanding_and_rejects_hostile() {
        let ok_src = r#"
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <limits.h>
uint64_t f(uint64_t a, size_t n, bool b) {
    return b ? (a + (uint64_t)n + (uint64_t)UINT_MAX) : a;
}
"#;
        let abi = TargetArchAbi {
            triple: TargetTriple::X86_64LinuxGnu,
            data_model: DataModel::Lp64,
        };

        let obj = compile_candidate_object(ok_src, abi, None, None)
            .expect("freestanding compile should succeed");
        assert!(!obj.is_empty());

        for hostile in [
            "void f(void) { __asm__(\".byte 0xc3\"); }",
            "__attribute__((naked)) void f(void) {}",
            "#include \"/dev/vdb\"\nvoid f(void) {}",
            "#include \"/etc/passwd\"\nvoid f(void) {}",
        ] {
            let err = compile_candidate_object(hostile, abi, None, None)
                .expect_err("hostile source must be rejected");
            assert!(matches!(err, CompileError::DisallowedSource(_)));
        }
    }
}
