#![forbid(unsafe_code)]

//! Subprocess adapters for `jadx` (`v1.5.7`, primary) and `ddc` (`v0.1.35`,
//! secondary fast path) with strict wall-clock timeouts, output byte caps,
//! stderr suppression (INV-RED-5), and closed Token IR translation (INV-RED-2).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::token::{Keyword, Layout, Operator, Punct, Radix, Token, lookup_safe_token};
use lyse_proto::wire::{ErrorCode, TypedError};

/// Pinned primary and secondary DEX decompiler engines (`docs/SOTA-STACK.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DexDecompilerKind {
    /// `jadx` v1.5.7 (primary reference engine).
    Jadx,
    /// `ddc` v0.1.35 (secondary fast path).
    Ddc,
}

impl DexDecompilerKind {
    pub const fn expected_version(self) -> &'static str {
        match self {
            Self::Jadx => "1.5.7",
            Self::Ddc => "0.1.35",
        }
    }

    pub const fn unsupported_code(self) -> u64 {
        match self {
            Self::Jadx => 501,
            Self::Ddc => 502,
        }
    }
}

/// Configuration for running `jadx` or `ddc` as a bounded subprocess.
#[derive(Debug, Clone)]
pub struct DecompilerConfig {
    pub kind: DexDecompilerKind,
    pub binary: Option<PathBuf>,
    pub timeout: Duration,
    pub max_output_bytes: usize,
    pub max_tokens: usize,
}

impl DecompilerConfig {
    pub fn jadx(binary: Option<PathBuf>) -> Self {
        Self {
            kind: DexDecompilerKind::Jadx,
            binary,
            timeout: Duration::from_secs(30),
            max_output_bytes: 4 * 1024 * 1024,
            max_tokens: 65_536,
        }
    }

    pub fn ddc(binary: Option<PathBuf>) -> Self {
        Self {
            kind: DexDecompilerKind::Ddc,
            binary,
            timeout: Duration::from_secs(10),
            max_output_bytes: 4 * 1024 * 1024,
            max_tokens: 65_536,
        }
    }
}

/// Run the configured DEX decompiler subprocess and translate its stdout
/// strictly into closed [`Token`] IR. Returns `E_UNSUPPORTED` when the binary
/// is absent.
pub fn decompile_to_tokens(
    cfg: &DecompilerConfig,
    sample_path: &Path,
) -> Result<Vec<Token>, TypedError> {
    let bin = cfg
        .binary
        .as_ref()
        .filter(|p| p.is_file())
        .ok_or_else(|| TypedError::new(ErrorCode::Unsupported, cfg.kind.unsupported_code()))?;

    let jadx_out_dir = if cfg.kind == DexDecompilerKind::Jadx {
        let dir = std::env::temp_dir().join(format!(
            "lyse-jadx-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir)
            .map_err(|_| TypedError::new(ErrorCode::WorkerFailed, 509))?;
        Some(dir)
    } else {
        None
    };

    let mut cmd = Command::new(bin);
    match cfg.kind {
        DexDecompilerKind::Jadx => {
            cmd.arg("--no-res")
                .arg("--no-imports")
                .arg("--no-debug-info")
                .arg("-d")
                .arg(jadx_out_dir.as_deref().unwrap_or_else(|| Path::new(".")))
                .arg(sample_path);
        }
        DexDecompilerKind::Ddc => {
            cmd.arg("--stdout").arg(sample_path);
        }
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null()); // INV-RED-5: never expose decompiler stderr

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => {
            if let Some(ref d) = jadx_out_dir {
                let _ = std::fs::remove_dir_all(d);
            }
            return Err(TypedError::new(
                ErrorCode::Unsupported,
                cfg.kind.unsupported_code(),
            ));
        }
    };

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| TypedError::new(ErrorCode::Internal, 510))?;
    let cap = cfg.max_output_bytes;
    let reader = thread::spawn(move || -> Result<Vec<u8>, ErrorCode> {
        let mut out = Vec::new();
        let mut r = stdout_pipe;
        let mut buf = [0u8; 8192];
        loop {
            match r.read(&mut buf) {
                Ok(0) => return Ok(out),
                Ok(n) => {
                    if out.len().saturating_add(n) > cap {
                        return Err(ErrorCode::SizeLimitExceeded);
                    }
                    out.extend_from_slice(&buf[..n]);
                }
                Err(_) => return Err(ErrorCode::WorkerFailed),
            }
        }
    });

    let deadline = Instant::now() + cfg.timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    if let Some(ref d) = jadx_out_dir {
                        let _ = std::fs::remove_dir_all(d);
                    }
                    return Err(TypedError::new(ErrorCode::Timeout, 511));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                if let Some(ref d) = jadx_out_dir {
                    let _ = std::fs::remove_dir_all(d);
                }
                return Err(TypedError::new(ErrorCode::WorkerFailed, 512));
            }
        }
    };

    let mut raw_out = match reader.join() {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(code)) => {
            if let Some(ref d) = jadx_out_dir {
                let _ = std::fs::remove_dir_all(d);
            }
            return Err(TypedError::new(code, 513));
        }
        Err(_) => {
            if let Some(ref d) = jadx_out_dir {
                let _ = std::fs::remove_dir_all(d);
            }
            return Err(TypedError::new(ErrorCode::WorkerFailed, 514));
        }
    };

    if let Some(ref dir) = jadx_out_dir {
        let mut collected = Vec::new();
        let mut stack = vec![dir.clone()];
        let mut exceeded = false;
        while let Some(d) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&d) else {
                continue;
            };
            let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
            entries.sort();
            for p in entries {
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().and_then(|e| e.to_str()) == Some("java")
                    && let Ok(bytes) = std::fs::read(&p)
                {
                    if collected.len().saturating_add(bytes.len()) > cap {
                        exceeded = true;
                        break;
                    }
                    collected.extend_from_slice(&bytes);
                    collected.push(b'\n');
                }
            }
            if exceeded {
                break;
            }
        }
        let _ = std::fs::remove_dir_all(dir);
        if exceeded {
            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 515));
        }
        if !collected.is_empty() {
            raw_out = collected;
        }
    }

    if !status.success() {
        return Err(TypedError::new(
            ErrorCode::WorkerFailed,
            status.code().unwrap_or(-1) as u64,
        ));
    }

    let text = String::from_utf8_lossy(&raw_out);
    Ok(translate_source_to_tokens(&text, cfg.max_tokens))
}

/// Strictly translate arbitrary decompiler source text into closed [`Token`] IR.
///
/// Comments are dropped, every string/char literal becomes `Token::StrRef`,
/// every non-keyword, non-allowlisted identifier becomes `Token::SymRef`.
pub fn translate_source_to_tokens(src: &str, max_tokens: usize) -> Vec<Token> {
    let bytes = src.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() && tokens.len() < max_tokens {
        let b = bytes[i];
        match b {
            b' ' | b'\t' => {
                while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                    i += 1;
                }
                if !matches!(tokens.last(), None | Some(Token::Layout(_))) {
                    tokens.push(Token::Layout(Layout::Space));
                }
            }
            b'\r' | b'\n' => {
                while i < bytes.len() && matches!(bytes[i], b'\r' | b'\n') {
                    i += 1;
                }
                tokens.push(Token::Layout(Layout::Newline));
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                // Drop line comments completely (INV-RED-2).
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                // Drop block comments completely (INV-RED-2).
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
            }
            b'"' | b'\'' => {
                let quote = b;
                let start = i;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == quote {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                let h = Handle::from_raw_bytes(
                    HandleKind::Str,
                    HandleLoc::FileOff(start as u64),
                    &bytes[start..i],
                );
                tokens.push(Token::StrRef(h));
            }
            b'0'..=b'9' => {
                let start = i;
                let radix = if b == b'0' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'x' | b'X')
                {
                    i += 2;
                    while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                    Radix::Hex
                } else {
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    Radix::Dec
                };
                let slice = &src[start..i];
                let val = match radix {
                    Radix::Hex => u64::from_str_radix(slice.get(2..).unwrap_or("0"), 16).unwrap_or(0),
                    _ => slice.parse::<u64>().unwrap_or(0),
                };
                tokens.push(Token::Number {
                    value: val,
                    width: 64,
                    radix,
                });
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'$' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'$'))
                {
                    i += 1;
                }
                let ident = &src[start..i];
                if let Some(kw) = map_keyword(ident) {
                    tokens.push(Token::Keyword(kw));
                } else if let Some(idx) = lookup_safe_token(ident) {
                    tokens.push(Token::SafeToken(idx));
                } else {
                    let h = Handle::from_raw_bytes(
                        HandleKind::Sym,
                        HandleLoc::FileOff(start as u64),
                        ident.as_bytes(),
                    );
                    tokens.push(Token::SymRef(h));
                }
            }
            _ => {
                if let Some((tok, step)) = map_punct_or_op(bytes, i) {
                    tokens.push(tok);
                    i += step;
                } else {
                    i += 1;
                }
            }
        }
    }

    tokens
}

fn map_keyword(ident: &str) -> Option<Keyword> {
    match ident {
        "if" => Some(Keyword::If),
        "else" => Some(Keyword::Else),
        "while" => Some(Keyword::While),
        "for" => Some(Keyword::For),
        "do" => Some(Keyword::Do),
        "switch" => Some(Keyword::Switch),
        "case" => Some(Keyword::Case),
        "default" => Some(Keyword::Default),
        "break" => Some(Keyword::Break),
        "continue" => Some(Keyword::Continue),
        "return" => Some(Keyword::Return),
        "static" => Some(Keyword::Static),
        "final" | "const" => Some(Keyword::Const),
        "void" => Some(Keyword::Void),
        "boolean" | "bool" => Some(Keyword::Bool),
        "byte" => Some(Keyword::Int8),
        "char" => Some(Keyword::Char),
        "short" => Some(Keyword::Short),
        "int" => Some(Keyword::Int),
        "long" => Some(Keyword::Long),
        "float" => Some(Keyword::Float),
        "double" => Some(Keyword::Double),
        "true" => Some(Keyword::True),
        "false" => Some(Keyword::False),
        "null" => Some(Keyword::Null),
        "enum" => Some(Keyword::Enum),
        _ => None,
    }
}

fn map_punct_or_op(bytes: &[u8], i: usize) -> Option<(Token, usize)> {
    let b0 = bytes[i];
    let b1 = bytes.get(i + 1).copied();
    let two = match (b0, b1) {
        (b'=', Some(b'=')) => Some(Token::Operator(Operator::Eq)),
        (b'!', Some(b'=')) => Some(Token::Operator(Operator::Ne)),
        (b'<', Some(b'=')) => Some(Token::Operator(Operator::Le)),
        (b'>', Some(b'=')) => Some(Token::Operator(Operator::Ge)),
        (b'&', Some(b'&')) => Some(Token::Operator(Operator::LogAnd)),
        (b'|', Some(b'|')) => Some(Token::Operator(Operator::LogOr)),
        (b'+', Some(b'+')) => Some(Token::Operator(Operator::Inc)),
        (b'-', Some(b'-')) => Some(Token::Operator(Operator::Dec)),
        (b'+', Some(b'=')) => Some(Token::Operator(Operator::AddAssign)),
        (b'-', Some(b'=')) => Some(Token::Operator(Operator::SubAssign)),
        (b'<', Some(b'<')) => Some(Token::Operator(Operator::Shl)),
        (b'>', Some(b'>')) => Some(Token::Operator(Operator::Shr)),
        _ => None,
    };
    if let Some(tok) = two {
        return Some((tok, 2));
    }
    let one = match b0 {
        b'(' => Token::Punct(Punct::LParen),
        b')' => Token::Punct(Punct::RParen),
        b'{' => Token::Punct(Punct::LBrace),
        b'}' => Token::Punct(Punct::RBrace),
        b'[' => Token::Punct(Punct::LBracket),
        b']' => Token::Punct(Punct::RBracket),
        b';' => Token::Punct(Punct::Semi),
        b',' => Token::Punct(Punct::Comma),
        b':' => Token::Punct(Punct::Colon),
        b'=' => Token::Operator(Operator::Assign),
        b'+' => Token::Operator(Operator::Add),
        b'-' => Token::Operator(Operator::Sub),
        b'*' => Token::Operator(Operator::Mul),
        b'/' => Token::Operator(Operator::Div),
        b'%' => Token::Operator(Operator::Mod),
        b'&' => Token::Operator(Operator::BitAnd),
        b'|' => Token::Operator(Operator::BitOr),
        b'^' => Token::Operator(Operator::BitXor),
        b'~' => Token::Operator(Operator::BitNot),
        b'!' => Token::Operator(Operator::LogNot),
        b'<' => Token::Operator(Operator::Lt),
        b'>' => Token::Operator(Operator::Gt),
        b'.' => Token::Operator(Operator::Dot),
        b'?' => Token::Operator(Operator::Question),
        _ => return None,
    };
    Some((one, 1))
}
