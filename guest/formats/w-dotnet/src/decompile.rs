#![forbid(unsafe_code)]

//! Subprocess adapter for `ilspycmd` (`11.2.0.10050`, primary C# decompiler)
//! with wall-clock timeout, stdout cap, stderr suppression (INV-RED-5), and
//! closed Token IR translation (INV-RED-2).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::token::{Keyword, Layout, Operator, Punct, Radix, Token, lookup_safe_token};
use lyse_proto::wire::{ErrorCode, TypedError};

pub const EXPECTED_ILSPYCMD_VERSION: &str = "11.2.0.10050";

/// Configuration for running `ilspycmd`.
#[derive(Debug, Clone)]
pub struct IlspyConfig {
    pub binary: Option<PathBuf>,
    pub timeout: Duration,
    pub max_output_bytes: usize,
    pub max_tokens: usize,
}

impl IlspyConfig {
    pub fn new(binary: Option<PathBuf>) -> Self {
        Self {
            binary,
            timeout: Duration::from_secs(30),
            max_output_bytes: 4 * 1024 * 1024,
            max_tokens: 65_536,
        }
    }
}

/// Run `ilspycmd` against `sample_path` and translate C# stdout strictly into
/// closed [`Token`] IR. Returns `E_UNSUPPORTED` when `ilspycmd` is absent.
pub fn decompile_csharp_to_tokens(
    cfg: &IlspyConfig,
    sample_path: &Path,
) -> Result<Vec<Token>, TypedError> {
    let bin = cfg
        .binary
        .as_ref()
        .filter(|p| p.is_file())
        .ok_or_else(|| TypedError::new(ErrorCode::Unsupported, 601))?;

    let mut cmd = Command::new(bin);
    cmd.arg("--disable-updatecheck")
        .arg(sample_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null()); // INV-RED-5

    let mut child = cmd
        .spawn()
        .map_err(|_| TypedError::new(ErrorCode::Unsupported, 601))?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| TypedError::new(ErrorCode::Internal, 602))?;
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
                    return Err(TypedError::new(ErrorCode::Timeout, 603));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(TypedError::new(ErrorCode::WorkerFailed, 604));
            }
        }
    };

    let raw = match reader.join() {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(code)) => return Err(TypedError::new(code, 605)),
        Err(_) => return Err(TypedError::new(ErrorCode::WorkerFailed, 606)),
    };
    if !status.success() {
        return Err(TypedError::new(
            ErrorCode::WorkerFailed,
            status.code().unwrap_or(-1) as u64,
        ));
    }

    let text = String::from_utf8_lossy(&raw);
    Ok(translate_csharp_to_tokens(&text, cfg.max_tokens))
}

/// Strictly translate C# source into closed [`Token`] IR (INV-RED-2).
pub fn translate_csharp_to_tokens(src: &str, max_tokens: usize) -> Vec<Token> {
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
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
            }
            // Verbatim C# string @"..."
            b'@' if i + 1 < bytes.len() && bytes[i + 1] == b'"' => {
                let start = i;
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == b'"' {
                        if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                let h = Handle::from_raw_bytes(
                    HandleKind::Str,
                    HandleLoc::UserStr(start as u32),
                    &bytes[start..i],
                );
                tokens.push(Token::StrRef(h));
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
                    HandleLoc::UserStr(start as u32),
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
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &src[start..i];
                if let Some(kw) = map_csharp_keyword(ident) {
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

fn map_csharp_keyword(ident: &str) -> Option<Keyword> {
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
        "goto" => Some(Keyword::Goto),
        "struct" => Some(Keyword::Struct),
        "enum" => Some(Keyword::Enum),
        "const" => Some(Keyword::Const),
        "static" => Some(Keyword::Static),
        "extern" => Some(Keyword::Extern),
        "void" => Some(Keyword::Void),
        "bool" => Some(Keyword::Bool),
        "char" => Some(Keyword::Char),
        "sbyte" => Some(Keyword::Int8),
        "byte" => Some(Keyword::Uint8),
        "short" => Some(Keyword::Int16),
        "ushort" => Some(Keyword::Uint16),
        "int" => Some(Keyword::Int32),
        "uint" => Some(Keyword::Uint32),
        "long" => Some(Keyword::Int64),
        "ulong" => Some(Keyword::Uint64),
        "float" => Some(Keyword::Float),
        "double" => Some(Keyword::Double),
        "sizeof" => Some(Keyword::Sizeof),
        "true" => Some(Keyword::True),
        "false" => Some(Keyword::False),
        "null" => Some(Keyword::Null),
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
        (b'-', Some(b'>')) => Some(Token::Operator(Operator::Arrow)),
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
