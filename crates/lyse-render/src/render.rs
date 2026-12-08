//! Token IR to text for `fn/<addr>.c` and `fn/<addr>.asm` (§3.5, §6.2, INV-RED-4).

use std::io;
use std::path::{Path, PathBuf};

use lyse_proto::claim::NoteClaimValue;
use lyse_proto::manifest::{FnFileHeader, FnRenderKind};
use lyse_proto::token::{Layout, Punct, Radix, Token, mnemonic_name, register_name};

use crate::atomic::{PublishMode, write_atomic, write_atomic_batch_file};
use crate::overlay::ClaimsOverlay;
use crate::{HostTable, RenderError, safe_token};

const INDENT: &str = "    ";

/// Text sink that applies indentation lazily at the first visible token of a line.
struct Out {
    buf: String,
    indent: usize,
    at_line_start: bool,
}

impl Out {
    fn new(buf: String) -> Self {
        let at_line_start = buf.is_empty() || buf.ends_with('\n');
        Self {
            buf,
            indent: 0,
            at_line_start,
        }
    }

    fn text(&mut self, s: &str) {
        if self.at_line_start {
            for _ in 0..self.indent {
                self.buf.push_str(INDENT);
            }
            self.at_line_start = false;
        }
        self.buf.push_str(s);
    }

    fn newline(&mut self) {
        self.buf.push('\n');
        self.at_line_start = true;
    }

    fn finish(mut self) -> String {
        if !self.buf.ends_with('\n') {
            self.buf.push('\n');
        }
        self.buf
    }
}

/// Check every token against host tables before any byte is produced (INV-RED-3).
fn validate_all(tokens: &[Token]) -> Result<(), RenderError> {
    for t in tokens {
        t.validate()?;
    }
    Ok(())
}

fn format_number(value: u64, width: u8, radix: Radix) -> String {
    let v = if width >= 64 {
        value
    } else {
        value & ((1u64 << width) - 1)
    };
    match radix {
        Radix::Dec => format!("{v}"),
        Radix::Hex => format!("0x{v:x}"),
        Radix::Bin => format!("0b{v:b}"),
        Radix::Oct => {
            if v == 0 {
                "0".to_string()
            } else {
                format!("0{v:o}")
            }
        }
    }
}

fn emit(out: &mut Out, tok: &Token, overlay: &ClaimsOverlay) -> Result<(), RenderError> {
    match *tok {
        Token::Keyword(k) => out.text(k.as_str()),
        Token::Operator(op) => out.text(op.as_str()),
        Token::Punct(p) => out.text(p.as_str()),
        Token::Layout(l) => match l {
            Layout::Space => out.text(" "),
            Layout::Tab => out.text("\t"),
            Layout::Newline => out.newline(),
            Layout::BlankLine => {
                if !out.at_line_start {
                    out.newline();
                }
                out.newline();
            }
            Layout::Indent => out.indent = out.indent.saturating_add(1),
            Layout::Dedent => out.indent = out.indent.saturating_sub(1),
        },
        Token::Mnemonic(i) => out.text(mnemonic_name(i).ok_or(RenderError::InvalidTableIndex {
            table: HostTable::Mnemonic,
            index: i,
        })?),
        Token::Register(i) => out.text(register_name(i).ok_or(RenderError::InvalidTableIndex {
            table: HostTable::Register,
            index: i,
        })?),
        Token::SafeToken(i) => out.text(safe_token(i)?),
        Token::Number {
            value,
            width,
            radix,
        } => {
            if width == 0 || width > 64 {
                return Err(RenderError::InvalidNumberWidth(width));
            }
            out.text(&format_number(value, width, radix));
        }
        Token::Local(slot) => out.text(&format!("v{slot}")),
        Token::Label(ord) => out.text(&format!("L{ord}")),
        Token::FnRef(va) => out.text(&overlay.display_fn_name(va)),
        Token::DataRef(va) => out.text(&overlay.display_data_name(va)),
        Token::TypeRef { type_id, .. } => match overlay.type_name(type_id) {
            Some(n) => out.text(n),
            None => out.text(&format!("type_{type_id}")),
        },
        Token::FieldRef { type_id, offset } => match overlay.field_name(type_id, offset) {
            Some(n) => out.text(n),
            None => out.text(&format!("field_0x{offset:x}")),
        },
        Token::StrRef(h) | Token::SymRef(h) => out.text(&h.to_string()),
        Token::Diag(code) => out.text(&format!("/* diag: {} */", code.as_str())),
    }
    Ok(())
}

fn emit_all(out: &mut Out, tokens: &[Token], overlay: &ClaimsOverlay) -> Result<(), RenderError> {
    for t in tokens {
        emit(out, t, overlay)?;
    }
    Ok(())
}

/// Render a token stream to text. Every index is validated first, so an error
/// never leaves partial output (INV-RED-3).
pub fn render_tokens(tokens: &[Token], overlay: &ClaimsOverlay) -> Result<String, RenderError> {
    validate_all(tokens)?;
    let mut out = Out::new(String::new());
    emit_all(&mut out, tokens, overlay)?;
    Ok(out.buf)
}

fn check_kind(header: &FnFileHeader, expected: FnRenderKind) -> Result<(), RenderError> {
    if header.kind != expected {
        return Err(RenderError::HeaderKindMismatch {
            expected,
            found: header.kind,
        });
    }
    Ok(())
}

fn note_line(note: &NoteClaimValue) -> String {
    // The note grammar excludes `*`, so the text cannot close the comment.
    format!("/* note({}): {} */\n", note.tag.as_str(), note.text)
}

fn preamble(header: &FnFileHeader, overlay: &ClaimsOverlay) -> String {
    let mut s = header.format_line();
    s.push('\n');
    if let Some(note) = overlay.fn_note(header.entry_va) {
        s.push_str(&note_line(note));
    }
    s
}

/// Render `fn/<addr>.c`.
///
/// Line 1 is the §3.5 header. The worker prototype is the token prefix before
/// the first `{`. When the function has a winning `sig`, that prefix is replaced
/// by the claimed prototype, with any winning `name` put into its name slot.
/// Without a `sig`, a winning `name` reaches the prototype through `FnRef`.
pub fn render_function_c(
    header: &FnFileHeader,
    tokens: &[Token],
    overlay: &ClaimsOverlay,
) -> Result<String, RenderError> {
    check_kind(header, FnRenderKind::C)?;
    validate_all(tokens)?;
    let mut out = Out::new(preamble(header, overlay));
    match overlay.display_sig(header.entry_va) {
        Some(sig) => {
            let body_start = tokens
                .iter()
                .position(|t| *t == Token::Punct(Punct::LBrace));
            out.text(&sig);
            match body_start {
                Some(p) => {
                    out.text(" ");
                    emit_all(&mut out, &tokens[p..], overlay)?;
                }
                None => {
                    out.newline();
                    emit_all(&mut out, tokens, overlay)?;
                }
            }
        }
        None => emit_all(&mut out, tokens, overlay)?,
    }
    Ok(out.finish())
}

/// Render `fn/<addr>.asm`: header, optional note and prototype comments, the
/// host-generated function label, then the instruction tokens.
pub fn render_function_asm(
    header: &FnFileHeader,
    tokens: &[Token],
    overlay: &ClaimsOverlay,
) -> Result<String, RenderError> {
    check_kind(header, FnRenderKind::Asm)?;
    validate_all(tokens)?;
    let mut s = preamble(header, overlay);
    if let Some(sig) = overlay.display_sig(header.entry_va) {
        // The sig grammar excludes `/`, so the text cannot close the comment.
        s.push_str(&format!("/* {sig} */\n"));
    }
    s.push_str(&overlay.display_fn_name(header.entry_va));
    s.push_str(":\n");
    let mut out = Out::new(s);
    emit_all(&mut out, tokens, overlay)?;
    Ok(out.finish())
}

/// File name of a rendered function inside `fn/`: `0x<entry_va_hex>.<c|asm>`,
/// matching the `fn=0x<entry_va_hex>` header field.
pub fn fn_file_name(entry_va: u64, kind: FnRenderKind) -> String {
    format!("0x{entry_va:x}.{}", kind.as_str())
}

/// Publish a rendered function file into `fn_dir` with [`write_atomic`] and mode `0444`.
///
/// The first line of `contents` must parse as `header`, so a file can never be
/// published under a name that disagrees with its own header.
pub fn publish_fn_file(
    fn_dir: &Path,
    header: &FnFileHeader,
    contents: &str,
) -> io::Result<PathBuf> {
    check_fn_header(header, contents)?;
    let name = fn_file_name(header.entry_va, header.kind);
    write_atomic(fn_dir, &name, contents.as_bytes(), PublishMode::ReadOnly)
}

/// Like [`publish_fn_file`], but one file of a batch: no per-file sync. Call
/// [`sync_dir_data`](crate::sync_dir_data) on `fn_dir` once after the batch.
pub fn publish_fn_file_batch(
    fn_dir: &Path,
    header: &FnFileHeader,
    contents: &str,
) -> io::Result<PathBuf> {
    check_fn_header(header, contents)?;
    let name = fn_file_name(header.entry_va, header.kind);
    write_atomic_batch_file(fn_dir, &name, contents.as_bytes(), PublishMode::ReadOnly)
}

fn check_fn_header(header: &FnFileHeader, contents: &str) -> io::Result<()> {
    let first = contents.lines().next().unwrap_or("");
    match FnFileHeader::parse_line(first) {
        Ok(h) if h == *header => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "fn file header does not match",
        )),
    }
}
