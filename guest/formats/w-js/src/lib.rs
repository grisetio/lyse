#![forbid(unsafe_code)]

//! `w-js`: the lyse Wave 2 JavaScript format worker (§9.4).
//!
//! - Clean-room extractors (§8.3 component 4): [`asar`], [`fuses`] (Electron),
//!   [`sea`] (Node single executable applications), [`bun_deno`].
//! - Static analysis with no evaluation of target code: [`js_ast`] (lexer,
//!   closed tokens, syntax summary) and [`sourcemap`] (v3 maps, VLQ).
//! - [`subprocess`] adapters for the pinned `wakaru` and `webcrack` CLIs.
//!
//! Every report is written through [`out::JsonOut`], which accepts only
//! closed names, numbers, digests, and canonical handles (INV-RED-2..5).

pub mod asar;
pub mod bun_deno;
pub mod fuses;
pub mod js_ast;
pub mod json;
pub mod out;
pub mod sea;
pub mod sourcemap;
pub mod subprocess;

use lyse_proto::token::Token;
use lyse_proto::wire::{ErrorCode, TypedError};

use out::JsonOut;

/// Largest input file the worker reads.
pub const MAX_INPUT: u64 = 1 << 30;
/// Cap on JS members of an ASAR archive that get a syntax summary.
pub const MAX_JS_MEMBERS: usize = 4096;
/// Cap on total ASAR member bytes that are lexed.
pub const MAX_JS_MEMBER_BYTES: u64 = 256 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Asar,
    SourceMap,
    Script,
    Executable,
    Unknown,
}

impl Kind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Asar => "asar",
            Self::SourceMap => "source_map",
            Self::Script => "script",
            Self::Executable => "executable",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Emit the closed token stream for scripts.
    pub tokens: bool,
    pub max_tokens: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            tokens: false,
            max_tokens: 200_000,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Report {
    pub kind: Option<Kind>,
    pub size: u64,
    pub sha256: [u8; 32],
    pub asar: Option<asar::Archive>,
    pub asar_error: Option<u64>,
    /// `(entry index, summary)` for JS members of an ASAR archive.
    pub asar_js: Vec<(usize, js_ast::Summary)>,
    pub fuses: Option<fuses::Fuses>,
    pub sea: Option<sea::Sea>,
    pub bun: Option<bun_deno::Bun>,
    pub deno: Option<bun_deno::Deno>,
    pub script: Option<js_ast::Summary>,
    pub tokens: Option<Vec<Token>>,
    pub tokens_truncated: bool,
    pub source_map: Option<sourcemap::MapReport>,
    pub source_map_error: Option<u64>,
    /// Inline `data:` source maps found in the script.
    pub inline_maps: Vec<Result<sourcemap::MapReport, u64>>,
}

fn looks_textual(b: &[u8]) -> bool {
    let head = &b[..b.len().min(8192)];
    !head.contains(&0)
}

fn js_like_name(decoded: &[u8]) -> bool {
    [
        &b".js"[..],
        b".mjs",
        b".cjs",
        b".jsx",
        b".ts",
        b".tsx",
        b".mts",
        b".cts",
    ]
    .iter()
    .any(|ext| decoded.ends_with(ext))
}

/// Analyze one target file. Never fails on malformed content: parse errors
/// become numeric codes in the report.
pub fn analyze(file: &[u8], opts: &Options) -> Report {
    let mut r = Report {
        size: file.len() as u64,
        sha256: lyse_proto::hash::sha256(file),
        ..Report::default()
    };
    if asar::looks_like_asar(file) {
        r.kind = Some(Kind::Asar);
        match asar::parse(file) {
            Ok(ar) => {
                r.asar_js = asar_js_members(file, &ar);
                r.asar = Some(ar);
            }
            Err(e) => r.asar_error = Some(e.code()),
        }
        return r;
    }
    let trimmed = file
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .map_or(&file[..0], |p| &file[p..]);
    if trimmed.starts_with(b"{") || trimmed.starts_with(b")]}'") {
        let base = (file.len() - trimmed.len()) as u64;
        match sourcemap::parse(trimmed, base) {
            Ok(m) => {
                r.kind = Some(Kind::SourceMap);
                r.source_map = Some(m);
                return r;
            }
            Err(e) if trimmed.windows(10).any(|w| w == b"\"mappings\"") => {
                r.kind = Some(Kind::SourceMap);
                r.source_map_error = Some(e.code());
                return r;
            }
            Err(_) => {}
        }
    }
    if looks_textual(file) {
        r.kind = Some(Kind::Script);
        let (lx, d) = js_ast::lex(file);
        r.script = Some(js_ast::summarize(file, &lx, d));
        for (off, len, inline) in js_ast::source_mapping_urls(file, &lx) {
            if !inline {
                continue;
            }
            let res = match sourcemap::inline_payload(&file[off..off + len]) {
                // Handles inside a decoded payload use offsets into that payload.
                Some(map) => sourcemap::parse(&map, 0).map_err(|e| e.code()),
                None => Err(sourcemap::MapError::Vlq.code()),
            };
            r.inline_maps.push(res);
        }
        if opts.tokens {
            let mut t = js_ast::to_tokens(file, &lx, 0);
            if t.len() > opts.max_tokens {
                t.truncate(opts.max_tokens);
                r.tokens_truncated = true;
            }
            r.tokens = Some(t);
        }
        return r;
    }
    r.fuses = Some(fuses::scan(file)).filter(|f| f.sentinels > 0);
    r.sea = sea::scan(file);
    r.bun = bun_deno::scan_bun(file);
    r.deno = bun_deno::scan_deno(file);
    let found = r.fuses.is_some() || r.sea.is_some() || r.bun.is_some() || r.deno.is_some();
    r.kind = Some(if found {
        Kind::Executable
    } else {
        Kind::Unknown
    });
    r
}

fn asar_js_members(file: &[u8], ar: &asar::Archive) -> Vec<(usize, js_ast::Summary)> {
    let header_end = (ar.header_offset + ar.header_len) as usize;
    let header = &file[ar.header_offset as usize..header_end];
    debug_assert!(ar.entries.iter().all(|e| e.name_span.end <= header.len()));
    let mut out = Vec::new();
    let mut budget = MAX_JS_MEMBER_BYTES;
    for (i, e) in ar.entries.iter().enumerate() {
        if out.len() >= MAX_JS_MEMBERS {
            break;
        }
        let Some(name) = json::decode_string(e.name_span.bytes(header)) else {
            continue;
        };
        if !js_like_name(&name) {
            continue;
        }
        let Some(bytes) = ar.member(file, i) else {
            continue;
        };
        if bytes.len() as u64 > budget {
            break;
        }
        budget -= bytes.len() as u64;
        let (lx, d) = js_ast::lex(bytes);
        out.push((i, js_ast::summarize(bytes, &lx, d)));
    }
    out
}

impl Report {
    pub fn to_json(&self) -> String {
        let mut j = JsonOut::new();
        j.begin_obj();
        j.field_name("worker", "w-js");
        j.field_name("kind", self.kind.unwrap_or(Kind::Unknown).as_str());
        j.field_u64("size", self.size);
        j.field_digest("sha256", &self.sha256);
        if let Some(a) = &self.asar {
            j.key("asar");
            a.write_json(&mut j);
            j.key("asar_js");
            j.begin_arr();
            for (i, s) in &self.asar_js {
                j.begin_obj();
                j.field_u64("entry", *i as u64);
                j.key("summary");
                s.write_json(&mut j);
                j.end_obj();
            }
            j.end_arr();
        }
        if let Some(e) = self.asar_error {
            j.field_u64("asar_error", e);
        }
        if let Some(f) = &self.fuses {
            j.key("electron_fuses");
            f.write_json(&mut j);
        }
        if let Some(s) = &self.sea {
            j.key("node_sea");
            s.write_json(&mut j);
        }
        if let Some(b) = &self.bun {
            j.key("bun");
            b.write_json(&mut j);
        }
        if let Some(d) = &self.deno {
            j.key("deno");
            d.write_json(&mut j);
        }
        if let Some(s) = &self.script {
            j.key("script");
            s.write_json(&mut j);
        }
        if !self.inline_maps.is_empty() {
            j.key("inline_source_maps");
            j.begin_arr();
            for m in &self.inline_maps {
                match m {
                    Ok(m) => m.write_json(&mut j),
                    Err(code) => {
                        j.begin_obj();
                        j.field_u64("error", *code);
                        j.end_obj();
                    }
                }
            }
            j.end_arr();
        }
        if let Some(m) = &self.source_map {
            j.key("source_map");
            m.write_json(&mut j);
        }
        if let Some(e) = self.source_map_error {
            j.field_u64("source_map_error", e);
        }
        if let Some(t) = &self.tokens {
            j.field_bool("tokens_truncated", self.tokens_truncated);
            j.key("tokens");
            j.begin_arr();
            for tok in t {
                j.token(tok);
            }
            j.end_arr();
        }
        j.end_obj();
        j.into_string()
    }
}

/// Read a target file with the [`MAX_INPUT`] cap.
pub fn read_target(path: &std::path::Path) -> Result<Vec<u8>, TypedError> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|_| TypedError::new(ErrorCode::NotFound, 1))?;
    let mut buf = Vec::new();
    f.take(MAX_INPUT + 1)
        .read_to_end(&mut buf)
        .map_err(|_| TypedError::new(ErrorCode::NotFound, 2))?;
    if buf.len() as u64 > MAX_INPUT {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, MAX_INPUT));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_each_kind() {
        let ar = asar::build(
            br#"{"files":{"index.js":{"size":9,"offset":"0"}}}"#,
            b"let a = 1",
        );
        let r = analyze(&ar, &Options::default());
        assert_eq!(r.kind, Some(Kind::Asar));
        assert_eq!(r.asar_js.len(), 1);

        let r = analyze(
            br#"{"version":3,"sources":[],"names":[],"mappings":""}"#,
            &Options::default(),
        );
        assert_eq!(r.kind, Some(Kind::SourceMap));

        let r = analyze(
            b"let x = 1;",
            &Options {
                tokens: true,
                max_tokens: 2,
            },
        );
        assert_eq!(r.kind, Some(Kind::Script));
        assert!(r.tokens_truncated);

        let mut exe = b"\x7fELF\0\0".to_vec();
        exe.extend_from_slice(fuses::SENTINEL);
        exe.extend_from_slice(&[1, 1, b'1']);
        let r = analyze(&exe, &Options::default());
        assert_eq!(r.kind, Some(Kind::Executable));
        assert!(r.fuses.is_some());

        assert_eq!(
            analyze(b"\0\0\0", &Options::default()).kind,
            Some(Kind::Unknown)
        );
    }
}
