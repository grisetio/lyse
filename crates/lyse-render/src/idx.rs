//! Plain-text `idx/` index files (§3.5, INV-DB-5, INV-CLM-3).
//!
//! Each file is TSV with one `# `-prefixed column header line followed by data
//! rows. Cells hold numbers, closed enums, canonical handles, safe-token names,
//! and validated claim names only. Rows are sorted, so output is deterministic
//! for any input order.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use lyse_proto::handle::Handle;
use lyse_proto::id::{FnContentHash, Sha256};
use lyse_proto::manifest::IdxEntry;

use crate::atomic::{PublishMode, write_atomic};
use crate::overlay::ClaimsOverlay;
use crate::{RenderError, safe_token};

/// Names of the `idx/` files, in the order [`render_idx_files`] returns them.
pub const IDX_FILE_NAMES: [&str; 6] = [
    "functions.tsv",
    "imports.tsv",
    "strings.tsv",
    "segments.tsv",
    "calls.tsv",
    "xrefs.tsv",
];

/// Whether a function belongs to the application or matched a library signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FnOrigin {
    App,
    Lib,
}

impl FnOrigin {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Lib => "lib",
        }
    }
}

/// One row of `facts.db` `fn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FunctionRow {
    pub entry_va: u64,
    pub size: u64,
    pub origin: FnOrigin,
    /// Safe-token index of the matched library signature, if any (INV-RED-3).
    pub lib_match: Option<u16>,
    /// Symbol handle, if the binary names this function.
    pub sym: Option<Handle>,
    pub content_hash: Option<FnContentHash>,
}

/// One row of `facts.db` `imp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ImportRow {
    /// Address of the import slot (GOT entry, IAT entry, or stub).
    pub slot_va: u64,
    pub sym: Handle,
    /// Safe-token index when the imported name is on the allowlist.
    pub safe_token: Option<u16>,
}

/// Encoding of a scanned string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StrEncoding {
    Ascii,
    Utf8,
    Utf16Le,
    Utf16Be,
}

impl StrEncoding {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::Utf8 => "utf8",
            Self::Utf16Le => "utf16le",
            Self::Utf16Be => "utf16be",
        }
    }
}

/// One row of `facts.db` `str`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct StringRow {
    pub handle: Handle,
    /// Length of the underlying bytes.
    pub len: u64,
    pub encoding: StrEncoding,
}

/// Segment or section kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SegKind {
    Text,
    Rodata,
    Data,
    Bss,
    Got,
    Stubs,
    Other,
}

impl SegKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Rodata => "rodata",
            Self::Data => "data",
            Self::Bss => "bss",
            Self::Got => "got",
            Self::Stubs => "stubs",
            Self::Other => "other",
        }
    }
}

/// Segment permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SegPerms {
    pub r: bool,
    pub w: bool,
    pub x: bool,
}

impl SegPerms {
    pub fn as_string(self) -> String {
        let mut s = String::with_capacity(3);
        s.push(if self.r { 'r' } else { '-' });
        s.push(if self.w { 'w' } else { '-' });
        s.push(if self.x { 'x' } else { '-' });
        s
    }
}

/// One row of `facts.db` `seg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SegmentRow {
    pub va: u64,
    pub size: u64,
    pub file_off: u64,
    pub file_size: u64,
    pub perms: SegPerms,
    pub kind: SegKind,
    /// Handle of the segment or section name.
    pub name: Option<Handle>,
}

/// Target of a call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CallTarget {
    Direct(u64),
    Import {
        sym: Handle,
        safe_token: Option<u16>,
    },
    Indirect,
}

/// One row of `facts.db` `call`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CallRow {
    pub caller_va: u64,
    pub site_va: u64,
    pub target: CallTarget,
}

/// Cross-reference kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum XrefKind {
    Call,
    Jump,
    Read,
    Write,
    Addr,
    Str,
}

impl XrefKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::Jump => "jump",
            Self::Read => "read",
            Self::Write => "write",
            Self::Addr => "addr",
            Self::Str => "str",
        }
    }
}

/// One row of `facts.db` `xref`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct XrefRow {
    pub from_va: u64,
    pub to_va: u64,
    pub kind: XrefKind,
}

/// Rows of one workspace that feed `idx/`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceFacts {
    pub functions: Vec<FunctionRow>,
    pub imports: Vec<ImportRow>,
    pub strings: Vec<StringRow>,
    pub segments: Vec<SegmentRow>,
    pub calls: Vec<CallRow>,
    pub xrefs: Vec<XrefRow>,
}

/// One rendered `idx/` file plus its `MANIFEST` metadata inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdxFile {
    pub name: &'static str,
    pub contents: String,
    /// Number of data rows, excluding the column header line.
    pub rows: u64,
}

impl IdxFile {
    pub fn sha256(&self) -> Sha256 {
        Sha256::digest(self.contents.as_bytes())
    }

    /// `MANIFEST` line data for this file at `generation` (§3.5).
    pub fn manifest_entry(&self, generation: u64) -> IdxEntry {
        IdxEntry {
            name: self.name.to_string(),
            generation,
            rows: self.rows,
            sha256: self.sha256(),
        }
    }
}

/// `MANIFEST.idx_files` map for a set of rendered files.
pub fn idx_manifest_entries(files: &[IdxFile], generation: u64) -> BTreeMap<String, IdxEntry> {
    files
        .iter()
        .map(|f| (f.name.to_string(), f.manifest_entry(generation)))
        .collect()
}

/// Publish every file into `idx_dir` with [`write_atomic`] and mode `0444`.
/// Call this before publishing `facts.db` and `MANIFEST` (INV-GEN-1).
pub fn publish_idx_files(idx_dir: &Path, files: &[IdxFile]) -> io::Result<()> {
    for f in files {
        write_atomic(
            idx_dir,
            f.name,
            f.contents.as_bytes(),
            PublishMode::ReadOnly,
        )?;
    }
    Ok(())
}

fn opt_handle(h: Option<Handle>) -> String {
    h.map_or_else(|| "-".to_string(), |h| h.to_string())
}

fn safe_or_dash(idx: Option<u16>) -> Result<&'static str, RenderError> {
    idx.map_or(Ok("-"), safe_token)
}

struct Table {
    name: &'static str,
    buf: String,
    rows: u64,
}

impl Table {
    fn new(name: &'static str, columns: &[&str]) -> Self {
        let mut buf = String::from("# ");
        buf.push_str(&columns.join("\t"));
        buf.push('\n');
        Self { name, buf, rows: 0 }
    }

    fn row(&mut self, cells: &[&str]) {
        self.buf.push_str(&cells.join("\t"));
        self.buf.push('\n');
        self.rows += 1;
    }

    fn finish(self) -> IdxFile {
        IdxFile {
            name: self.name,
            contents: self.buf,
            rows: self.rows,
        }
    }
}

/// Function display name: claim name, else library safe token, else `sub_<va>`.
fn fn_display(va: u64, lib: Option<u16>, overlay: &ClaimsOverlay) -> Result<String, RenderError> {
    if let Some(n) = overlay.fn_name(va) {
        return Ok(n.to_string());
    }
    if let Some(i) = lib {
        return Ok(safe_token(i)?.to_string());
    }
    Ok(overlay.display_fn_name(va))
}

fn hx(v: u64) -> String {
    format!("0x{v:x}")
}

fn render_functions(rows: &[FunctionRow], overlay: &ClaimsOverlay) -> Result<IdxFile, RenderError> {
    let mut rows: Vec<&FunctionRow> = rows.iter().collect();
    rows.sort_by_key(|r| {
        (
            r.entry_va,
            r.size,
            r.origin,
            r.lib_match,
            r.sym,
            r.content_hash,
        )
    });
    let mut t = Table::new(
        IDX_FILE_NAMES[0],
        &["entry_va", "size", "origin", "name", "sym", "content_hash"],
    );
    for r in rows {
        let hash = r.content_hash.map_or_else(
            || "-".to_string(),
            |h| format!("{}:{}", h.alg.as_str(), h.hash.to_hex()),
        );
        t.row(&[
            &hx(r.entry_va),
            &r.size.to_string(),
            r.origin.as_str(),
            &fn_display(r.entry_va, r.lib_match, overlay)?,
            &opt_handle(r.sym),
            &hash,
        ]);
    }
    Ok(t.finish())
}

fn render_imports(rows: &[ImportRow]) -> Result<IdxFile, RenderError> {
    let mut rows = rows.to_vec();
    rows.sort();
    let mut t = Table::new(IDX_FILE_NAMES[1], &["slot_va", "sym", "name"]);
    for r in rows {
        t.row(&[
            &hx(r.slot_va),
            &r.sym.to_string(),
            safe_or_dash(r.safe_token)?,
        ]);
    }
    Ok(t.finish())
}

fn render_strings(rows: &[StringRow]) -> IdxFile {
    let mut rows = rows.to_vec();
    rows.sort();
    let mut t = Table::new(IDX_FILE_NAMES[2], &["handle", "len", "encoding"]);
    for r in rows {
        t.row(&[
            &r.handle.to_string(),
            &r.len.to_string(),
            r.encoding.as_str(),
        ]);
    }
    t.finish()
}

fn render_segments(rows: &[SegmentRow]) -> IdxFile {
    let mut rows = rows.to_vec();
    rows.sort();
    let mut t = Table::new(
        IDX_FILE_NAMES[3],
        &[
            "va",
            "size",
            "file_off",
            "file_size",
            "perms",
            "kind",
            "name",
        ],
    );
    for r in rows {
        t.row(&[
            &hx(r.va),
            &hx(r.size),
            &hx(r.file_off),
            &hx(r.file_size),
            &r.perms.as_string(),
            r.kind.as_str(),
            &opt_handle(r.name),
        ]);
    }
    t.finish()
}

fn render_calls(rows: &[CallRow], overlay: &ClaimsOverlay) -> Result<IdxFile, RenderError> {
    let mut rows = rows.to_vec();
    rows.sort();
    let mut t = Table::new(
        IDX_FILE_NAMES[4],
        &[
            "caller_va",
            "caller",
            "site_va",
            "kind",
            "callee_va",
            "callee",
        ],
    );
    for r in rows {
        let (kind, callee_va, callee) = match r.target {
            CallTarget::Direct(va) => ("direct", hx(va), overlay.display_fn_name(va)),
            CallTarget::Import { sym, safe_token } => (
                "import",
                "-".to_string(),
                match safe_token {
                    Some(i) => crate::safe_token(i)?.to_string(),
                    None => sym.to_string(),
                },
            ),
            CallTarget::Indirect => ("indirect", "-".to_string(), "-".to_string()),
        };
        t.row(&[
            &hx(r.caller_va),
            &overlay.display_fn_name(r.caller_va),
            &hx(r.site_va),
            kind,
            &callee_va,
            &callee,
        ]);
    }
    Ok(t.finish())
}

fn render_xrefs(rows: &[XrefRow]) -> IdxFile {
    let mut rows = rows.to_vec();
    rows.sort();
    let mut t = Table::new(IDX_FILE_NAMES[5], &["from_va", "to_va", "kind"]);
    for r in rows {
        t.row(&[&hx(r.from_va), &hx(r.to_va), r.kind.as_str()]);
    }
    t.finish()
}

/// Render all `idx/` files for a workspace, in [`IDX_FILE_NAMES`] order.
/// Any out-of-range safe-token index fails the whole render (INV-RED-3).
pub fn render_idx_files(
    facts: &WorkspaceFacts,
    overlay: &ClaimsOverlay,
) -> Result<Vec<IdxFile>, RenderError> {
    let files = vec![
        render_functions(&facts.functions, overlay)?,
        render_imports(&facts.imports)?,
        render_strings(&facts.strings),
        render_segments(&facts.segments),
        render_calls(&facts.calls, overlay)?,
        render_xrefs(&facts.xrefs),
    ];
    debug_assert!(files.iter().map(|f| f.name).eq(IDX_FILE_NAMES));
    Ok(files)
}
