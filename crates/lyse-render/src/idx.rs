use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::Path;

use lyse_proto::handle::Handle;
use lyse_proto::id::{FnContentHash, FnHashAlg, Sha256};
use lyse_proto::manifest::IdxEntry;
use lyse_proto::wire::format_fn_flags;

use crate::atomic::{PublishMode, sync_dir_data, write_atomic_batch_file};
use crate::overlay::ClaimsOverlay;
use crate::{RenderError, safe_token};

pub const IDX_FILE_NAMES: [&str; 6] = [
    "functions.tsv",
    "imports.tsv",
    "strings.tsv",
    "segments.tsv",
    "calls.tsv",
    "xrefs.tsv",
];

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FunctionRow {
    pub entry_va: u64,
    pub size: u64,
    pub origin: FnOrigin,
    pub lib_match: Option<u16>,
    pub sym: Option<Handle>,
    pub sym_safe_token: Option<u16>,
    pub blocks: u32,
    pub in_deg: u32,
    pub out_deg: u32,
    pub strs: u32,
    pub content_hash: Option<FnContentHash>,
    pub flags: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ImportRow {
    pub slot_va: u64,
    pub stub_va: Option<u64>,
    pub sym: Handle,
    pub safe_token: Option<u16>,
    pub callers: u32,
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct StringRow {
    pub handle: Handle,
    pub len: u64,
    pub encoding: StrEncoding,
    pub xref_cnt: u32,
    pub first_fn: Option<u64>,
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SegmentRow {
    pub va: u64,
    pub size: u64,
    pub file_off: u64,
    pub file_size: u64,
    pub perms: SegPerms,
    pub kind: SegKind,
    pub name: Option<Handle>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CallTarget {
    Direct(u64),
    Import {
        sym: Handle,
        safe_token: Option<u16>,
    },
    Indirect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CallRow {
    pub caller_va: u64,
    pub site_va: u64,
    pub target: CallTarget,
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct XrefRow {
    pub from_va: u64,
    pub to_va: u64,
    pub fn_va: Option<u64>,
    pub kind: XrefKind,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceFacts {
    pub functions: Vec<FunctionRow>,
    pub imports: Vec<ImportRow>,
    pub strings: Vec<StringRow>,
    pub segments: Vec<SegmentRow>,
    pub calls: Vec<CallRow>,
    pub xrefs: Vec<XrefRow>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdxFile {
    pub name: &'static str,
    pub contents: String,
    pub rows: u64,
}

impl IdxFile {
    pub fn sha256(&self) -> Sha256 {
        Sha256::digest(self.contents.as_bytes())
    }

    pub fn manifest_entry(&self, generation: u64) -> IdxEntry {
        IdxEntry {
            name: self.name.to_string(),
            generation,
            rows: self.rows,
            sha256: self.sha256(),
        }
    }
}

pub fn idx_manifest_entries(files: &[IdxFile], generation: u64) -> BTreeMap<String, IdxEntry> {
    files
        .iter()
        .map(|f| (f.name.to_string(), f.manifest_entry(generation)))
        .collect()
}

pub fn publish_idx_files(idx_dir: &Path, files: &[IdxFile]) -> io::Result<()> {
    publish_idx_files_cached(idx_dir, files, &mut HashMap::new())
}

pub fn publish_idx_files_cached(
    idx_dir: &Path,
    files: &[IdxFile],
    prev_hashes: &mut HashMap<String, [u8; 32]>,
) -> io::Result<()> {
    let mut written: Vec<(&'static str, [u8; 32])> = Vec::new();
    for f in files {
        let hash = f.sha256().0;
        if prev_hashes.get(f.name) == Some(&hash) && idx_dir.join(f.name).is_file() {
            continue;
        }
        write_atomic_batch_file(
            idx_dir,
            f.name,
            f.contents.as_bytes(),
            PublishMode::ReadOnly,
        )?;
        written.push((f.name, hash));
    }
    if written.is_empty() {
        return Ok(());
    }
    sync_dir_data(idx_dir)?;
    for (name, hash) in written {
        prev_hashes.insert(name.to_string(), hash);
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

fn fn_display(
    va: u64,
    lib: Option<u16>,
    sym: Option<u16>,
    overlay: &ClaimsOverlay,
) -> Result<String, RenderError> {
    if let Some(n) = overlay.fn_name(va) {
        return Ok(n.to_string());
    }
    if let Some(i) = lib.or(sym) {
        return Ok(safe_token(i)?.to_string());
    }
    Ok(overlay.display_fn_name(va))
}

pub const IDX_FN_HASH_PREFIX_HEX: usize = 12;

fn compact_fn_hash(h: &FnContentHash) -> String {
    let tag = match h.alg {
        FnHashAlg::LyseFnHashV1 => "fnhash1",
        FnHashAlg::RangeV1 => "range1",
    };
    let hex = h.hash.to_hex();
    format!("{tag}:{}", &hex[..IDX_FN_HASH_PREFIX_HEX])
}

fn opt_hx(v: Option<u64>) -> String {
    v.map_or_else(|| "-".to_string(), hx)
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
            r.sym_safe_token,
            r.content_hash,
            r.flags,
        )
    });
    let mut t = Table::new(
        IDX_FILE_NAMES[0],
        &[
            "entry_va",
            "size",
            "origin",
            "name",
            "sym",
            "blocks",
            "in_deg",
            "out_deg",
            "strs",
            "content_hash",
            "tags",
        ],
    );
    for r in rows {
        let hash = r
            .content_hash
            .as_ref()
            .map_or_else(|| "-".to_string(), compact_fn_hash);
        t.row(&[
            &hx(r.entry_va),
            &r.size.to_string(),
            r.origin.as_str(),
            &fn_display(r.entry_va, r.lib_match, r.sym_safe_token, overlay)?,
            &opt_handle(r.sym),
            &r.blocks.to_string(),
            &r.in_deg.to_string(),
            &r.out_deg.to_string(),
            &r.strs.to_string(),
            &hash,
            &format_fn_flags(r.flags),
        ]);
    }
    Ok(t.finish())
}

fn render_imports(rows: &[ImportRow]) -> Result<IdxFile, RenderError> {
    let mut rows = rows.to_vec();
    rows.sort();
    let mut t = Table::new(
        IDX_FILE_NAMES[1],
        &["slot_va", "stub_va", "sym", "name", "callers"],
    );
    for r in rows {
        t.row(&[
            &hx(r.slot_va),
            &opt_hx(r.stub_va),
            &r.sym.to_string(),
            safe_or_dash(r.safe_token)?,
            &r.callers.to_string(),
        ]);
    }
    Ok(t.finish())
}

fn render_strings(rows: &[StringRow]) -> IdxFile {
    let mut rows = rows.to_vec();
    rows.sort();
    let mut t = Table::new(
        IDX_FILE_NAMES[2],
        &["handle", "len", "encoding", "xref_cnt", "first_fn"],
    );
    for r in rows {
        t.row(&[
            &r.handle.to_string(),
            &r.len.to_string(),
            r.encoding.as_str(),
            &r.xref_cnt.to_string(),
            &opt_hx(r.first_fn),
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

type FnTokens = HashMap<u64, (Option<u16>, Option<u16>)>;

fn fn_tokens(functions: &[FunctionRow]) -> FnTokens {
    functions
        .iter()
        .map(|f| (f.entry_va, (f.lib_match, f.sym_safe_token)))
        .collect()
}

fn fn_display_at(
    va: u64,
    tokens: &FnTokens,
    overlay: &ClaimsOverlay,
) -> Result<String, RenderError> {
    let (lib, sym) = tokens.get(&va).copied().unwrap_or((None, None));
    fn_display(va, lib, sym, overlay)
}

fn render_calls(
    rows: &[CallRow],
    tokens: &FnTokens,
    overlay: &ClaimsOverlay,
) -> Result<IdxFile, RenderError> {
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
            CallTarget::Direct(va) => ("direct", hx(va), fn_display_at(va, tokens, overlay)?),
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
            &fn_display_at(r.caller_va, tokens, overlay)?,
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
    let mut t = Table::new(IDX_FILE_NAMES[5], &["from_va", "to_va", "fn_va", "kind"]);
    for r in rows {
        t.row(&[
            &hx(r.from_va),
            &hx(r.to_va),
            &opt_hx(r.fn_va),
            r.kind.as_str(),
        ]);
    }
    t.finish()
}

pub fn render_idx_files(
    facts: &WorkspaceFacts,
    overlay: &ClaimsOverlay,
) -> Result<Vec<IdxFile>, RenderError> {
    let files = vec![
        render_functions(&facts.functions, overlay)?,
        render_imports(&facts.imports)?,
        render_strings(&facts.strings),
        render_segments(&facts.segments),
        render_calls(&facts.calls, &fn_tokens(&facts.functions), overlay)?,
        render_xrefs(&facts.xrefs),
    ];
    debug_assert!(files.iter().map(|f| f.name).eq(IDX_FILE_NAMES));
    Ok(files)
}
