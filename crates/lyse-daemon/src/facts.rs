#![forbid(unsafe_code)]

//! Workspace facts store (`facts.db`), strict `INV-DB-5` cell allowlist validation,
//! `lyse-render` integration, and atomic `INV-GEN-1` generation publication.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use lyse_proto::attest::IsolationTier;
use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::handle::{Handle, is_valid_handle_str};
use lyse_proto::id::{BinarySha256, FnContentHash, FnHashAlg, Sha256, SliceId, SliceSha256};
use lyse_proto::manifest::{FnFileHeader, FnRenderKind, MANIFEST_VERSION, Manifest, RenderEngine};
use lyse_proto::token::{SAFE_TOKENS, Token, safe_token_name};
use lyse_proto::wire::{
    AlgoTag, BoundsGuardKind, BoundsSinkKind, BoundsVerdict, CallKind, ContainerKind,
    FN_FLAGS_KNOWN, MAX_FRAME_LEN, MobileContainerFacts, SegKind as WireSegKind, T0T1Facts,
    WireCodec, WorkerResponse, XrefKind as WireXrefKind,
};
use lyse_render::{
    CallRow, CallTarget, ClaimsOverlay, DataModel, FnOrigin, FunctionRow, IdxFile, ImportRow,
    PublishMode, SegKind as RenderSegKind, SegPerms, SegmentRow, StrEncoding, StringRow,
    WorkspaceFacts, XrefKind as RenderXrefKind, XrefRow, idx_manifest_entries,
    publish_fn_file_batch, publish_idx_files_cached, render_function_asm, render_function_c,
    render_idx_files, sync_dir_data, write_atomic_synced_data,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::util::{SnapshotError, ensure_dir_mode, publish_sqlite_snapshot};

/// Default rate-limit interval for `<state>/ws/<slice>/facts.db` publication (§4.2: 250 ms).
pub const DEFAULT_FACTS_PUBLISH_INTERVAL: Duration = Duration::from_millis(250);

/// Authoritative DDL for `facts.db` matching BOTH `lyse-cli/src/db.rs` AND `tests/perf/queries.sql`.
const FACTS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS seg (
    va INTEGER PRIMARY KEY,
    size INTEGER NOT NULL,
    file_off INTEGER NOT NULL,
    file_size INTEGER NOT NULL,
    perm TEXT NOT NULL,
    kind TEXT NOT NULL,
    slice_off INTEGER NOT NULL,
    name TEXT
);

CREATE TABLE IF NOT EXISTS fn (
    entry_va INTEGER PRIMARY KEY,
    size INTEGER NOT NULL,
    name TEXT NOT NULL,
    lib INTEGER NOT NULL DEFAULT 0,
    n_blocks INTEGER NOT NULL DEFAULT 0,
    fn_hash_ver INTEGER NOT NULL DEFAULT 1,
    fn_hash TEXT NOT NULL,
    fn_hash_alg TEXT NOT NULL,
    fn_content_hash TEXT NOT NULL,
    c_need_gen INTEGER NOT NULL DEFAULT 1,
    asm_need_gen INTEGER NOT NULL DEFAULT 1,
    engine TEXT NOT NULL,
    sym TEXT,
    flags INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_fn_lib_entry
    ON fn(lib, entry_va);

CREATE INDEX IF NOT EXISTS idx_fn_hash
    ON fn(fn_hash_ver, fn_hash);

CREATE TABLE IF NOT EXISTS call (
    caller_va INTEGER NOT NULL,
    site_va INTEGER NOT NULL,
    callee_va INTEGER NOT NULL,
    kind TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_call_callee_site
    ON call(callee_va, site_va);

CREATE INDEX IF NOT EXISTS idx_call_caller_site
    ON call(caller_va, site_va);

CREATE TABLE IF NOT EXISTS xref (
    from_va INTEGER NOT NULL,
    to_va INTEGER NOT NULL,
    fn_va INTEGER NOT NULL,
    kind TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_xref_to_from
    ON xref(to_va, from_va);

CREATE INDEX IF NOT EXISTS idx_xref_fn_from
    ON xref(fn_va, from_va);

CREATE TABLE IF NOT EXISTS str (
    va INTEGER PRIMARY KEY,
    file_off INTEGER NOT NULL,
    len INTEGER NOT NULL,
    byte_len INTEGER NOT NULL,
    enc TEXT NOT NULL,
    handle TEXT NOT NULL,
    blob_rel TEXT
);

CREATE INDEX IF NOT EXISTS idx_str_handle
    ON str(handle);

CREATE TABLE IF NOT EXISTS imp (
    slot_va INTEGER PRIMARY KEY,
    stub_va INTEGER NOT NULL,
    lib TEXT,
    sym TEXT NOT NULL,
    handle TEXT NOT NULL,
    safe_token TEXT,
    ordinal INTEGER NOT NULL DEFAULT 0,
    file_off INTEGER NOT NULL DEFAULT 0,
    len INTEGER NOT NULL DEFAULT 0,
    byte_len INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_imp_sym
    ON imp(sym);

CREATE INDEX IF NOT EXISTS idx_imp_handle
    ON imp(handle);

CREATE TABLE IF NOT EXISTS sym (
    handle TEXT PRIMARY KEY,
    va INTEGER,
    file_off INTEGER NOT NULL,
    byte_len INTEGER NOT NULL,
    safe_token TEXT
);

CREATE INDEX IF NOT EXISTS idx_sym_va
    ON sym(va);

CREATE TABLE IF NOT EXISTS type (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    size INTEGER NOT NULL,
    name TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_type_name
    ON type(name);

CREATE TABLE IF NOT EXISTS mobile_fact (
    idx INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    handle TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fn_imm (
    fn_va INTEGER NOT NULL,
    insn_va INTEGER NOT NULL,
    val INTEGER NOT NULL,
    width INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fn_imm_val ON fn_imm(val, fn_va);
CREATE INDEX IF NOT EXISTS idx_fn_imm_fn ON fn_imm(fn_va, insn_va);

CREATE TABLE IF NOT EXISTS fn_algo (
    fn_va INTEGER NOT NULL,
    tag TEXT NOT NULL,
    hits INTEGER NOT NULL,
    total INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fn_algo_tag ON fn_algo(tag, fn_va);
CREATE INDEX IF NOT EXISTS idx_fn_algo_fn ON fn_algo(fn_va);

CREATE TABLE IF NOT EXISTS fn_profile (
    fn_va INTEGER PRIMARY KEY,
    n_loops INTEGER NOT NULL,
    n_mul INTEGER NOT NULL,
    n_rot INTEGER NOT NULL,
    n_xor INTEGER NOT NULL,
    n_tbl INTEGER NOT NULL,
    n_simd INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS fn_bounds (
    fn_va INTEGER PRIMARY KEY,
    frame_bytes INTEGER NOT NULL,
    buf_slot_off INTEGER NOT NULL,
    buf_slot_bytes INTEGER NOT NULL,
    guard_arg INTEGER NOT NULL,
    guard_kind TEXT NOT NULL,
    guard_lo INTEGER NOT NULL,
    guard_hi INTEGER NOT NULL,
    sink_kind TEXT NOT NULL,
    verdict TEXT NOT NULL
);
"#;

/// Private token-stream cache DDL (stored strictly in `<state>/daemon/ws/<slice>/tokens.db`,
/// never published into `ws/<slice>/facts.db`).
const TOKENS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS fn_tokens (
    entry_va INTEGER NOT NULL,
    kind TEXT NOT NULL,
    engine TEXT NOT NULL,
    frame BLOB NOT NULL,
    PRIMARY KEY (entry_va, kind)
);
"#;

/// Errors produced by [`WorkspaceStore`] and `INV-DB-5` validation.
#[derive(Debug)]
pub enum FactsError {
    Io(io::Error),
    Sqlite(rusqlite::Error),
    Render(lyse_render::RenderError),
    Manifest(lyse_proto::manifest::ManifestError),
    Wire(lyse_proto::wire::WireError),
    /// `INV-DB-5`: rejected a `TEXT` cell containing non-allowlisted / raw target text.
    DisallowedTextCell(String),
    NotFound,
}

impl fmt::Display for FactsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "facts store I/O error: {e}"),
            Self::Sqlite(e) => write!(f, "facts store SQLite error: {e}"),
            Self::Render(e) => write!(f, "render error: {e}"),
            Self::Manifest(e) => write!(f, "manifest error: {e}"),
            Self::Wire(e) => write!(f, "token codec error: {e}"),
            Self::DisallowedTextCell(v) => {
                write!(f, "INV-DB-5 violation: disallowed TEXT cell value: {v:?}")
            }
            Self::NotFound => f.write_str("function or workspace record not found"),
        }
    }
}

impl std::error::Error for FactsError {}

impl From<io::Error> for FactsError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rusqlite::Error> for FactsError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

impl From<lyse_render::RenderError> for FactsError {
    fn from(e: lyse_render::RenderError) -> Self {
        Self::Render(e)
    }
}

impl From<lyse_proto::manifest::ManifestError> for FactsError {
    fn from(e: lyse_proto::manifest::ManifestError) -> Self {
        Self::Manifest(e)
    }
}

impl From<lyse_proto::wire::WireError> for FactsError {
    fn from(e: lyse_proto::wire::WireError) -> Self {
        Self::Wire(e)
    }
}

impl From<SnapshotError> for FactsError {
    fn from(e: SnapshotError) -> Self {
        match e {
            SnapshotError::Io(io) => Self::Io(io),
            SnapshotError::Sqlite(sq) => Self::Sqlite(sq),
        }
    }
}

/// Strict `INV-DB-5` validator for every `TEXT` cell inserted into `facts.db`.
///
/// Accepts ONLY:
/// 1. Canonical handles (`str@<loc>#<hash>`, `sym@<loc>#<hash>`).
/// 2. Entries of `lyse_proto::token::SAFE_TOKENS`.
/// 3. Closed schema enum names, permission flags (`rwx`), meta keys, canonical `SliceId`,
///    or host-generated synthetic identifiers (`sub_<hex>`, `dat_<hex>`, `type_<dec>`).
/// 4. Numeric strings (unsigned decimal, `0x<hex>`, or 64-char lowercase hex SHA-256).
pub fn validate_facts_text_cell(val: &str) -> Result<(), FactsError> {
    if is_valid_handle_str(val) {
        return Ok(());
    }
    if SAFE_TOKENS.contains(&val) {
        return Ok(());
    }
    if is_allowed_enum_or_meta_key(val) {
        return Ok(());
    }
    if is_host_synthetic_ident(val) {
        return Ok(());
    }
    if is_numeric_or_sha256(val) {
        return Ok(());
    }
    if val.parse::<SliceId>().is_ok() {
        return Ok(());
    }
    Err(FactsError::DisallowedTextCell(val.to_string()))
}

/// `INV-DB-5` for `fn.sym` and `sym.handle`: a canonical `sym@` handle and nothing else.
pub fn validate_sym_handle_cell(val: &str) -> Result<(), FactsError> {
    if val.starts_with("sym@") && is_valid_handle_str(val) {
        Ok(())
    } else {
        Err(FactsError::DisallowedTextCell(val.to_string()))
    }
}

fn is_allowed_enum_or_meta_key(val: &str) -> bool {
    if matches!(
        val,
        // meta keys
        "gen"
            | "slice_sha256"
            | "binary_sha256"
            | "slice_id"
            | "format"
            | "claims_seq"
            | "tier"
            // mobile container meta keys
            | "container_kind"
            | "container_sha256"
            | "container_entries"
            | "container_badpack_flags"
            | "container_signing_mask"
            | "dex_count"
            | "dex_classes"
            | "dex_methods"
            | "axml_permissions"
            | "axml_components"
            | "arsc_entries"
            | "info_plist_present"
            | "entitlements_count"
            | "objc_classes"
            | "objc_methods"
            | "swift_types"
            | "code_sig_flags"
            | "embedded_slice_count"
            | "container_package_sha256"
            | "slice_basename_sha256"
            // mobile container closed enum values & mobile_fact kinds
            | "apk"
            | "ipa"
            | "mobile_handle"
            | "embedded_slice"
            // seg kinds
            | "code"
            | "text"
            | "rodata"
            | "data"
            | "bss"
            | "got"
            | "stubs"
            | "other"
            // call kinds
            | "direct"
            | "indirect"
            | "tail"
            | "import"
            // xref kinds
            | "read"
            | "write"
            | "addr"
            | "call"
            | "branch"
            | "jump"
            | "str"
            // str encodings
            | "ascii"
            | "utf8"
            | "utf16le"
            | "utf16be"
            // type kinds
            | "struct"
            | "union"
            | "enum"
            // engines
            | "lyse-disasm"
            | "kuna"
            | "ghidra"
            // fn hash algs
            | "lyse-fnhash-v1"
            | "range-v1"
            // isolation tiers
            | "microvm-strict"
            | "process-jailed-degraded"
    ) {
        return true;
    }
    // V10 Wave 2 closed labels: `fn_algo.tag`, `fn_bounds.guard_kind` / `sink_kind` /
    // `verdict`. Each comes only from its enum's `as_str()`.
    if AlgoTag::ALL.iter().any(|t| t.as_str() == val)
        || BoundsGuardKind::ALL.iter().any(|k| k.as_str() == val)
        || BoundsSinkKind::ALL.iter().any(|k| k.as_str() == val)
        || BoundsVerdict::ALL.iter().any(|v| v.as_str() == val)
    {
        return true;
    }
    // Target format ISAs: every closed `TargetFormatIsa` value, so new capability rows
    // (`elf-x86`, `elf-arm32`, `pe-x86`, `elf-riscv64`, `elf-riscv32`, `elf-mips`) ingest.
    if TargetFormatIsa::ALL.iter().any(|f| f.as_str() == val) {
        return true;
    }

    // 3-char Unix segment permission string (`rwx`, `r-x`, `---`, etc.)
    let b = val.as_bytes();
    if b.len() == 3
        && (b[0] == b'r' || b[0] == b'-')
        && (b[1] == b'w' || b[1] == b'-')
        && (b[2] == b'x' || b[2] == b'-')
    {
        return true;
    }

    false
}

fn is_host_synthetic_ident(val: &str) -> bool {
    if let Some(hex) = val
        .strip_prefix("sub_")
        .or_else(|| val.strip_prefix("dat_"))
    {
        return !hex.is_empty()
            && hex.len() <= 16
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    }
    if let Some(dec) = val.strip_prefix("type_") {
        return !dec.is_empty() && dec.len() <= 10 && dec.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn is_numeric_or_sha256(val: &str) -> bool {
    if val.is_empty() {
        return false;
    }
    if val.len() <= 20 && val.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(hex) = val.strip_prefix("0x") {
        return !hex.is_empty()
            && hex.len() <= 16
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    }
    if val.len() == 64 && val.parse::<Sha256>().is_ok() {
        return true;
    }
    false
}

/// Cached token stream retrieved from `tokens.db`.
#[derive(Debug, Clone)]
pub struct CachedTokens {
    pub entry_va: u64,
    pub kind: FnRenderKind,
    pub engine: RenderEngine,
    pub tokens: Vec<Token>,
}

/// Manages one slice workspace's private `facts.db` / `tokens.db` and published `ws/<slice>/`.
pub struct WorkspaceStore {
    slice_sha256: SliceSha256,
    private_dir: PathBuf,
    pub_dir: PathBuf,
    conn: Connection,
    tokens_conn: Connection,
    publish_min_interval: Duration,
    last_published_at: Option<Instant>,
    pending_publish: bool,
    generation: u64,
    claims_seq: u64,
    target_format: Option<TargetFormatIsa>,
    /// SHA-256 of each `idx/*.tsv` last published by this store, so an unchanged file
    /// is not rewritten (`publish_idx_files_cached`).
    last_idx_hashes: HashMap<String, [u8; 32]>,
}

/// Add `fn.sym` and `fn.flags` to a private `facts.db` created before those columns
/// existed. `CREATE TABLE IF NOT EXISTS` never alters an existing table.
///
/// Legacy rows get `flags = 0` (no landmark known) until the slice is re-indexed.
fn migrate_facts_schema(conn: &Connection) -> Result<(), FactsError> {
    let mut has_sym = false;
    let mut has_flags = false;
    {
        let mut stmt = conn.prepare("PRAGMA table_info(fn)")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            match r.get::<_, String>(1)?.as_str() {
                "sym" => has_sym = true,
                "flags" => has_flags = true,
                _ => {}
            }
        }
    }
    if !has_sym {
        conn.execute_batch("ALTER TABLE fn ADD COLUMN sym TEXT")?;
    }
    if !has_flags {
        // INV-DB-5: an INTEGER bitmask, never TEXT. Labels are rendered by the host.
        conn.execute_batch("ALTER TABLE fn ADD COLUMN flags INTEGER NOT NULL DEFAULT 0")?;
    }
    Ok(())
}

impl WorkspaceStore {
    /// Open or initialize the workspace for `slice_sha256`.
    ///
    /// Creates `<state>/daemon/ws/<slice>/` (`0700`), `<state>/ws/<slice>/` (`0755`),
    /// `idx/`, `fn/`, `blob/` (`0755`), and `out/` (`1770` via `mkdir` + `chmod`, NEVER opened
    /// per `INV-FS-2`).
    pub fn open(
        state_dir: &Path,
        slice_sha256: SliceSha256,
        publish_min_interval: Duration,
    ) -> Result<Self, FactsError> {
        let slice_str = slice_sha256.to_string();
        let daemon_ws_root = state_dir.join("daemon").join("ws");
        ensure_dir_mode(&daemon_ws_root, 0o700)?;
        let private_dir = daemon_ws_root.join(&slice_str);
        ensure_dir_mode(&private_dir, 0o700)?;

        let ws_root = state_dir.join("ws");
        ensure_dir_mode(&ws_root, 0o755)?;
        let pub_dir = ws_root.join(&slice_str);
        ensure_dir_mode(&pub_dir, 0o755)?;
        ensure_dir_mode(&pub_dir.join("idx"), 0o755)?;
        ensure_dir_mode(&pub_dir.join("fn"), 0o755)?;
        ensure_dir_mode(&pub_dir.join("blob"), 0o755)?;

        // INV-FS-2: create `ws/<slice>/out/` with sticky group-writable mode `1770`
        // using `mkdir` + `chmod` ONLY. Never open any file or handle inside `out/`.
        let out_dir = pub_dir.join("out");
        match fs::create_dir(&out_dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(FactsError::Io(e)),
        }
        let _ = fs::set_permissions(&out_dir, Permissions::from_mode(0o1770));

        let facts_db = private_dir.join("facts.db");
        let conn = Connection::open_with_flags(
            &facts_db,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;",
        )?;
        conn.execute_batch(FACTS_SCHEMA_SQL)?;
        migrate_facts_schema(&conn)?;

        let tokens_db = private_dir.join("tokens.db");
        let tokens_conn = Connection::open_with_flags(
            &tokens_db,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        tokens_conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;",
        )?;
        tokens_conn.execute_batch(TOKENS_SCHEMA_SQL)?;

        let existing_gen: u64 = conn
            .query_row("SELECT value FROM meta WHERE key = 'gen'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        let existing_claims_seq: u64 = conn
            .query_row("SELECT value FROM meta WHERE key = 'claims_seq'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        let existing_format: Option<TargetFormatIsa> = conn
            .query_row("SELECT value FROM meta WHERE key = 'format'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .and_then(|s| s.parse::<TargetFormatIsa>().ok());

        Ok(Self {
            slice_sha256,
            private_dir,
            pub_dir,
            conn,
            tokens_conn,
            publish_min_interval,
            last_published_at: None,
            pending_publish: false,
            generation: existing_gen,
            claims_seq: existing_claims_seq,
            target_format: existing_format,
            last_idx_hashes: HashMap::new(),
        })
    }

    pub fn slice_sha256(&self) -> SliceSha256 {
        self.slice_sha256
    }

    pub fn private_dir(&self) -> &Path {
        &self.private_dir
    }

    pub fn pub_dir(&self) -> &Path {
        &self.pub_dir
    }

    pub fn fn_dir(&self) -> PathBuf {
        self.pub_dir.join("fn")
    }

    pub fn idx_dir(&self) -> PathBuf {
        self.pub_dir.join("idx")
    }

    pub fn published_facts_path(&self) -> PathBuf {
        self.pub_dir.join("facts.db")
    }

    pub fn manifest_path(&self) -> PathBuf {
        self.pub_dir.join("MANIFEST")
    }

    pub fn current_generation(&self) -> u64 {
        self.generation
    }

    pub fn current_claims_seq(&self) -> u64 {
        self.claims_seq
    }

    pub fn target_format(&self) -> Option<TargetFormatIsa> {
        self.target_format
    }

    pub fn lookup_meta(&self, key: &str) -> Result<Option<String>, FactsError> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn binary_sha256(&self) -> Result<Option<BinarySha256>, FactsError> {
        Ok(self
            .lookup_meta("binary_sha256")?
            .and_then(|s| s.parse::<BinarySha256>().ok()))
    }

    pub fn slice_id(&self) -> Result<Option<SliceId>, FactsError> {
        Ok(self
            .lookup_meta("slice_id")?
            .and_then(|s| s.parse::<SliceId>().ok()))
    }

    /// Return the originating mobile container `(kind, binary_sha256)` stored in `meta`, if
    /// this workspace was ingested from an `.apk` or `.ipa`.
    pub fn container_info(&self) -> Result<Option<(ContainerKind, BinarySha256)>, FactsError> {
        let Some(kind_s) = self.lookup_meta("container_kind")? else {
            return Ok(None);
        };
        let kind = match kind_s.as_str() {
            "apk" => ContainerKind::Apk,
            "ipa" => ContainerKind::Ipa,
            _ => return Ok(None),
        };
        let Some(sha_s) = self.lookup_meta("container_sha256")? else {
            return Ok(None);
        };
        let Ok(sha) = sha_s.parse::<BinarySha256>() else {
            return Ok(None);
        };
        Ok(Some((kind, sha)))
    }

    /// Return the SHA-256 of the mobile container's package name (`meta.container_package_sha256`),
    /// if recorded for this workspace.
    pub fn container_package_sha256(&self) -> Result<Option<Sha256>, FactsError> {
        Ok(self
            .lookup_meta("container_package_sha256")?
            .and_then(|s| s.parse::<Sha256>().ok()))
    }

    /// Return the SHA-256 of the extracted native slice's basename (`meta.slice_basename_sha256`),
    /// if recorded for this workspace.
    pub fn slice_basename_sha256(&self) -> Result<Option<Sha256>, FactsError> {
        Ok(self
            .lookup_meta("slice_basename_sha256")?
            .and_then(|s| s.parse::<Sha256>().ok()))
    }

    /// Return the authoritative `(binary_sha256, slice_id, slice_sha256)` stored in this
    /// workspace's `facts.db` `meta` table (created from `SampleStore` + `SliceScan`).
    pub fn workspace_identity(
        &self,
    ) -> Result<Option<(BinarySha256, SliceId, SliceSha256)>, FactsError> {
        let Some(binary_sha256) = self.binary_sha256()? else {
            return Ok(None);
        };
        let Some(slice_id) = self.slice_id()? else {
            return Ok(None);
        };
        let Some(slice_s) = self.lookup_meta("slice_sha256")? else {
            return Ok(None);
        };
        let Ok(stored_slice) = slice_s.parse::<SliceSha256>() else {
            return Ok(None);
        };
        if stored_slice != self.slice_sha256 {
            return Ok(None);
        }
        Ok(Some((binary_sha256, slice_id, stored_slice)))
    }

    /// Look up the authoritative `(fn_hash_ver, fn_content_hash)` for `entry_va` from `fn`.
    pub fn fn_content_hash(&self, entry_va: u64) -> Result<Option<FnContentHash>, FactsError> {
        let row: Option<(i64, String)> = self
            .conn
            .query_row(
                "SELECT fn_hash_ver, fn_content_hash FROM fn WHERE entry_va = ?1",
                params![entry_va as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((ver, hash_hex)) = row else {
            return Ok(None);
        };
        let Some(alg) = u8::try_from(ver).ok().and_then(FnHashAlg::from_u8) else {
            return Ok(None);
        };
        let Ok(hash) = hash_hex.parse::<Sha256>() else {
            return Ok(None);
        };
        Ok(Some(FnContentHash { alg, hash }))
    }

    pub fn data_model(&self) -> Result<DataModel, FactsError> {
        let fmt = self.lookup_meta("format")?;
        Ok(fmt
            .and_then(|s| s.parse::<TargetFormatIsa>().ok())
            .map_or(DataModel::Lp64, DataModel::for_target))
    }

    pub fn has_function(&self, entry_va: u64) -> Result<bool, FactsError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM fn WHERE entry_va = ?1",
                params![entry_va as i64],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn is_library_function(&self, entry_va: u64) -> Result<Option<bool>, FactsError> {
        let row: Option<i64> = self
            .conn
            .query_row(
                "SELECT lib FROM fn WHERE entry_va = ?1",
                params![entry_va as i64],
                |r| r.get(0),
            )
            .optional()?;
        Ok(row.map(|v| v != 0))
    }

    /// Populate workspace facts from a validated Zone 2A `T0T1Facts` result, render all
    /// `.asm` files and `idx/*.tsv` files, and atomically publish the next generation
    /// (`INV-DB-5`, `INV-GEN-1`, `INV-OUT-2`).
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_t0_t1_and_publish(
        &mut self,
        binary_sha256: BinarySha256,
        slice_id: SliceId,
        facts: &T0T1Facts,
        overlay: &ClaimsOverlay,
        claims_seq: u64,
        tier: IsolationTier,
    ) -> Result<Manifest, FactsError> {
        let next_gen = self.generation + 1;
        let effective_claims_seq = claims_seq.max(self.claims_seq);

        // Pre-validate every TEXT value against INV-DB-5 before modifying SQLite.
        let slice_hex = self.slice_sha256.to_string();
        let bin_hex = binary_sha256.to_string();
        let slice_id_str = slice_id.to_string();
        let format_str = facts.format.as_str();
        let tier_str = tier.as_str();
        let gen_str = next_gen.to_string();
        let cseq_str = effective_claims_seq.to_string();

        for s in [
            slice_hex.as_str(),
            bin_hex.as_str(),
            slice_id_str.as_str(),
            format_str,
            tier_str,
            gen_str.as_str(),
            cseq_str.as_str(),
        ] {
            validate_facts_text_cell(s)?;
        }

        // Build function range lookup so calls/xrefs map `site_va`/`from_va` to containing `entry_va`.
        let mut fn_spans: Vec<(u64, u64)> = facts
            .fns
            .iter()
            .map(|f| (f.entry_va, f.entry_va.saturating_add(f.size.max(1))))
            .collect();
        fn_spans.sort_by_key(|&(start, _)| start);

        // Insert into private `facts.db` inside a single transaction.
        {
            let tx = self.conn.unchecked_transaction()?;
            tx.execute_batch(
                "DELETE FROM seg; DELETE FROM fn; DELETE FROM call;
                 DELETE FROM xref; DELETE FROM str; DELETE FROM imp; DELETE FROM sym;
                 DELETE FROM fn_imm; DELETE FROM fn_algo; DELETE FROM fn_profile;
                 DELETE FROM fn_bounds;",
            )?;

            set_meta_in_tx(&tx, "gen", &gen_str)?;
            set_meta_in_tx(&tx, "slice_sha256", &slice_hex)?;
            set_meta_in_tx(&tx, "binary_sha256", &bin_hex)?;
            set_meta_in_tx(&tx, "slice_id", &slice_id_str)?;
            set_meta_in_tx(&tx, "format", format_str)?;
            set_meta_in_tx(&tx, "claims_seq", &cseq_str)?;
            set_meta_in_tx(&tx, "tier", tier_str)?;

            {
                let mut stmt = tx.prepare(
                    "INSERT OR REPLACE INTO seg(va, size, file_off, file_size, perm, kind, slice_off, name)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
                )?;
                for seg in &facts.segs {
                    let perm = seg_perms_string(seg.perms);
                    let kind = wire_seg_kind_str(seg.kind);
                    validate_facts_text_cell(&perm)?;
                    validate_facts_text_cell(kind)?;
                    stmt.execute(params![
                        seg.va as i64,
                        seg.size as i64,
                        seg.file_off as i64,
                        seg.file_size as i64,
                        &perm,
                        kind,
                        seg.slice_offset as i64,
                    ])?;
                }
            }

            {
                let mut stmt = tx.prepare(
                    "INSERT OR REPLACE INTO fn(
                        entry_va, size, name, lib, n_blocks, fn_hash_ver, fn_hash,
                        fn_hash_alg, fn_content_hash, c_need_gen, asm_need_gen, engine, sym,
                        flags
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                )?;
                let eng = RenderEngine::LyseDisasm.as_str();
                validate_facts_text_cell(eng)?;
                for f in &facts.fns {
                    // Library signature name first, then the allowlisted symbol name, else
                    // the host default. `lib` comes from `is_lib` only: a symbol match such
                    // as `main` or `_start` never marks a function as library code.
                    let name = f
                        .lib_safe_token
                        .or(f.sym_safe_token)
                        .and_then(safe_token_name)
                        .map_or_else(|| format!("sub_{:x}", f.entry_va), str::to_string);
                    let sym = f.sym.map(|h| h.to_string());
                    let alg_str = f.fn_content_hash.alg.as_str();
                    let hash_hex = f.fn_content_hash.hash.to_hex();
                    validate_facts_text_cell(&name)?;
                    if let Some(h) = &sym {
                        validate_sym_handle_cell(h)?;
                    }
                    validate_facts_text_cell(alg_str)?;
                    validate_facts_text_cell(&hash_hex)?;

                    stmt.execute(params![
                        f.entry_va as i64,
                        f.size as i64,
                        &name,
                        i64::from(f.is_lib),
                        f.block_count as i64,
                        f.fn_content_hash.alg as i64,
                        &hash_hex,
                        alg_str,
                        &hash_hex,
                        next_gen as i64,
                        next_gen as i64,
                        eng,
                        sym.as_deref(),
                        // The wire decoder already rejects unknown bits; mask again so
                        // `facts.db` only ever holds defined `FN_FLAG_*` bits.
                        i64::from(f.flags & FN_FLAGS_KNOWN),
                    ])?;
                }
            }

            {
                let mut stmt = tx.prepare(
                    "INSERT INTO call(caller_va, site_va, callee_va, kind)
                     VALUES (?1, ?2, ?3, ?4)",
                )?;
                for c in &facts.calls {
                    let caller = find_containing_fn(&fn_spans, c.from_va).unwrap_or(0);
                    let kind = call_kind_str(c.kind);
                    validate_facts_text_cell(kind)?;
                    stmt.execute(params![
                        caller as i64,
                        c.from_va as i64,
                        c.to_va as i64,
                        kind,
                    ])?;
                }
            }

            {
                let mut stmt = tx.prepare(
                    "INSERT INTO xref(from_va, to_va, fn_va, kind)
                     VALUES (?1, ?2, ?3, ?4)",
                )?;
                for x in &facts.xrefs {
                    let fn_va = find_containing_fn(&fn_spans, x.from_va).unwrap_or(0);
                    let kind = wire_xref_kind_str(x.kind);
                    validate_facts_text_cell(kind)?;
                    stmt.execute(params![
                        x.from_va as i64,
                        x.to_va as i64,
                        fn_va as i64,
                        kind,
                    ])?;
                }
            }

            {
                let mut stmt = tx.prepare(
                    "INSERT OR IGNORE INTO str(va, file_off, len, byte_len, enc, handle, blob_rel)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
                )?;
                for s in &facts.strs {
                    let handle_str = s.handle.to_string();
                    let enc = "utf8";
                    validate_facts_text_cell(&handle_str)?;
                    validate_facts_text_cell(enc)?;
                    let va_key = s.va.unwrap_or(s.file_off);
                    stmt.execute(params![
                        va_key as i64,
                        s.file_off as i64,
                        s.len as i64,
                        s.len as i64,
                        enc,
                        &handle_str,
                    ])?;
                }
            }

            {
                let mut stmt = tx.prepare(
                    "INSERT OR REPLACE INTO imp(
                        slot_va, stub_va, lib, sym, handle, safe_token, ordinal, file_off, len, byte_len
                     ) VALUES (?1, ?2, NULL, ?3, ?4, ?5, 0, ?6, ?7, ?7)",
                )?;
                for imp in &facts.imps {
                    let handle_str = imp.handle.to_string();
                    validate_facts_text_cell(&handle_str)?;
                    let safe_tok = imp.safe_token.and_then(safe_token_name);
                    if let Some(st) = safe_tok {
                        validate_facts_text_cell(st)?;
                    }
                    stmt.execute(params![
                        imp.va as i64,
                        imp.stub_va.unwrap_or(imp.va) as i64,
                        &handle_str,
                        &handle_str,
                        safe_tok,
                        imp.file_off as i64,
                        i64::from(imp.byte_len),
                    ])?;
                }
            }

            {
                let mut stmt = tx.prepare(
                    "INSERT OR REPLACE INTO sym(handle, va, file_off, byte_len, safe_token)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )?;
                for sym in &facts.syms {
                    let handle_str = sym.handle.to_string();
                    validate_sym_handle_cell(&handle_str)?;
                    let safe_tok = sym.safe_token.and_then(safe_token_name);
                    if let Some(st) = safe_tok {
                        validate_facts_text_cell(st)?;
                    }
                    stmt.execute(params![
                        &handle_str,
                        sym.va.map(|v| v as i64),
                        sym.file_off as i64,
                        i64::from(sym.byte_len),
                        safe_tok,
                    ])?;
                }
            }

            insert_fn_semantics(&tx, facts)?;

            tx.commit()?;
        }
        self.target_format = Some(facts.format);

        // Persist ASM token streams into private `tokens.db` and render `fn/0x<va>.asm` (INV-GEN-1 Step 1).
        let fn_dir = self.fn_dir();
        {
            let tx = self.tokens_conn.unchecked_transaction()?;
            tx.execute("DELETE FROM fn_tokens WHERE kind = 'asm'", [])?;
            {
                let mut stmt = tx.prepare(
                    "INSERT OR REPLACE INTO fn_tokens(entry_va, kind, engine, frame)
                     VALUES (?1, 'asm', ?2, ?3)",
                )?;
                for stream in &facts.asm_streams {
                    let frame = WorkerResponse::DecompileResult {
                        entry_va: stream.entry_va,
                        engine: RenderEngine::LyseDisasm,
                        tokens: stream.tokens.clone(),
                    }
                    .encode_frame()?;
                    stmt.execute(params![
                        stream.entry_va as i64,
                        RenderEngine::LyseDisasm.as_str(),
                        &frame,
                    ])?;
                }
            }
            tx.commit()?;
        }

        // Every `fn/*.asm` is renamed into place (immediately readable), then `fn/` is
        // synced once for the whole batch instead of twice per file (INV-GEN-1 Step 1).
        for stream in &facts.asm_streams {
            let header = FnFileHeader {
                generation: next_gen,
                entry_va: stream.entry_va,
                kind: FnRenderKind::Asm,
                engine: RenderEngine::LyseDisasm,
            };
            let rendered = render_function_asm(&header, &stream.tokens, overlay)?;
            publish_fn_file_batch(&fn_dir, &header, &rendered)?;
        }
        if !facts.asm_streams.is_empty() {
            sync_dir_data(&fn_dir)?;
        }

        self.publish_generation_inner(next_gen, overlay, effective_claims_seq, tier, true)
    }

    /// Record closed mobile container metadata and handle facts (`meta` + `mobile_fact`) on an
    /// existing workspace (e.g. an extracted native `.so` or Mach-O slice from an `.apk` or `.ipa`)
    /// and atomically publish `facts.db` and `MANIFEST` (`INV-DB-5`, `INV-GEN-1`).
    pub fn record_mobile_container_facts(
        &mut self,
        container_sha256: BinarySha256,
        facts: &MobileContainerFacts,
        slice_basename_sha256: Option<Sha256>,
        claims_seq: u64,
        tier: IsolationTier,
    ) -> Result<(), FactsError> {
        let next_gen = self.generation + 1;
        let effective_claims_seq = claims_seq.max(self.claims_seq);
        let gen_str = next_gen.to_string();
        let cseq_str = effective_claims_seq.to_string();
        let tier_str = tier.as_str();
        validate_facts_text_cell(&gen_str)?;
        validate_facts_text_cell(&cseq_str)?;
        validate_facts_text_cell(tier_str)?;

        {
            let tx = self.conn.unchecked_transaction()?;
            set_meta_in_tx(&tx, "gen", &gen_str)?;
            set_meta_in_tx(&tx, "claims_seq", &cseq_str)?;
            set_meta_in_tx(&tx, "tier", tier_str)?;
            write_mobile_container_facts_in_tx(
                &tx,
                container_sha256,
                facts,
                slice_basename_sha256,
            )?;
            tx.commit()?;
        }
        self.generation = next_gen;
        self.claims_seq = effective_claims_seq;

        // Preserve previously published `idx/*.tsv` manifest entries (which may include active
        // claims overlays); if no `MANIFEST` exists yet, render and publish `idx/` first.
        let idx_entries = match fs::read_to_string(self.manifest_path())
            .ok()
            .and_then(|s| Manifest::parse(&s).ok())
        {
            Some(existing) if !existing.idx_files.is_empty() => existing.idx_files,
            _ => {
                let ws_facts = self.load_workspace_facts()?;
                let overlay = ClaimsOverlay::new(self.data_model().unwrap_or_default());
                let idx_files: Vec<IdxFile> = render_idx_files(&ws_facts, &overlay)?;
                let idx_dir = self.idx_dir();
                publish_idx_files_cached(&idx_dir, &idx_files, &mut self.last_idx_hashes)?;
                idx_manifest_entries(&idx_files, next_gen)
            }
        };

        let (app_fns, lib_fns, pseudocode_fns, asm_fns) = self.select_coverage_counts()?;
        let manifest = Manifest {
            manifest_version: MANIFEST_VERSION,
            slice_sha256: self.slice_sha256,
            generation: next_gen,
            claims_seq: effective_claims_seq,
            tier,
            app_fns,
            lib_fns,
            pseudocode_fns,
            asm_fns,
            idx_files: idx_entries,
        };

        // INV-GEN-1 Step 2: atomically publish `ws/<slice>/facts.db`.
        publish_sqlite_snapshot(&self.conn, &self.pub_dir, "facts.db")?;

        // INV-GEN-1 Step 3: atomically publish `ws/<slice>/MANIFEST`.
        let manifest_kv = manifest.to_kv_string()?;
        write_atomic_synced_data(
            &self.pub_dir,
            "MANIFEST",
            manifest_kv.as_bytes(),
            PublishMode::ReadOnly,
        )?;

        self.last_published_at = Some(Instant::now());
        self.pending_publish = false;
        Ok(())
    }

    /// Populate and publish a container-only workspace (e.g. a pure-DEX `.apk` with zero embedded
    /// native `.so` slices) with empty native tables, closed `mobile_fact` + `meta` rows, `idx/`
    /// files, `facts.db`, and atomic `MANIFEST` (`INV-DB-5`, `INV-GEN-1`).
    pub fn ingest_mobile_container_only_and_publish(
        &mut self,
        binary_sha256: BinarySha256,
        facts: &MobileContainerFacts,
        overlay: &ClaimsOverlay,
        claims_seq: u64,
        tier: IsolationTier,
    ) -> Result<(), FactsError> {
        let next_gen = self.generation + 1;
        let effective_claims_seq = claims_seq.max(self.claims_seq);
        let format = match facts.kind {
            ContainerKind::Apk => TargetFormatIsa::AndroidApk,
            ContainerKind::Ipa => TargetFormatIsa::IosIpa,
        };

        let slice_hex = self.slice_sha256.to_string();
        let bin_hex = binary_sha256.to_string();
        let slice_id_str = SliceId::Thin.to_string();
        let format_str = format.as_str();
        let tier_str = tier.as_str();
        let gen_str = next_gen.to_string();
        let cseq_str = effective_claims_seq.to_string();

        for s in [
            slice_hex.as_str(),
            bin_hex.as_str(),
            slice_id_str.as_str(),
            format_str,
            tier_str,
            gen_str.as_str(),
            cseq_str.as_str(),
        ] {
            validate_facts_text_cell(s)?;
        }

        {
            let tx = self.conn.unchecked_transaction()?;
            tx.execute_batch(
                "DELETE FROM seg; DELETE FROM fn; DELETE FROM call;
                 DELETE FROM xref; DELETE FROM str; DELETE FROM imp; DELETE FROM sym;
                 DELETE FROM fn_imm; DELETE FROM fn_algo; DELETE FROM fn_profile;
                 DELETE FROM fn_bounds;",
            )?;
            set_meta_in_tx(&tx, "gen", &gen_str)?;
            set_meta_in_tx(&tx, "slice_sha256", &slice_hex)?;
            set_meta_in_tx(&tx, "binary_sha256", &bin_hex)?;
            set_meta_in_tx(&tx, "slice_id", &slice_id_str)?;
            set_meta_in_tx(&tx, "format", format_str)?;
            set_meta_in_tx(&tx, "claims_seq", &cseq_str)?;
            set_meta_in_tx(&tx, "tier", tier_str)?;
            write_mobile_container_facts_in_tx(&tx, binary_sha256, facts, None)?;
            tx.commit()?;
        }
        self.target_format = Some(format);

        {
            let tx = self.tokens_conn.unchecked_transaction()?;
            tx.execute("DELETE FROM fn_tokens WHERE kind = 'asm'", [])?;
            tx.commit()?;
        }

        self.publish_generation_inner(next_gen, overlay, effective_claims_seq, tier, true)?;
        Ok(())
    }

    /// Store a decompiled C token stream (T2 `Kuna` or T3 `Ghidra`), render `fn/0x<va>.c`,
    /// update `fn.engine` (and `c_need_gen` when `raise_need_gen` is true), and atomically
    /// publish the next generation (`INV-GEN-1`).
    #[allow(clippy::too_many_arguments)]
    pub fn publish_decompiled_fn(
        &mut self,
        entry_va: u64,
        engine: RenderEngine,
        tokens: &[Token],
        overlay: &ClaimsOverlay,
        claims_seq: u64,
        tier: IsolationTier,
        raise_need_gen: bool,
        immediate: bool,
    ) -> Result<Manifest, FactsError> {
        if !self.has_function(entry_va)? {
            return Err(FactsError::NotFound);
        }
        self.publish_decompiled_fns_batch(
            engine,
            &[(entry_va, tokens)],
            overlay,
            claims_seq,
            tier,
            raise_need_gen,
            immediate,
        )
    }

    /// Store a batch of decompiled C token streams from one engine and publish them as ONE
    /// generation (`INV-GEN-1`):
    /// 1. cache every stream in private `tokens.db` (one transaction),
    /// 2. render each `fn/0x<va>.c` with `write_atomic_batch_file`, then sync `fn/` once,
    /// 3. update `fn.engine` (and `c_need_gen` when `raise_need_gen`) in one transaction,
    /// 4. one `publish_generation_inner` (`facts.db` snapshot, changed `idx/`, `MANIFEST`).
    ///
    /// Entries whose `entry_va` is not a known function, or whose token stream is empty,
    /// are skipped. Returns [`FactsError::NotFound`] when no entry remains.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_decompiled_fns_batch(
        &mut self,
        engine: RenderEngine,
        results: &[(u64, &[Token])],
        overlay: &ClaimsOverlay,
        claims_seq: u64,
        tier: IsolationTier,
        raise_need_gen: bool,
        immediate: bool,
    ) -> Result<Manifest, FactsError> {
        let mut seen = HashSet::new();
        let mut accepted: Vec<(u64, &[Token])> = Vec::with_capacity(results.len());
        for &(entry_va, tokens) in results {
            if tokens.is_empty() || !seen.insert(entry_va) || !self.has_function(entry_va)? {
                continue;
            }
            accepted.push((entry_va, tokens));
        }
        if accepted.is_empty() {
            return Err(FactsError::NotFound);
        }

        let next_gen = self.generation + 1;
        let eng_str = engine.as_str();
        validate_facts_text_cell(eng_str)?;

        // Render every file first so a render error publishes nothing.
        let mut rendered: Vec<(FnFileHeader, String)> = Vec::with_capacity(accepted.len());
        for &(entry_va, tokens) in &accepted {
            let header = FnFileHeader {
                generation: next_gen,
                entry_va,
                kind: FnRenderKind::C,
                engine,
            };
            let text = render_function_c(&header, tokens, overlay)?;
            rendered.push((header, text));
        }

        // Cache tokens in private `tokens.db` so future claim updates can re-render.
        {
            let tx = self.tokens_conn.unchecked_transaction()?;
            {
                let mut stmt = tx.prepare(
                    "INSERT OR REPLACE INTO fn_tokens(entry_va, kind, engine, frame)
                     VALUES (?1, 'c', ?2, ?3)",
                )?;
                for &(entry_va, tokens) in &accepted {
                    let frame = WorkerResponse::DecompileResult {
                        entry_va,
                        engine,
                        tokens: tokens.to_vec(),
                    }
                    .encode_frame()?;
                    stmt.execute(params![entry_va as i64, eng_str, &frame])?;
                }
            }
            tx.commit()?;
        }

        // INV-GEN-1 Step 1: publish every `fn/0x<va>.c` BEFORE `facts.db` & `MANIFEST`.
        let fn_dir = self.fn_dir();
        for (header, text) in &rendered {
            publish_fn_file_batch(&fn_dir, header, text)?;
        }
        sync_dir_data(&fn_dir)?;

        // Update `fn` rows in private `facts.db`.
        {
            let tx = self.conn.unchecked_transaction()?;
            {
                let mut stmt = if raise_need_gen {
                    tx.prepare("UPDATE fn SET engine = ?2, c_need_gen = ?3 WHERE entry_va = ?1")?
                } else {
                    tx.prepare("UPDATE fn SET engine = ?2 WHERE entry_va = ?1")?
                };
                for &(entry_va, _) in &accepted {
                    if raise_need_gen {
                        stmt.execute(params![entry_va as i64, eng_str, next_gen as i64])?;
                    } else {
                        stmt.execute(params![entry_va as i64, eng_str])?;
                    }
                }
            }
            tx.commit()?;
        }

        self.publish_generation_inner(next_gen, overlay, claims_seq, tier, immediate)
    }

    /// Re-render `fn/0x<va>.asm` from cached T1 tokens with the current `ClaimsOverlay`
    /// and publish the next generation (`INV-GEN-1`).
    pub fn rerender_fn_asm(
        &mut self,
        entry_va: u64,
        overlay: &ClaimsOverlay,
        claims_seq: u64,
        tier: IsolationTier,
    ) -> Result<Manifest, FactsError> {
        let cached = self
            .load_cached_tokens(entry_va, FnRenderKind::Asm)?
            .ok_or(FactsError::NotFound)?;
        let next_gen = self.generation + 1;
        let header = FnFileHeader {
            generation: next_gen,
            entry_va,
            kind: FnRenderKind::Asm,
            engine: cached.engine,
        };
        let rendered = render_function_asm(&header, &cached.tokens, overlay)?;
        let fn_dir = self.fn_dir();
        publish_fn_file_batch(&fn_dir, &header, &rendered)?;
        sync_dir_data(&fn_dir)?;
        self.publish_generation_inner(next_gen, overlay, claims_seq, tier, true)
    }

    /// Apply a claims update (`Claim`, `RetractClaim`, or `Check`) to the workspace:
    /// - Raises `c_need_gen` and `asm_need_gen` to the new generation `G` for affected functions
    ///   (`INV-GEN-2`).
    /// - Re-renders cached `fn/` files for affected functions at `gen = G` with the updated
    ///   `ClaimsOverlay` (if cached tokens exist).
    /// - Re-renders all `idx/*.tsv` files with the updated `ClaimsOverlay`.
    /// - Atomically publishes `facts.db` (`meta.gen = G`, `meta.claims_seq = claims_seq`) and
    ///   `MANIFEST` (`gen = G`, `claims_seq = claims_seq`) in exact `INV-GEN-1` order so
    ///   `INV-GEN-3` holds before the claim job transitions to `done`.
    pub fn apply_claims_and_publish(
        &mut self,
        affected_fn: Option<u64>,
        overlay: &ClaimsOverlay,
        claims_seq: u64,
        tier: IsolationTier,
        rerender_cached_fns: bool,
    ) -> Result<Manifest, FactsError> {
        let next_gen = self.generation + 1;

        // Collect affected functions to invalidate (`INV-GEN-2`).
        let affected_vas: Vec<u64> = match affected_fn {
            Some(va) => {
                self.conn.execute(
                    "UPDATE fn SET c_need_gen = ?2, asm_need_gen = ?2 WHERE entry_va = ?1",
                    params![va as i64, next_gen as i64],
                )?;
                vec![va]
            }
            None => {
                self.conn.execute(
                    "UPDATE fn SET c_need_gen = ?1, asm_need_gen = ?1",
                    params![next_gen as i64],
                )?;
                let mut stmt = self
                    .conn
                    .prepare("SELECT entry_va FROM fn ORDER BY entry_va ASC")?;
                let mut rows = stmt.query([])?;
                let mut vas = Vec::new();
                while let Some(r) = rows.next()? {
                    vas.push(r.get::<_, i64>(0)? as u64);
                }
                vas
            }
        };

        // Re-render any cached `fn/` files for affected functions at `gen = next_gen` (INV-GEN-1 Step 1).
        if rerender_cached_fns {
            let fn_dir = self.fn_dir();
            let mut wrote_any = false;
            for va in affected_vas {
                if let Some(cached_c) = self.load_cached_tokens(va, FnRenderKind::C)? {
                    let header = FnFileHeader {
                        generation: next_gen,
                        entry_va: va,
                        kind: FnRenderKind::C,
                        engine: cached_c.engine,
                    };
                    let rendered = render_function_c(&header, &cached_c.tokens, overlay)?;
                    publish_fn_file_batch(&fn_dir, &header, &rendered)?;
                    wrote_any = true;
                }
                if let Some(cached_asm) = self.load_cached_tokens(va, FnRenderKind::Asm)? {
                    let header = FnFileHeader {
                        generation: next_gen,
                        entry_va: va,
                        kind: FnRenderKind::Asm,
                        engine: cached_asm.engine,
                    };
                    let rendered = render_function_asm(&header, &cached_asm.tokens, overlay)?;
                    publish_fn_file_batch(&fn_dir, &header, &rendered)?;
                    wrote_any = true;
                }
            }
            if wrote_any {
                sync_dir_data(&fn_dir)?;
            }
        }

        self.publish_generation_inner(next_gen, overlay, claims_seq, tier, true)
    }

    /// Synchronize `MANIFEST.claims_seq` without invalidating rendered functions (e.g. after `Check`).
    pub fn sync_claims_seq_and_publish(
        &mut self,
        overlay: &ClaimsOverlay,
        claims_seq: u64,
        tier: IsolationTier,
    ) -> Result<Manifest, FactsError> {
        let next_gen = self.generation + 1;
        self.publish_generation_inner(next_gen, overlay, claims_seq, tier, true)
    }

    /// Flush a pending rate-limited publication immediately.
    pub fn flush_if_pending(
        &mut self,
        overlay: &ClaimsOverlay,
        claims_seq: u64,
        tier: IsolationTier,
    ) -> Result<Option<Manifest>, FactsError> {
        if !self.pending_publish {
            return Ok(None);
        }
        if let Some(last) = self.last_published_at
            && last.elapsed() < self.publish_min_interval
        {
            return Ok(None);
        }
        let g = self.generation;
        let m = self.publish_generation_inner(g, overlay, claims_seq, tier, true)?;
        Ok(Some(m))
    }

    /// Core `INV-GEN-1` publication pipeline:
    /// 1. Render and atomically publish `idx/*.tsv` (`0444`).
    /// 2. Update `meta` in private `facts.db` and atomically publish `ws/<slice>/facts.db`
    ///    (`VACUUM INTO`, rollback-journal, `0444`, `rename()`).
    /// 3. Compute exact `INV-OUT-2` coverage counts via `SELECT` over `fn` and atomically
    ///    publish `ws/<slice>/MANIFEST` (`0444`).
    fn publish_generation_inner(
        &mut self,
        target_gen: u64,
        overlay: &ClaimsOverlay,
        claims_seq: u64,
        tier: IsolationTier,
        immediate: bool,
    ) -> Result<Manifest, FactsError> {
        let effective_claims_seq = claims_seq.max(self.claims_seq);
        let gen_str = target_gen.to_string();
        let cseq_str = effective_claims_seq.to_string();
        let tier_str = tier.as_str();
        validate_facts_text_cell(&gen_str)?;
        validate_facts_text_cell(&cseq_str)?;
        validate_facts_text_cell(tier_str)?;

        {
            let tx = self.conn.unchecked_transaction()?;
            set_meta_in_tx(&tx, "gen", &gen_str)?;
            set_meta_in_tx(&tx, "claims_seq", &cseq_str)?;
            set_meta_in_tx(&tx, "tier", tier_str)?;
            tx.commit()?;
        }
        self.generation = target_gen;
        self.claims_seq = effective_claims_seq;

        // Compute `WorkspaceFacts` from `facts.db` and render all 6 `idx/*.tsv` files.
        let ws_facts = self.load_workspace_facts()?;
        let idx_files: Vec<IdxFile> = render_idx_files(&ws_facts, overlay)?;

        // Compute exact `INV-OUT-2` coverage counts directly from `SELECT` over `fn`.
        let (app_fns, lib_fns, pseudocode_fns, asm_fns) = self.select_coverage_counts()?;

        let manifest = Manifest {
            manifest_version: MANIFEST_VERSION,
            slice_sha256: self.slice_sha256,
            generation: target_gen,
            claims_seq: effective_claims_seq,
            tier,
            app_fns,
            lib_fns,
            pseudocode_fns,
            asm_fns,
            idx_files: idx_manifest_entries(&idx_files, target_gen),
        };

        // Respect rate limit only for background non-immediate publications.
        if !immediate
            && let Some(last) = self.last_published_at
            && last.elapsed() < self.publish_min_interval
        {
            self.pending_publish = true;
            return Ok(manifest);
        }

        // INV-GEN-1 Step 1: atomically publish changed `idx/*.tsv` (`0444`), one dir sync.
        let idx_dir = self.idx_dir();
        publish_idx_files_cached(&idx_dir, &idx_files, &mut self.last_idx_hashes)?;

        // INV-GEN-1 Step 2: atomically publish `ws/<slice>/facts.db` (`0444`, rollback journal).
        publish_sqlite_snapshot(&self.conn, &self.pub_dir, "facts.db")?;

        // INV-GEN-1 Step 3: atomically publish `ws/<slice>/MANIFEST` (`0444`).
        let manifest_kv = manifest.to_kv_string()?;
        write_atomic_synced_data(
            &self.pub_dir,
            "MANIFEST",
            manifest_kv.as_bytes(),
            PublishMode::ReadOnly,
        )?;

        self.last_published_at = Some(Instant::now());
        self.pending_publish = false;
        Ok(manifest)
    }

    /// Return non-library application functions ordered by call-graph centrality
    /// (`in_degree + out_degree` descending, tie-broken by `entry_va` ascending)
    /// for the §8.2 background T3 scheduler. Library functions (`lib = 1`) are excluded.
    pub fn rank_app_functions_by_centrality(&self) -> Result<Vec<u64>, FactsError> {
        let mut stmt = self.conn.prepare(
            "SELECT f.entry_va,
                    (SELECT COUNT(*) FROM call c1 WHERE c1.callee_va = f.entry_va) +
                    (SELECT COUNT(*) FROM call c2 WHERE c2.caller_va = f.entry_va) AS deg
             FROM fn f
             WHERE f.lib = 0 AND f.engine != 'ghidra'
             ORDER BY deg DESC, f.entry_va ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(r.get::<_, i64>(0)? as u64);
        }
        Ok(out)
    }

    /// Return up to `limit` application functions (`lib = 0`) without cached C tokens,
    /// ordered by call-graph centrality (`in_degree + out_degree` descending), then `size`
    /// descending, then `entry_va` ascending, for background T2 warm-up.
    pub fn select_top_app_fns_for_bg_t2(&self, limit: usize) -> Result<Vec<u64>, FactsError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut cached_c = HashSet::new();
        {
            let mut stmt = self
                .tokens_conn
                .prepare("SELECT entry_va FROM fn_tokens WHERE kind = 'c'")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                cached_c.insert(r.get::<_, i64>(0)? as u64);
            }
        }
        let mut stmt = self.conn.prepare(
            "SELECT f.entry_va,
                    (SELECT COUNT(*) FROM call c1 WHERE c1.callee_va = f.entry_va) +
                    (SELECT COUNT(*) FROM call c2 WHERE c2.caller_va = f.entry_va) AS deg
             FROM fn f
             WHERE f.lib = 0
             ORDER BY deg DESC, f.size DESC, f.entry_va ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::with_capacity(limit);
        while let Some(r) = rows.next()? {
            let va = r.get::<_, i64>(0)? as u64;
            if cached_c.contains(&va) {
                continue;
            }
            out.push(va);
            if out.len() == limit {
                break;
            }
        }
        Ok(out)
    }

    /// Load cached tokens for `(entry_va, kind)` from private `tokens.db`.
    pub fn load_cached_tokens(
        &self,
        entry_va: u64,
        kind: FnRenderKind,
    ) -> Result<Option<CachedTokens>, FactsError> {
        let row: Option<(String, Vec<u8>)> = self
            .tokens_conn
            .query_row(
                "SELECT engine, frame FROM fn_tokens WHERE entry_va = ?1 AND kind = ?2",
                params![entry_va as i64, kind.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let Some((_eng_s, frame)) = row else {
            return Ok(None);
        };
        let resp = WorkerResponse::decode_frame(&frame, MAX_FRAME_LEN)?;
        match resp {
            WorkerResponse::DecompileResult {
                entry_va: got,
                engine,
                tokens,
            } if got == entry_va => Ok(Some(CachedTokens {
                entry_va,
                kind,
                engine,
                tokens,
            })),
            _ => Err(FactsError::Wire(lyse_proto::wire::WireError::InvalidField)),
        }
    }

    /// Exact `SELECT` counts over `fn` for `INV-OUT-2` footer & `MANIFEST`.
    pub fn select_coverage_counts(&self) -> Result<(u64, u64, u64, u64), FactsError> {
        let app_fns: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM fn WHERE lib = 0", [], |r| r.get(0))?;
        let lib_fns: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM fn WHERE lib != 0", [], |r| r.get(0))?;
        let pseudocode_fns: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM fn WHERE lib = 0 AND engine IN ('kuna', 'ghidra')",
            [],
            |r| r.get(0),
        )?;
        // Count how many app functions have cached ASM streams (normally all of them after T0+T1).
        let mut asm_set = std::collections::HashSet::new();
        {
            let mut stmt = self
                .tokens_conn
                .prepare("SELECT entry_va FROM fn_tokens WHERE kind = 'asm'")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                asm_set.insert(r.get::<_, i64>(0)? as u64);
            }
        }
        let mut asm_fns = 0u64;
        {
            let mut stmt = self.conn.prepare("SELECT entry_va FROM fn WHERE lib = 0")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let va = r.get::<_, i64>(0)? as u64;
                if asm_set.contains(&va) {
                    asm_fns += 1;
                }
            }
        }

        Ok((
            app_fns.max(0) as u64,
            lib_fns.max(0) as u64,
            pseudocode_fns.max(0) as u64,
            asm_fns,
        ))
    }

    /// Build `lyse_render::WorkspaceFacts` from private `facts.db` for `render_idx_files`.
    ///
    /// Derived columns: function `in_deg` / `out_deg` (rows of `call` by callee / caller),
    /// `strs` (distinct `str` VAs referenced through `xref` from the function), string
    /// `xref_cnt` / `first_fn`, import `callers`, and xref `fn_va`. A call is an import
    /// call when its `callee_va` is an import's `slot_va` or `stub_va` (PLT), so PLT
    /// calls render as `import <name>` rather than `direct sub_<va>`.
    fn load_workspace_facts(&self) -> Result<WorkspaceFacts, FactsError> {
        let mut out = WorkspaceFacts::default();

        // Build lookup map of safe-token string -> index for `FunctionRow::lib_match` and `ImportRow::safe_token`.
        let safe_index: HashMap<&'static str, u16> = SAFE_TOKENS
            .iter()
            .enumerate()
            .map(|(i, &name)| (name, i as u16))
            .collect();

        // Imports, indexed by both `slot_va` and `stub_va` for call-target resolution.
        struct Imp {
            slot_va: u64,
            stub_va: u64,
            sym: Handle,
            safe_token: Option<u16>,
        }
        let mut imps: Vec<Imp> = Vec::new();
        let mut imp_by_slot: HashMap<u64, usize> = HashMap::new();
        let mut imp_by_stub: HashMap<u64, usize> = HashMap::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT slot_va, stub_va, sym, safe_token FROM imp ORDER BY slot_va ASC",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let slot_va = r.get::<_, i64>(0)? as u64;
                let stub_va = r.get::<_, i64>(1)? as u64;
                let sym_s: String = r.get(2)?;
                let st_opt: Option<String> = r.get(3)?;
                let Ok(sym) = sym_s.parse::<Handle>() else {
                    continue;
                };
                let safe_token = st_opt.as_deref().and_then(|n| safe_index.get(n).copied());
                let i = imps.len();
                imp_by_slot.insert(slot_va, i);
                imp_by_stub.entry(stub_va).or_insert(i);
                imps.push(Imp {
                    slot_va,
                    stub_va,
                    sym,
                    safe_token,
                });
            }
        }

        // Calls, with degree counts and per-import distinct callers.
        let mut in_deg: HashMap<u64, u32> = HashMap::new();
        let mut out_deg: HashMap<u64, u32> = HashMap::new();
        let mut imp_callers: Vec<HashSet<u64>> = imps.iter().map(|_| HashSet::new()).collect();
        {
            let mut stmt = self.conn.prepare(
                "SELECT caller_va, site_va, callee_va, kind FROM call ORDER BY caller_va, site_va",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let caller_va = r.get::<_, i64>(0)? as u64;
                let site_va = r.get::<_, i64>(1)? as u64;
                let callee_va = r.get::<_, i64>(2)? as u64;
                let kind_s: String = r.get(3)?;
                *out_deg.entry(caller_va).or_default() += 1;
                if kind_s != "indirect" {
                    *in_deg.entry(callee_va).or_default() += 1;
                }
                let imp_idx = match kind_s.as_str() {
                    "indirect" => None,
                    // An import call may name the GOT/IAT slot or the PLT stub.
                    "import" => imp_by_slot
                        .get(&callee_va)
                        .or_else(|| imp_by_stub.get(&callee_va))
                        .copied(),
                    // A direct or tail call into a PLT stub is an import call.
                    _ => imp_by_stub.get(&callee_va).copied(),
                };
                let target = match (kind_s.as_str(), imp_idx) {
                    ("indirect", _) => CallTarget::Indirect,
                    (_, Some(i)) => {
                        if caller_va != 0 {
                            imp_callers[i].insert(caller_va);
                        }
                        CallTarget::Import {
                            sym: imps[i].sym,
                            safe_token: imps[i].safe_token,
                        }
                    }
                    (_, None) => CallTarget::Direct(callee_va),
                };
                out.calls.push(CallRow {
                    caller_va,
                    site_va,
                    target,
                });
            }
        }
        for (i, imp) in imps.iter().enumerate() {
            out.imports.push(ImportRow {
                slot_va: imp.slot_va,
                stub_va: Some(imp.stub_va),
                sym: imp.sym,
                safe_token: imp.safe_token,
                callers: imp_callers[i].len() as u32,
            });
        }

        // String VAs (the `str` primary key), for string xref statistics.
        struct Str {
            handle: Handle,
            len: u64,
            encoding: StrEncoding,
            va: u64,
        }
        let mut strs: Vec<Str> = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT handle, len, enc, va FROM str ORDER BY va ASC")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let h_s: String = r.get(0)?;
                let len = r.get::<_, i64>(1)? as u64;
                let enc_s: String = r.get(2)?;
                let va = r.get::<_, i64>(3)? as u64;
                let Ok(handle) = h_s.parse::<Handle>() else {
                    continue;
                };
                let encoding = match enc_s.as_str() {
                    "ascii" => StrEncoding::Ascii,
                    "utf16le" => StrEncoding::Utf16Le,
                    "utf16be" => StrEncoding::Utf16Be,
                    _ => StrEncoding::Utf8,
                };
                strs.push(Str {
                    handle,
                    len,
                    encoding,
                    va,
                });
            }
        }
        let str_vas: HashSet<u64> = strs.iter().map(|s| s.va).collect();

        // Xrefs, with per-string reference counts and per-function distinct strings.
        let mut str_xrefs: HashMap<u64, (u32, Option<u64>)> = HashMap::new();
        let mut fn_strs: HashSet<(u64, u64)> = HashSet::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT from_va, to_va, fn_va, kind FROM xref ORDER BY from_va, to_va")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let from_va = r.get::<_, i64>(0)? as u64;
                let to_va = r.get::<_, i64>(1)? as u64;
                let fn_va = Some(r.get::<_, i64>(2)? as u64).filter(|&v| v != 0);
                let kind_s: String = r.get(3)?;
                let kind = match kind_s.as_str() {
                    "write" => RenderXrefKind::Write,
                    "addr" => RenderXrefKind::Addr,
                    "call" => RenderXrefKind::Call,
                    "branch" | "jump" => RenderXrefKind::Jump,
                    "str" => RenderXrefKind::Str,
                    _ => RenderXrefKind::Read,
                };
                if str_vas.contains(&to_va) {
                    let e = str_xrefs.entry(to_va).or_insert((0, None));
                    e.0 = e.0.saturating_add(1);
                    if let Some(f) = fn_va {
                        e.1 = Some(e.1.map_or(f, |cur: u64| cur.min(f)));
                        fn_strs.insert((f, to_va));
                    }
                }
                out.xrefs.push(XrefRow {
                    from_va,
                    to_va,
                    fn_va,
                    kind,
                });
            }
        }
        let mut strs_per_fn: HashMap<u64, u32> = HashMap::new();
        for (f, _) in &fn_strs {
            *strs_per_fn.entry(*f).or_default() += 1;
        }
        for s in strs {
            let (xref_cnt, first_fn) = str_xrefs.get(&s.va).copied().unwrap_or((0, None));
            out.strings.push(StringRow {
                handle: s.handle,
                len: s.len,
                encoding: s.encoding,
                xref_cnt,
                first_fn,
            });
        }

        // Functions
        {
            let mut stmt = self.conn.prepare(
                "SELECT entry_va, size, name, lib, fn_hash_ver, fn_hash, n_blocks, sym, flags
                 FROM fn ORDER BY entry_va ASC",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let entry_va = r.get::<_, i64>(0)? as u64;
                let size = r.get::<_, i64>(1)? as u64;
                let name: String = r.get(2)?;
                let is_lib = r.get::<_, i64>(3)? != 0;
                let hash_ver = r.get::<_, i64>(4)? as u8;
                let hash_hex: String = r.get(5)?;
                let n_blocks = r.get::<_, i64>(6)?;
                let sym_s: Option<String> = r.get(7)?;
                // Out-of-range or unknown bits render as no landmark.
                let flags = u32::try_from(r.get::<_, i64>(8)?).unwrap_or(0) & FN_FLAGS_KNOWN;

                // `fn.name` holds the library token for `lib = 1` and the symbol token (or
                // `sub_<va>`) for `lib = 0` (see `ingest_t0_t1_and_publish`).
                let name_token = safe_index.get(name.as_str()).copied();
                let (lib_match, sym_safe_token) = if is_lib {
                    (name_token, None)
                } else {
                    (None, name_token)
                };
                let content_hash = FnHashAlg::from_u8(hash_ver).and_then(|alg| {
                    hash_hex
                        .parse::<Sha256>()
                        .ok()
                        .map(|hash| FnContentHash { alg, hash })
                });

                out.functions.push(FunctionRow {
                    entry_va,
                    size,
                    origin: if is_lib { FnOrigin::Lib } else { FnOrigin::App },
                    lib_match,
                    sym: sym_s.and_then(|s| s.parse::<Handle>().ok()),
                    sym_safe_token,
                    blocks: u32::try_from(n_blocks.max(0)).unwrap_or(u32::MAX),
                    in_deg: in_deg.get(&entry_va).copied().unwrap_or(0),
                    out_deg: out_deg.get(&entry_va).copied().unwrap_or(0),
                    strs: strs_per_fn.get(&entry_va).copied().unwrap_or(0),
                    content_hash,
                    flags,
                });
            }
        }

        // Segments
        {
            let mut stmt = self.conn.prepare(
                "SELECT va, size, file_off, file_size, perm, kind, name FROM seg ORDER BY va ASC",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let va = r.get::<_, i64>(0)? as u64;
                let size = r.get::<_, i64>(1)? as u64;
                let file_off = r.get::<_, i64>(2)? as u64;
                let file_size = r.get::<_, i64>(3)? as u64;
                let perm_s: String = r.get(4)?;
                let kind_s: String = r.get(5)?;
                let name_opt: Option<String> = r.get(6)?;

                let pb = perm_s.as_bytes();
                let perms = SegPerms {
                    r: pb.first() == Some(&b'r'),
                    w: pb.get(1) == Some(&b'w'),
                    x: pb.get(2) == Some(&b'x'),
                };
                let kind = match kind_s.as_str() {
                    "code" | "text" => RenderSegKind::Text,
                    "rodata" => RenderSegKind::Rodata,
                    "data" => RenderSegKind::Data,
                    "bss" => RenderSegKind::Bss,
                    "got" => RenderSegKind::Got,
                    "stubs" => RenderSegKind::Stubs,
                    _ => RenderSegKind::Other,
                };
                let name = name_opt.and_then(|s| s.parse::<Handle>().ok());
                out.segments.push(SegmentRow {
                    va,
                    size,
                    file_off,
                    file_size,
                    perms,
                    kind,
                    name,
                });
            }
        }

        Ok(out)
    }

    /// Insert a type row into `facts.db` (strictly validated against `INV-DB-5`).
    pub fn insert_type_row(
        &mut self,
        id: u32,
        kind: &str,
        size: u64,
        name: &str,
    ) -> Result<(), FactsError> {
        validate_facts_text_cell(kind)?;
        validate_facts_text_cell(name)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO type(id, kind, size, name) VALUES (?1, ?2, ?3, ?4)",
            params![id as i64, kind, size as i64, name],
        )?;
        Ok(())
    }

    /// Helper to validate every `TEXT` cell in a published `facts.db` snapshot (`INV-DB-5`).
    pub fn audit_published_text_cells(facts_db_path: &Path) -> Result<usize, FactsError> {
        let conn = crate::util::open_immutable_ro(facts_db_path)?;
        let tables: [(&str, &[&str]); 10] = [
            ("meta", &["key", "value"]),
            ("seg", &["perm", "kind", "name"]),
            (
                "fn",
                &[
                    "name",
                    "fn_hash",
                    "fn_hash_alg",
                    "fn_content_hash",
                    "engine",
                    "sym",
                ],
            ),
            ("sym", &["handle", "safe_token"]),
            ("call", &["kind"]),
            ("xref", &["kind"]),
            ("str", &["enc", "handle", "blob_rel"]),
            ("imp", &["lib", "sym", "handle", "safe_token"]),
            ("type", &["kind", "name"]),
            ("mobile_fact", &["kind", "handle"]),
        ];
        let mut checked = 0usize;
        for (table, cols) in tables {
            let sql = format!("SELECT {} FROM {table}", cols.join(", "));
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                for (i, &col) in cols.iter().enumerate() {
                    if let Some(val) = row.get::<_, Option<String>>(i)? {
                        match (table, col) {
                            ("fn", "sym") | ("sym", "handle") => validate_sym_handle_cell(&val)?,
                            ("sym", "safe_token") if !SAFE_TOKENS.contains(&val.as_str()) => {
                                return Err(FactsError::DisallowedTextCell(val));
                            }
                            _ => validate_facts_text_cell(&val)?,
                        }
                        checked += 1;
                    }
                }
            }
        }
        Ok(checked)
    }
}

fn set_meta_in_tx(
    tx: &rusqlite::Transaction<'_>,
    key: &str,
    value: &str,
) -> Result<(), FactsError> {
    validate_facts_text_cell(key)?;
    validate_facts_text_cell(value)?;
    tx.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES (?1, ?2)",
        params![key, value],
    )?;
    Ok(())
}

/// Insert the V10 Wave 2 `fn_imm`, `fn_algo`, `fn_profile`, and `fn_bounds` rows.
///
/// `INV-DB-5`: every `TEXT` cell is a closed enum's `as_str()`; every other cell is an
/// integer, with `u64` values stored bit-preserving as `i64` like every other VA column.
fn insert_fn_semantics(
    tx: &rusqlite::Transaction<'_>,
    facts: &T0T1Facts,
) -> Result<(), FactsError> {
    {
        let mut stmt =
            tx.prepare("INSERT INTO fn_imm(fn_va, insn_va, val, width) VALUES (?1, ?2, ?3, ?4)")?;
        for r in &facts.fn_imms {
            stmt.execute(params![
                r.fn_va as i64,
                r.insn_va as i64,
                r.val as i64,
                i64::from(r.width),
            ])?;
        }
    }
    {
        let mut stmt =
            tx.prepare("INSERT INTO fn_algo(fn_va, tag, hits, total) VALUES (?1, ?2, ?3, ?4)")?;
        for r in &facts.fn_algos {
            let tag = r.tag.as_str();
            validate_facts_text_cell(tag)?;
            stmt.execute(params![
                r.fn_va as i64,
                tag,
                i64::from(r.hits),
                i64::from(r.total),
            ])?;
        }
    }
    {
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO fn_profile(fn_va, n_loops, n_mul, n_rot, n_xor, n_tbl, n_simd)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for r in &facts.fn_profiles {
            stmt.execute(params![
                r.fn_va as i64,
                i64::from(r.n_loops),
                i64::from(r.n_mul),
                i64::from(r.n_rot),
                i64::from(r.n_xor),
                i64::from(r.n_tbl),
                i64::from(r.n_simd),
            ])?;
        }
    }
    {
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO fn_bounds(
                fn_va, frame_bytes, buf_slot_off, buf_slot_bytes, guard_arg, guard_kind,
                guard_lo, guard_hi, sink_kind, verdict
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?;
        for r in &facts.fn_bounds {
            let guard_kind = r.guard_kind.as_str();
            let sink_kind = r.sink_kind.as_str();
            let verdict = r.verdict.as_str();
            for s in [guard_kind, sink_kind, verdict] {
                validate_facts_text_cell(s)?;
            }
            stmt.execute(params![
                r.fn_va as i64,
                i64::from(r.frame_bytes),
                i64::from(r.buf_slot_off),
                i64::from(r.buf_slot_bytes),
                i64::from(r.guard_arg),
                guard_kind,
                r.guard_lo as i64,
                r.guard_hi as i64,
                sink_kind,
                verdict,
            ])?;
        }
    }
    Ok(())
}

fn write_mobile_container_facts_in_tx(
    tx: &rusqlite::Transaction<'_>,
    container_sha256: BinarySha256,
    facts: &MobileContainerFacts,
    slice_basename_sha256: Option<Sha256>,
) -> Result<(), FactsError> {
    let container_sha_hex = container_sha256.to_string();
    let entries_s = facts.entry_count.to_string();
    let badpack_s = facts.badpack_flags.to_string();
    let signing_s = facts.signing_scheme_mask.to_string();
    let dex_count_s = facts.dex_count.to_string();
    let dex_classes_s = facts.dex_class_count.to_string();
    let dex_methods_s = facts.dex_method_count.to_string();
    let axml_perms_s = facts.axml_permission_count.to_string();
    let axml_comps_s = facts.axml_component_count.to_string();
    let arsc_s = facts.arsc_entry_count.to_string();
    let info_plist_s = if facts.info_plist_present { "1" } else { "0" };
    let entitlements_s = facts.entitlements_count.to_string();
    let objc_classes_s = facts.objc_class_count.to_string();
    let objc_methods_s = facts.objc_method_count.to_string();
    let swift_types_s = facts.swift_type_count.to_string();
    let code_sig_s = facts.code_sig_flags.to_string();
    let embedded_count_s = facts.embedded_slices.len().to_string();

    set_meta_in_tx(tx, "container_kind", facts.kind.as_str())?;
    set_meta_in_tx(tx, "container_sha256", &container_sha_hex)?;
    set_meta_in_tx(tx, "container_entries", &entries_s)?;
    set_meta_in_tx(tx, "container_badpack_flags", &badpack_s)?;
    set_meta_in_tx(tx, "container_signing_mask", &signing_s)?;
    set_meta_in_tx(tx, "dex_count", &dex_count_s)?;
    set_meta_in_tx(tx, "dex_classes", &dex_classes_s)?;
    set_meta_in_tx(tx, "dex_methods", &dex_methods_s)?;
    set_meta_in_tx(tx, "axml_permissions", &axml_perms_s)?;
    set_meta_in_tx(tx, "axml_components", &axml_comps_s)?;
    set_meta_in_tx(tx, "arsc_entries", &arsc_s)?;
    set_meta_in_tx(tx, "info_plist_present", info_plist_s)?;
    set_meta_in_tx(tx, "entitlements_count", &entitlements_s)?;
    set_meta_in_tx(tx, "objc_classes", &objc_classes_s)?;
    set_meta_in_tx(tx, "objc_methods", &objc_methods_s)?;
    set_meta_in_tx(tx, "swift_types", &swift_types_s)?;
    set_meta_in_tx(tx, "code_sig_flags", &code_sig_s)?;
    set_meta_in_tx(tx, "embedded_slice_count", &embedded_count_s)?;

    if let Some(pkg_sha) = facts.package_name_sha256 {
        let pkg_hex = pkg_sha.to_hex();
        set_meta_in_tx(tx, "container_package_sha256", &pkg_hex)?;
    } else {
        tx.execute(
            "DELETE FROM meta WHERE key = 'container_package_sha256'",
            [],
        )?;
    }
    if let Some(base_sha) = slice_basename_sha256 {
        let base_hex = base_sha.to_hex();
        set_meta_in_tx(tx, "slice_basename_sha256", &base_hex)?;
    } else {
        tx.execute("DELETE FROM meta WHERE key = 'slice_basename_sha256'", [])?;
    }

    tx.execute("DELETE FROM mobile_fact", [])?;
    let mut stmt = tx.prepare("INSERT INTO mobile_fact(idx, kind, handle) VALUES (?1, ?2, ?3)")?;
    let mut idx: i64 = 0;
    for h in &facts.fact_handles {
        let kind = "mobile_handle";
        let handle_str = h.to_string();
        validate_facts_text_cell(kind)?;
        validate_facts_text_cell(&handle_str)?;
        stmt.execute(params![idx, kind, &handle_str])?;
        idx += 1;
    }
    for s in &facts.embedded_slices {
        let kind = "embedded_slice";
        let handle_str = s.name_handle.to_string();
        validate_facts_text_cell(kind)?;
        validate_facts_text_cell(&handle_str)?;
        stmt.execute(params![idx, kind, &handle_str])?;
        idx += 1;
    }
    Ok(())
}

fn seg_perms_string(perms: u8) -> String {
    let mut s = String::with_capacity(3);
    s.push(if (perms & 1) != 0 { 'r' } else { '-' });
    s.push(if (perms & 2) != 0 { 'w' } else { '-' });
    s.push(if (perms & 4) != 0 { 'x' } else { '-' });
    s
}

fn wire_seg_kind_str(kind: WireSegKind) -> &'static str {
    match kind {
        WireSegKind::Code => "code",
        WireSegKind::RoData => "rodata",
        WireSegKind::Data => "data",
        WireSegKind::Bss => "bss",
        WireSegKind::Other => "other",
    }
}

fn call_kind_str(kind: CallKind) -> &'static str {
    match kind {
        CallKind::Direct => "direct",
        CallKind::Indirect => "indirect",
        CallKind::Tail => "tail",
        CallKind::Import => "import",
    }
}

fn wire_xref_kind_str(kind: WireXrefKind) -> &'static str {
    match kind {
        WireXrefKind::Read => "read",
        WireXrefKind::Write => "write",
        WireXrefKind::Addr => "addr",
        WireXrefKind::Call => "call",
        WireXrefKind::Branch => "branch",
    }
}

fn find_containing_fn(sorted_spans: &[(u64, u64)], addr: u64) -> Option<u64> {
    let idx = sorted_spans.partition_point(|&(start, _)| start <= addr);
    if idx == 0 {
        return None;
    }
    let (start, end) = sorted_spans[idx - 1];
    if addr >= start && addr < end {
        Some(start)
    } else {
        None
    }
}
