#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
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
use lyse_proto::manifest::{
    FnFileHeader, FnRenderKind, IdxEntry, MANIFEST_VERSION, Manifest, RenderEngine,
};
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

pub const DEFAULT_FACTS_PUBLISH_INTERVAL: Duration = Duration::from_millis(250);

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

CREATE TABLE IF NOT EXISTS call (
    caller_va INTEGER NOT NULL,
    site_va INTEGER NOT NULL,
    callee_va INTEGER NOT NULL,
    kind TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS xref (
    from_va INTEGER NOT NULL,
    to_va INTEGER NOT NULL,
    fn_va INTEGER NOT NULL,
    kind TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS str (
    va INTEGER PRIMARY KEY,
    file_off INTEGER NOT NULL,
    len INTEGER NOT NULL,
    byte_len INTEGER NOT NULL,
    enc TEXT NOT NULL,
    handle TEXT NOT NULL,
    blob_rel TEXT
);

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

CREATE TABLE IF NOT EXISTS sym (
    handle TEXT PRIMARY KEY,
    va INTEGER,
    file_off INTEGER NOT NULL,
    byte_len INTEGER NOT NULL,
    safe_token TEXT
);

CREATE TABLE IF NOT EXISTS type (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    size INTEGER NOT NULL,
    name TEXT NOT NULL
);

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

CREATE TABLE IF NOT EXISTS fn_algo (
    fn_va INTEGER NOT NULL,
    tag TEXT NOT NULL,
    hits INTEGER NOT NULL,
    total INTEGER NOT NULL
);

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

struct SecondaryIndex {
    name: &'static str,
    table: &'static str,
    columns: &'static str,
}

const fn secondary_index(
    name: &'static str,
    table: &'static str,
    columns: &'static str,
) -> SecondaryIndex {
    SecondaryIndex {
        name,
        table,
        columns,
    }
}

const SECONDARY_INDEXES: [SecondaryIndex; 19] = [
    secondary_index("idx_fn_lib_entry", "fn", "lib, entry_va"),
    secondary_index("idx_fn_hash", "fn", "fn_hash_ver, fn_hash"),
    secondary_index("idx_call_callee_site", "call", "callee_va, site_va"),
    secondary_index("idx_call_caller_site", "call", "caller_va, site_va"),
    secondary_index("idx_xref_to_from", "xref", "to_va, from_va"),
    secondary_index("idx_xref_fn_from", "xref", "fn_va, from_va"),
    secondary_index("idx_str_handle", "str", "handle"),
    secondary_index("idx_str_file_off", "str", "file_off"),
    secondary_index("idx_imp_sym", "imp", "sym"),
    secondary_index("idx_imp_handle", "imp", "handle"),
    secondary_index("idx_imp_file_off", "imp", "file_off"),
    secondary_index("idx_imp_stub", "imp", "stub_va"),
    secondary_index("idx_sym_va", "sym", "va"),
    secondary_index("idx_sym_file_off", "sym", "file_off"),
    secondary_index("idx_type_name", "type", "name"),
    secondary_index("idx_fn_imm_val", "fn_imm", "val, fn_va"),
    secondary_index("idx_fn_imm_fn", "fn_imm", "fn_va, insn_va"),
    secondary_index("idx_fn_algo_tag", "fn_algo", "tag, fn_va"),
    secondary_index("idx_fn_algo_fn", "fn_algo", "fn_va"),
];

const INGEST_RESET_TABLES: [&str; 11] = [
    "seg",
    "fn",
    "call",
    "xref",
    "str",
    "imp",
    "sym",
    "fn_imm",
    "fn_algo",
    "fn_profile",
    "fn_bounds",
];

const TOKENS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS fn_tokens (
    entry_va INTEGER NOT NULL,
    kind TEXT NOT NULL,
    engine TEXT NOT NULL,
    frame BLOB NOT NULL,
    PRIMARY KEY (entry_va, kind)
);
"#;

#[derive(Debug)]
pub enum FactsError {
    Io(io::Error),
    Sqlite(rusqlite::Error),
    Render(lyse_render::RenderError),
    Manifest(lyse_proto::manifest::ManifestError),
    Wire(lyse_proto::wire::WireError),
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
        "gen"
            | "slice_sha256"
            | "binary_sha256"
            | "slice_id"
            | "format"
            | "claims_seq"
            | "tier"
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
            | "apk"
            | "ipa"
            | "mobile_handle"
            | "embedded_slice"
            | "code"
            | "text"
            | "rodata"
            | "data"
            | "bss"
            | "got"
            | "stubs"
            | "other"
            | "direct"
            | "indirect"
            | "tail"
            | "import"
            | "read"
            | "write"
            | "addr"
            | "call"
            | "branch"
            | "jump"
            | "str"
            | "ascii"
            | "utf8"
            | "utf16le"
            | "utf16be"
            | "struct"
            | "union"
            | "enum"
            | "lyse-disasm"
            | "kuna"
            | "ghidra"
            | "lyse-fnhash-v1"
            | "range-v1"
            | "microvm-strict"
            | "process-jailed-degraded"
    ) {
        return true;
    }
    if AlgoTag::ALL.iter().any(|t| t.as_str() == val)
        || BoundsGuardKind::ALL.iter().any(|k| k.as_str() == val)
        || BoundsSinkKind::ALL.iter().any(|k| k.as_str() == val)
        || BoundsVerdict::ALL.iter().any(|v| v.as_str() == val)
    {
        return true;
    }
    if TargetFormatIsa::ALL.iter().any(|f| f.as_str() == val) {
        return true;
    }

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

#[derive(Debug, Clone)]
pub struct CachedTokens {
    pub entry_va: u64,
    pub kind: FnRenderKind,
    pub engine: RenderEngine,
    pub tokens: Vec<Token>,
}

struct RenderedIdx {
    overlay: ClaimsOverlay,
    entries: BTreeMap<String, IdxEntry>,
}

impl RenderedIdx {
    fn restamped(mut self, generation: u64) -> Self {
        for entry in self.entries.values_mut() {
            entry.generation = generation;
        }
        self
    }
}

#[derive(Default)]
struct IdxState {
    file_hashes: HashMap<String, [u8; 32]>,
    rendered: Option<RenderedIdx>,
}

impl IdxState {
    fn verified_on_disk(self, idx_dir: &Path) -> Self {
        if self
            .file_hashes
            .keys()
            .all(|name| idx_dir.join(name).is_file())
        {
            self
        } else {
            Self::default()
        }
    }
}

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
    idx_state: IdxState,
}

fn create_secondary_indexes(conn: &Connection) -> Result<(), FactsError> {
    for idx in &SECONDARY_INDEXES {
        conn.execute_batch(&format!(
            "CREATE INDEX IF NOT EXISTS {} ON {}({})",
            idx.name, idx.table, idx.columns
        ))?;
    }
    Ok(())
}

fn drop_reset_table_indexes(tx: &rusqlite::Transaction<'_>) -> Result<(), FactsError> {
    for idx in &SECONDARY_INDEXES {
        if INGEST_RESET_TABLES.contains(&idx.table) {
            tx.execute_batch(&format!("DROP INDEX IF EXISTS {}", idx.name))?;
        }
    }
    Ok(())
}

fn clear_reset_tables(tx: &rusqlite::Transaction<'_>) -> Result<(), FactsError> {
    for table in INGEST_RESET_TABLES {
        tx.execute_batch(&format!("DELETE FROM {table}"))?;
    }
    Ok(())
}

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
        conn.execute_batch("ALTER TABLE fn ADD COLUMN flags INTEGER NOT NULL DEFAULT 0")?;
    }
    Ok(())
}

impl WorkspaceStore {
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
        create_secondary_indexes(&conn)?;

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
            idx_state: IdxState::default(),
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

    pub fn container_package_sha256(&self) -> Result<Option<Sha256>, FactsError> {
        Ok(self
            .lookup_meta("container_package_sha256")?
            .and_then(|s| s.parse::<Sha256>().ok()))
    }

    pub fn slice_basename_sha256(&self) -> Result<Option<Sha256>, FactsError> {
        Ok(self
            .lookup_meta("slice_basename_sha256")?
            .and_then(|s| s.parse::<Sha256>().ok()))
    }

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
        self.idx_state.rendered = None;
        let next_gen = self.generation + 1;
        let effective_claims_seq = claims_seq.max(self.claims_seq);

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

        let mut fn_spans: Vec<(u64, u64)> = facts
            .fns
            .iter()
            .map(|f| (f.entry_va, f.entry_va.saturating_add(f.size.max(1))))
            .collect();
        fn_spans.sort_by_key(|&(start, _)| start);

        {
            let tx = self.conn.unchecked_transaction()?;
            drop_reset_table_indexes(&tx)?;
            clear_reset_tables(&tx)?;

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

            create_secondary_indexes(&tx)?;
            tx.commit()?;
        }
        self.target_format = Some(facts.format);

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

    pub fn record_mobile_container_facts(
        &mut self,
        container_sha256: BinarySha256,
        facts: &MobileContainerFacts,
        slice_basename_sha256: Option<Sha256>,
        claims_seq: u64,
        tier: IsolationTier,
    ) -> Result<(), FactsError> {
        let mut idx_state = std::mem::take(&mut self.idx_state);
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

        let idx_entries = match fs::read_to_string(self.manifest_path())
            .ok()
            .and_then(|s| Manifest::parse(&s).ok())
        {
            Some(existing) if !existing.idx_files.is_empty() => existing.idx_files,
            _ => {
                let overlay = ClaimsOverlay::new(self.data_model().unwrap_or_default());
                let (rendered, idx_files) = self.render_idx(&overlay, next_gen)?;
                publish_idx_files_cached(&self.idx_dir(), &idx_files, &mut idx_state.file_hashes)?;
                let entries = rendered.entries.clone();
                idx_state.rendered = Some(rendered);
                entries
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

        publish_sqlite_snapshot(&self.conn, &self.pub_dir, "facts.db")?;

        let manifest_kv = manifest.to_kv_string()?;
        write_atomic_synced_data(
            &self.pub_dir,
            "MANIFEST",
            manifest_kv.as_bytes(),
            PublishMode::ReadOnly,
        )?;

        self.idx_state = idx_state;
        self.last_published_at = Some(Instant::now());
        self.pending_publish = false;
        Ok(())
    }

    pub fn ingest_mobile_container_only_and_publish(
        &mut self,
        binary_sha256: BinarySha256,
        facts: &MobileContainerFacts,
        overlay: &ClaimsOverlay,
        claims_seq: u64,
        tier: IsolationTier,
    ) -> Result<(), FactsError> {
        self.idx_state.rendered = None;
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
            clear_reset_tables(&tx)?;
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

        let idx_state = std::mem::take(&mut self.idx_state);
        let next_gen = self.generation + 1;
        let eng_str = engine.as_str();
        validate_facts_text_cell(eng_str)?;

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

        let fn_dir = self.fn_dir();
        for (header, text) in &rendered {
            publish_fn_file_batch(&fn_dir, header, text)?;
        }
        sync_dir_data(&fn_dir)?;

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

        self.idx_state = idx_state;
        self.publish_generation_inner(next_gen, overlay, claims_seq, tier, immediate)
    }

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
        let idx_state = std::mem::take(&mut self.idx_state);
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
        self.idx_state = idx_state;
        self.publish_generation_inner(next_gen, overlay, claims_seq, tier, true)
    }

    pub fn apply_claims_and_publish(
        &mut self,
        affected_fn: Option<u64>,
        overlay: &ClaimsOverlay,
        claims_seq: u64,
        tier: IsolationTier,
        rerender_cached_fns: bool,
    ) -> Result<Manifest, FactsError> {
        self.idx_state.rendered = None;
        let next_gen = self.generation + 1;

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

    pub fn sync_claims_seq_and_publish(
        &mut self,
        overlay: &ClaimsOverlay,
        claims_seq: u64,
        tier: IsolationTier,
    ) -> Result<Manifest, FactsError> {
        let next_gen = self.generation + 1;
        self.publish_generation_inner(next_gen, overlay, claims_seq, tier, true)
    }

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

    fn publish_generation_inner(
        &mut self,
        target_gen: u64,
        overlay: &ClaimsOverlay,
        claims_seq: u64,
        tier: IsolationTier,
        immediate: bool,
    ) -> Result<Manifest, FactsError> {
        let idx_dir = self.idx_dir();
        let mut idx_state = std::mem::take(&mut self.idx_state).verified_on_disk(&idx_dir);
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

        let reusable = idx_state
            .rendered
            .take()
            .filter(|rendered| rendered.overlay == *overlay);
        let (rendered, unpublished_idx_files) = match reusable {
            Some(rendered) => (rendered.restamped(target_gen), None),
            None => {
                let (rendered, idx_files) = self.render_idx(overlay, target_gen)?;
                (rendered, Some(idx_files))
            }
        };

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
            idx_files: rendered.entries.clone(),
        };

        if !immediate
            && let Some(last) = self.last_published_at
            && last.elapsed() < self.publish_min_interval
        {
            if unpublished_idx_files.is_none() {
                idx_state.rendered = Some(rendered);
            }
            self.idx_state = idx_state;
            self.pending_publish = true;
            return Ok(manifest);
        }

        if let Some(idx_files) = unpublished_idx_files {
            publish_idx_files_cached(&idx_dir, &idx_files, &mut idx_state.file_hashes)?;
        }
        idx_state.rendered = Some(rendered);

        publish_sqlite_snapshot(&self.conn, &self.pub_dir, "facts.db")?;

        let manifest_kv = manifest.to_kv_string()?;
        write_atomic_synced_data(
            &self.pub_dir,
            "MANIFEST",
            manifest_kv.as_bytes(),
            PublishMode::ReadOnly,
        )?;

        self.idx_state = idx_state;
        self.last_published_at = Some(Instant::now());
        self.pending_publish = false;
        Ok(manifest)
    }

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

    fn render_idx(
        &self,
        overlay: &ClaimsOverlay,
        generation: u64,
    ) -> Result<(RenderedIdx, Vec<IdxFile>), FactsError> {
        let idx_files = render_idx_files(&self.load_workspace_facts()?, overlay)?;
        let rendered = RenderedIdx {
            overlay: overlay.clone(),
            entries: idx_manifest_entries(&idx_files, generation),
        };
        Ok((rendered, idx_files))
    }

    fn load_workspace_facts(&self) -> Result<WorkspaceFacts, FactsError> {
        let mut out = WorkspaceFacts::default();

        let safe_index: HashMap<&'static str, u16> = SAFE_TOKENS
            .iter()
            .enumerate()
            .map(|(i, &name)| (name, i as u16))
            .collect();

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
                    "import" => imp_by_slot
                        .get(&callee_va)
                        .or_else(|| imp_by_stub.get(&callee_va))
                        .copied(),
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
                let flags = u32::try_from(r.get::<_, i64>(8)?).unwrap_or(0) & FN_FLAGS_KNOWN;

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

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    use lyse_proto::claim::ClaimValue;
    use lyse_proto::handle::{HandleKind, HandleLoc};
    use lyse_proto::token::{Keyword, Layout};
    use lyse_proto::wire::{
        CallRecord, FnAlgoRecord, FnBoundsRecord, FnImmRecord, FnProfileRecord, FnRecord,
        FnTokenStream, ImpRecord, SegRecord, StrRecord, SymRecord, XrefRecord,
    };
    use lyse_render::{ClaimSubject, IDX_FILE_NAMES};
    use rusqlite::types::Value;

    use super::*;
    use crate::util::open_immutable_ro;

    const EXPECTED_SECONDARY_INDEXES: [&str; 19] = [
        "idx_call_callee_site ON call(callee_va, site_va)",
        "idx_call_caller_site ON call(caller_va, site_va)",
        "idx_fn_algo_fn ON fn_algo(fn_va)",
        "idx_fn_algo_tag ON fn_algo(tag, fn_va)",
        "idx_fn_hash ON fn(fn_hash_ver, fn_hash)",
        "idx_fn_imm_fn ON fn_imm(fn_va, insn_va)",
        "idx_fn_imm_val ON fn_imm(val, fn_va)",
        "idx_fn_lib_entry ON fn(lib, entry_va)",
        "idx_imp_file_off ON imp(file_off)",
        "idx_imp_handle ON imp(handle)",
        "idx_imp_stub ON imp(stub_va)",
        "idx_imp_sym ON imp(sym)",
        "idx_str_file_off ON str(file_off)",
        "idx_str_handle ON str(handle)",
        "idx_sym_file_off ON sym(file_off)",
        "idx_sym_va ON sym(va)",
        "idx_type_name ON type(name)",
        "idx_xref_fn_from ON xref(fn_va, from_va)",
        "idx_xref_to_from ON xref(to_va, from_va)",
    ];

    const TIER: IsolationTier = IsolationTier::MicrovmStrict;
    const BASE: u64 = 0x1000_4000;
    const F1: u64 = BASE;
    const F2: u64 = BASE + 0x100;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let n = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let p =
                std::env::temp_dir().join(format!("lyse-facts-{label}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }

        fn open(&self) -> WorkspaceStore {
            self.open_with_interval(Duration::ZERO)
        }

        fn open_with_interval(&self, interval: Duration) -> WorkspaceStore {
            WorkspaceStore::open(&self.0, SliceSha256::digest(b"facts-test"), interval).unwrap()
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn handle(kind: HandleKind, off: u64) -> Handle {
        Handle::from_raw_bytes(kind, HandleLoc::FileOff(off), &off.to_le_bytes())
    }

    fn sample_facts(n_fns: u64) -> T0T1Facts {
        let str_va = |i: u64| BASE + 0x8_0000 + 0x20 * i;
        let stub_va = |i: u64| BASE + 0x6_0000 + 0x10 * i;
        let mut facts = T0T1Facts {
            format: TargetFormatIsa::MachoArm64,
            segs: vec![SegRecord {
                va: BASE,
                size: 0x10_0000,
                file_off: 0,
                file_size: 0x10_0000,
                perms: 5,
                kind: WireSegKind::Code,
                slice_offset: 0,
            }],
            fns: Vec::new(),
            calls: Vec::new(),
            xrefs: Vec::new(),
            strs: Vec::new(),
            imps: Vec::new(),
            syms: Vec::new(),
            asm_streams: Vec::new(),
            fn_imms: Vec::new(),
            fn_algos: Vec::new(),
            fn_profiles: Vec::new(),
            fn_bounds: Vec::new(),
        };
        for i in 0..n_fns {
            let va = BASE + 0x100 * i;
            facts.fns.push(FnRecord {
                entry_va: va,
                size: 0x80,
                is_lib: false,
                lib_safe_token: None,
                fn_content_hash: FnContentHash {
                    alg: FnHashAlg::LyseFnHashV1,
                    hash: Sha256::digest(&va.to_le_bytes()),
                },
                block_count: 1,
                sym: None,
                sym_safe_token: None,
                flags: 0,
            });
            facts.calls.push(CallRecord {
                from_va: va + 4,
                to_va: BASE,
                kind: CallKind::Direct,
            });
            facts.calls.push(CallRecord {
                from_va: va + 8,
                to_va: stub_va(i),
                kind: CallKind::Direct,
            });
            facts.xrefs.push(XrefRecord {
                from_va: va + 12,
                to_va: str_va(i),
                kind: WireXrefKind::Addr,
            });
            facts.strs.push(StrRecord {
                handle: handle(HandleKind::Str, 0x8_0000 + 0x20 * i),
                va: Some(str_va(i)),
                file_off: 0x8_0000 + 0x20 * i,
                len: 5,
            });
            facts.imps.push(ImpRecord {
                handle: handle(HandleKind::Sym, 0x9_0000 + 0x20 * i),
                va: BASE + 0x7_0000 + 8 * i,
                safe_token: None,
                stub_va: Some(stub_va(i)),
                file_off: 0x9_0000 + 0x20 * i,
                byte_len: 6,
            });
            facts.syms.push(SymRecord {
                handle: handle(HandleKind::Sym, 0xa_0000 + 0x20 * i),
                va: Some(va),
                file_off: 0xa_0000 + 0x20 * i,
                byte_len: 4,
                safe_token: None,
            });
            facts.asm_streams.push(FnTokenStream {
                entry_va: va,
                tokens: tokens(),
            });
            facts.fn_imms.push(FnImmRecord {
                fn_va: va,
                insn_va: va + 16,
                val: 0x9e37 + i,
                width: 4,
            });
            facts.fn_algos.push(FnAlgoRecord {
                fn_va: va,
                tag: AlgoTag::ALL[0],
                hits: 1,
                total: 2,
            });
            facts.fn_profiles.push(FnProfileRecord {
                fn_va: va,
                n_loops: 1,
                n_mul: 0,
                n_rot: 0,
                n_xor: 0,
                n_tbl: 0,
                n_simd: 0,
            });
            facts.fn_bounds.push(FnBoundsRecord {
                fn_va: va,
                frame_bytes: 0x40,
                buf_slot_off: -0x20,
                buf_slot_bytes: 0x10,
                guard_arg: 1,
                guard_kind: BoundsGuardKind::ALL[0],
                guard_lo: 0,
                guard_hi: 16,
                sink_kind: BoundsSinkKind::ALL[0],
                verdict: BoundsVerdict::ALL[0],
            });
        }
        facts
    }

    fn tokens() -> Vec<Token> {
        vec![
            Token::Keyword(Keyword::Return),
            Token::Layout(Layout::Newline),
        ]
    }

    fn named(va: u64, name: &str) -> ClaimsOverlay {
        let mut overlay = ClaimsOverlay::default();
        overlay
            .set_winner(ClaimSubject::Function(va), &ClaimValue::Name(name.into()))
            .unwrap();
        overlay
    }

    fn ipa_container() -> MobileContainerFacts {
        MobileContainerFacts {
            kind: ContainerKind::Ipa,
            entry_count: 1,
            badpack_flags: 0,
            signing_scheme_mask: 0,
            dex_count: 0,
            dex_class_count: 0,
            dex_method_count: 0,
            axml_permission_count: 0,
            axml_component_count: 0,
            arsc_entry_count: 0,
            info_plist_present: true,
            entitlements_count: 0,
            objc_class_count: 0,
            objc_method_count: 0,
            swift_type_count: 0,
            code_sig_flags: 0,
            package_name_sha256: None,
            embedded_slices: Vec::new(),
            fact_handles: Vec::new(),
        }
    }

    fn ingest(
        ws: &mut WorkspaceStore,
        facts: &T0T1Facts,
        overlay: &ClaimsOverlay,
    ) -> Result<Manifest, FactsError> {
        ws.ingest_t0_t1_and_publish(
            BinarySha256::digest(b"facts-test"),
            SliceId::Thin,
            facts,
            overlay,
            0,
            TIER,
        )
    }

    fn decomp(
        ws: &mut WorkspaceStore,
        overlay: &ClaimsOverlay,
        claims_seq: u64,
        immediate: bool,
    ) -> Result<Manifest, FactsError> {
        ws.publish_decompiled_fn(
            F1,
            RenderEngine::Kuna,
            &tokens(),
            overlay,
            claims_seq,
            TIER,
            false,
            immediate,
        )
    }

    fn secondary_indexes(conn: &Connection) -> Vec<String> {
        conn.prepare(
            "SELECT sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL ORDER BY name",
        )
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|sql| {
            sql.unwrap()
                .strip_prefix("CREATE INDEX ")
                .unwrap()
                .to_string()
        })
        .collect()
    }

    fn assert_indexed_and_sound(conn: &Connection) {
        assert_eq!(secondary_indexes(conn), EXPECTED_SECONDARY_INDEXES);
        for pragma in ["PRAGMA quick_check", "PRAGMA integrity_check"] {
            let verdict: String = conn.query_row(pragma, [], |r| r.get(0)).unwrap();
            assert_eq!(verdict, "ok", "{pragma}");
        }
    }

    fn rows(conn: &Connection, table: &str) -> Vec<Vec<Value>> {
        let mut stmt = conn
            .prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))
            .unwrap();
        let width = stmt.column_count();
        stmt.query_map([], |r| (0..width).map(|i| r.get(i)).collect())
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn all_rows(conn: &Connection) -> Vec<(&'static str, Vec<Vec<Value>>)> {
        INGEST_RESET_TABLES
            .into_iter()
            .chain(["type", "meta"])
            .map(|table| (table, rows(conn, table)))
            .collect()
    }

    fn idx_inodes(ws: &WorkspaceStore) -> Vec<u64> {
        IDX_FILE_NAMES
            .iter()
            .map(|n| fs::metadata(ws.idx_dir().join(n)).unwrap().ino())
            .collect()
    }

    fn idx_text(ws: &WorkspaceStore, name: &str) -> String {
        fs::read_to_string(ws.idx_dir().join(name)).unwrap()
    }

    fn idx_content(manifest: &Manifest) -> Vec<(String, u64, Sha256)> {
        manifest
            .idx_files
            .values()
            .map(|e| (e.name.clone(), e.rows, e.sha256))
            .collect()
    }

    fn assert_published(ws: &WorkspaceStore, manifest: &Manifest) {
        let on_disk = Manifest::parse(&fs::read_to_string(ws.manifest_path()).unwrap()).unwrap();
        assert_eq!(&on_disk, manifest);
        assert_eq!(manifest.idx_files.len(), IDX_FILE_NAMES.len());
        for name in IDX_FILE_NAMES {
            assert!(manifest.idx_files.contains_key(name), "{name}");
        }
        for (name, entry) in &manifest.idx_files {
            assert_eq!(entry.generation, manifest.generation, "{name}");
            assert_eq!(
                entry.sha256,
                Sha256::digest(idx_text(ws, name).as_bytes()),
                "{name}"
            );
        }
    }

    #[test]
    fn fresh_and_reopened_ingest_leave_every_secondary_index_sound() {
        let dir = TestDir::new("indexes");
        let overlay = ClaimsOverlay::default();
        let mut ws = dir.open();
        assert_indexed_and_sound(&ws.conn);

        ingest(&mut ws, &sample_facts(40), &overlay).unwrap();
        for table in INGEST_RESET_TABLES {
            assert!(!rows(&ws.conn, table).is_empty(), "{table} has no rows");
        }
        assert_indexed_and_sound(&ws.conn);
        assert_indexed_and_sound(&open_immutable_ro(&ws.published_facts_path()).unwrap());
        ws.insert_type_row(1, "struct", 8, "type_1").unwrap();
        drop(ws);

        let mut ws = dir.open();
        assert_indexed_and_sound(&ws.conn);
        ingest(&mut ws, &sample_facts(25), &overlay).unwrap();
        assert_eq!(rows(&ws.conn, "fn").len(), 25);
        assert_eq!(rows(&ws.conn, "type").len(), 1);
        assert_indexed_and_sound(&ws.conn);
        assert_indexed_and_sound(&open_immutable_ro(&ws.published_facts_path()).unwrap());
    }

    #[test]
    fn open_adds_missing_secondary_indexes_to_an_existing_database() {
        let dir = TestDir::new("migrate");
        let mut ws = dir.open();
        ingest(&mut ws, &sample_facts(10), &ClaimsOverlay::default()).unwrap();
        ws.conn
            .execute_batch(
                "DROP INDEX idx_str_file_off; DROP INDEX idx_sym_file_off;
                 DROP INDEX idx_imp_file_off; DROP INDEX idx_imp_stub;",
            )
            .unwrap();
        let before = all_rows(&ws.conn);
        drop(ws);

        let ws = dir.open();
        assert_indexed_and_sound(&ws.conn);
        assert_eq!(all_rows(&ws.conn), before);
    }

    #[test]
    fn failed_ingest_restores_prior_rows_and_indexes() {
        let dir = TestDir::new("rollback");
        let overlay = ClaimsOverlay::default();
        let mut ws = dir.open();
        let published = ingest(&mut ws, &sample_facts(20), &overlay).unwrap();
        ws.insert_type_row(1, "struct", 8, "type_1").unwrap();
        let before = all_rows(&ws.conn);

        let mut bad = sample_facts(30);
        bad.syms.last_mut().unwrap().handle = handle(HandleKind::Str, 0x1234);
        assert!(matches!(
            ingest(&mut ws, &bad, &overlay),
            Err(FactsError::DisallowedTextCell(_))
        ));
        assert_eq!(all_rows(&ws.conn), before);
        assert_indexed_and_sound(&ws.conn);
        assert_eq!(ws.current_generation(), published.generation);
        assert_published(&ws, &published);

        let next = decomp(&mut ws, &overlay, 0, true).unwrap();
        assert_eq!(idx_content(&next), idx_content(&published));
        ingest(&mut ws, &sample_facts(30), &overlay).unwrap();
        assert_eq!(rows(&ws.conn, "fn").len(), 30);
        assert_indexed_and_sound(&ws.conn);
    }

    #[test]
    fn cli_successor_and_import_lookups_search_indexes() {
        let dir = TestDir::new("plans");
        let mut ws = dir.open();
        ingest(&mut ws, &sample_facts(40), &ClaimsOverlay::default()).unwrap();
        let published = open_immutable_ro(&ws.published_facts_path()).unwrap();
        ws.conn.execute_batch("ANALYZE").unwrap();
        let plan = |conn: &Connection, sql: &str| -> String {
            conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map([0i64], |r| r.get::<_, String>(3))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
                .join("\n")
        };
        for (sql, searches) in [
            (
                "SELECT MIN(file_off) FROM str WHERE file_off > ?1 AND (blob_rel IS NULL OR blob_rel = '')",
                &["SEARCH str USING INDEX idx_str_file_off (file_off>?)"][..],
            ),
            (
                "SELECT MIN(file_off) FROM sym WHERE file_off > ?1 AND byte_len > 0",
                &["SEARCH sym USING INDEX idx_sym_file_off (file_off>?)"],
            ),
            (
                "SELECT MIN(file_off) FROM imp WHERE file_off > ?1 AND byte_len > 0",
                &["SEARCH imp USING INDEX idx_imp_file_off (file_off>?)"],
            ),
            (
                "SELECT c.callee_va, (SELECT i.handle FROM imp i WHERE i.slot_va = c.callee_va OR i.stub_va = c.callee_va ORDER BY i.slot_va ASC LIMIT 1) FROM call c WHERE c.caller_va = ?1",
                &[
                    "MULTI-INDEX OR",
                    "SEARCH i USING INTEGER PRIMARY KEY (rowid=?)",
                    "SEARCH i USING INDEX idx_imp_stub (stub_va=?)",
                ],
            ),
        ] {
            for (stats, conn) in [("no stats", &published), ("ANALYZE", &ws.conn)] {
                let got = plan(conn, sql);
                for search in searches {
                    assert!(got.contains(search), "{stats}: {sql}\n{got}");
                }
                assert!(!got.contains("SCAN"), "{stats}: {sql}\n{got}");
            }
        }
    }

    #[test]
    fn decomp_only_publish_reuses_idx_without_reading_facts_again() {
        let dir = TestDir::new("idx-reuse");
        let overlay = named(F1, "parse_header");
        let mut ws = dir.open();
        let m1 = ingest(&mut ws, &sample_facts(8), &overlay).unwrap();
        assert_published(&ws, &m1);
        let inodes = idx_inodes(&ws);

        let renamed = "UPDATE fn SET name = ?2 WHERE entry_va = ?1";
        ws.conn
            .execute(renamed, params![F2 as i64, "malloc"])
            .unwrap();
        for claims_seq in [0, 7] {
            let m = decomp(&mut ws, &overlay, claims_seq, true).unwrap();
            assert_eq!(m.claims_seq, claims_seq);
            assert_eq!(m.pseudocode_fns, 1);
            assert_eq!(idx_content(&m), idx_content(&m1));
            assert_eq!(idx_inodes(&ws), inodes);
            assert_published(&ws, &m);
        }
        let asm = ws.rerender_fn_asm(F2, &overlay, 7, TIER).unwrap();
        assert_eq!(idx_content(&asm), idx_content(&m1));
        assert_published(&ws, &asm);

        ws.conn
            .execute(renamed, params![F2 as i64, format!("sub_{F2:x}")])
            .unwrap();
        drop(ws);
        let mut restarted = dir.open();
        assert!(restarted.idx_state.rendered.is_none());
        let rebuilt = decomp(&mut restarted, &overlay, 7, true).unwrap();
        assert_eq!(idx_content(&rebuilt), idx_content(&m1));
        assert_published(&restarted, &rebuilt);
    }

    #[test]
    fn deleting_any_idx_file_rebuilds_the_whole_directory() {
        let dir = TestDir::new("idx-missing");
        let overlay = named(F1, "parse_header");
        let mut ws = dir.open();
        let m1 = ingest(&mut ws, &sample_facts(8), &overlay).unwrap();
        for name in IDX_FILE_NAMES {
            let inodes = idx_inodes(&ws);
            fs::remove_file(ws.idx_dir().join(name)).unwrap();
            let m = decomp(&mut ws, &overlay, 0, true).unwrap();
            assert_eq!(idx_content(&m), idx_content(&m1), "{name}");
            assert_published(&ws, &m);
            assert!(
                idx_inodes(&ws).iter().zip(&inodes).all(|(a, b)| a != b),
                "{name}"
            );
        }
    }

    #[test]
    fn overlay_changes_rebuild_idx_even_when_claims_seq_does_not_move() {
        let dir = TestDir::new("idx-overlay");
        let (old, new) = (named(F1, "parse_header"), named(F1, "decode_frame"));
        let mut ws = dir.open();
        ingest(&mut ws, &sample_facts(8), &old).unwrap();
        ws.sync_claims_seq_and_publish(&old, 9, TIER).unwrap();

        for (overlay, present, absent) in [
            (&new, "decode_frame", "parse_header"),
            (&old, "parse_header", "decode_frame"),
        ] {
            let m = decomp(&mut ws, overlay, 9, true).unwrap();
            assert_eq!(m.claims_seq, 9);
            assert_published(&ws, &m);
            for file in ["functions.tsv", "calls.tsv"] {
                let text = idx_text(&ws, file);
                assert!(text.contains(present), "{file}: {text}");
                assert!(!text.contains(absent), "{file}: {text}");
            }
        }

        let m = ws
            .apply_claims_and_publish(Some(F1), &new, 10, TIER, false)
            .unwrap();
        assert_published(&ws, &m);
        assert!(idx_text(&ws, "functions.tsv").contains("decode_frame"));

        let m = ingest(&mut ws, &sample_facts(12), &new).unwrap();
        assert_eq!(m.idx_files["functions.tsv"].rows, 12);
        assert_published(&ws, &m);
    }

    #[test]
    fn throttled_publish_does_not_mark_unwritten_idx_as_published() {
        let dir = TestDir::new("idx-throttle");
        let (old, new) = (named(F1, "parse_header"), named(F1, "decode_frame"));
        let mut ws = dir.open_with_interval(Duration::from_secs(3600));
        ingest(&mut ws, &sample_facts(8), &old).unwrap();

        decomp(&mut ws, &old, 0, false).unwrap();
        assert!(ws.pending_publish);
        assert!(ws.idx_state.rendered.is_some());

        decomp(&mut ws, &new, 1, false).unwrap();
        assert!(ws.pending_publish);
        assert!(idx_text(&ws, "functions.tsv").contains("parse_header"));

        let m = decomp(&mut ws, &new, 1, true).unwrap();
        assert!(!ws.pending_publish);
        assert_published(&ws, &m);
        assert!(idx_text(&ws, "functions.tsv").contains("decode_frame"));
    }

    #[test]
    fn failed_publish_invalidates_the_idx_cache() {
        let dir = TestDir::new("idx-failed");
        let overlay = named(F1, "parse_header");
        let mut ws = dir.open();
        let m1 = ingest(&mut ws, &sample_facts(8), &overlay).unwrap();

        let fn_file = ws.fn_dir().join(format!("0x{F1:x}.c"));
        for blocked in [ws.manifest_path(), ws.published_facts_path(), fn_file] {
            let inodes = idx_inodes(&ws);
            let _ = fs::remove_file(&blocked);
            fs::create_dir(&blocked).unwrap();
            assert!(matches!(
                decomp(&mut ws, &overlay, 0, true),
                Err(FactsError::Io(_))
            ));
            assert!(ws.idx_state.rendered.is_none(), "{}", blocked.display());
            assert!(ws.idx_state.file_hashes.is_empty());
            fs::remove_dir(&blocked).unwrap();

            let m = decomp(&mut ws, &overlay, 0, true).unwrap();
            assert!(ws.idx_state.rendered.is_some());
            assert_eq!(idx_content(&m), idx_content(&m1));
            assert_published(&ws, &m);
            assert!(idx_inodes(&ws).iter().zip(&inodes).all(|(a, b)| a != b));
        }
    }

    #[test]
    fn container_facts_rendered_without_claims_are_not_reused_for_a_claims_overlay() {
        let dir = TestDir::new("idx-container");
        let overlay = named(F1, "parse_header");
        let mut ws = dir.open();
        ingest(&mut ws, &sample_facts(8), &overlay).unwrap();
        fs::remove_file(ws.manifest_path()).unwrap();
        let ipa = BinarySha256::digest(b"ipa");
        ws.record_mobile_container_facts(ipa, &ipa_container(), None, 0, TIER)
            .unwrap();
        assert!(!idx_text(&ws, "functions.tsv").contains("parse_header"));

        let m = decomp(&mut ws, &overlay, 0, true).unwrap();
        assert_published(&ws, &m);
        assert!(idx_text(&ws, "functions.tsv").contains("parse_header"));
    }

    #[test]
    fn container_only_ingest_does_not_republish_the_cleared_native_idx() {
        let dir = TestDir::new("idx-container-only");
        let overlay = named(F1, "parse_header");
        let mut ws = dir.open();
        let native = ingest(&mut ws, &sample_facts(8), &overlay).unwrap();
        assert_eq!(native.idx_files["functions.tsv"].rows, 8);

        let ipa = BinarySha256::digest(b"ipa");
        ws.ingest_mobile_container_only_and_publish(ipa, &ipa_container(), &overlay, 0, TIER)
            .unwrap();
        let m = Manifest::parse(&fs::read_to_string(ws.manifest_path()).unwrap()).unwrap();
        assert_published(&ws, &m);
        for file in ["functions.tsv", "calls.tsv"] {
            assert_eq!(m.idx_files[file].rows, 0, "{file}");
            assert!(!idx_text(&ws, file).contains("parse_header"), "{file}");
        }
    }
}
