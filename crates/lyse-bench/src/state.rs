//! Writer for a published `$LYSE_STATE` tree (ARCHITECTURE.md 4.1, 4.2).
//!
//! Used by `perf-synth` and by the leak suite's host-side publisher. Snapshots
//! are built in a temporary file in the destination directory, use the
//! rollback-journal format, are set to `0444`, and are moved into place with
//! `rename()` (INV-DB-1).

use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use lyse_proto::caps::CapabilityMatrix;
use lyse_proto::id::SliceSha256;
use lyse_proto::manifest::Manifest;
use rusqlite::{Connection, params};

use crate::bail;
use crate::util::Result;

/// `facts.db` DDL. Columns and indexes follow `tests/perf/queries.sql` and the
/// reference snapshot of `scripts/perf-gate.py`. The V10 Wave 2 `fn_imm`, `fn_algo`,
/// `fn_profile`, and `fn_bounds` tables are byte-identical to `lyse-daemon`'s DDL.
pub const FACTS_DDL: &str = "
CREATE TABLE meta(key TEXT PRIMARY KEY, value) WITHOUT ROWID;
CREATE TABLE seg(va INTEGER PRIMARY KEY, size INTEGER, file_off INTEGER, file_size INTEGER,
                 perm TEXT, kind TEXT, slice_off INTEGER, name TEXT);
CREATE TABLE fn(entry_va INTEGER PRIMARY KEY, size INTEGER, name TEXT, lib INTEGER,
                n_blocks INTEGER, fn_hash_ver INTEGER, fn_hash BLOB,
                c_need_gen INTEGER, asm_need_gen INTEGER, engine TEXT, sym TEXT);
CREATE INDEX fn_lib ON fn(lib, entry_va);
CREATE TABLE call(caller_va INTEGER, site_va INTEGER, callee_va INTEGER, kind TEXT);
CREATE INDEX call_callee ON call(callee_va, site_va);
CREATE INDEX call_caller ON call(caller_va, site_va);
CREATE TABLE xref(from_va INTEGER, to_va INTEGER, fn_va INTEGER, kind TEXT);
CREATE INDEX xref_to ON xref(to_va, from_va);
CREATE INDEX xref_fn ON xref(fn_va, from_va);
CREATE TABLE str(va INTEGER PRIMARY KEY, file_off INTEGER, len INTEGER, enc TEXT, handle TEXT);
CREATE INDEX str_handle ON str(handle);
CREATE TABLE imp(slot_va INTEGER PRIMARY KEY, stub_va INTEGER, lib TEXT, sym TEXT,
                 ordinal INTEGER, file_off INTEGER, len INTEGER);
CREATE INDEX imp_sym ON imp(sym);
CREATE TABLE sym(handle TEXT PRIMARY KEY, va INTEGER, file_off INTEGER, byte_len INTEGER,
                 safe_token TEXT);
CREATE INDEX sym_va ON sym(va);
CREATE TABLE type(id INTEGER PRIMARY KEY, kind TEXT, size INTEGER, name TEXT);
CREATE INDEX type_name ON type(name);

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
";

/// `claims.db` snapshot DDL readable by both `tests/perf/queries.sql`
/// (`claim.id`, `check.att_id`) and `lyse-cli` (`claim.claim_id`, and the
/// signed `payload`/`signature` on `check` rows that `lyse view att@<id>` verifies).
pub const CLAIMS_DDL: &str = "
CREATE TABLE claim(id INTEGER PRIMARY KEY, claim_id INTEGER NOT NULL, slice_sha256 TEXT,
                   binary_sha256 TEXT, slice_id TEXT, entry_va INTEGER, kind TEXT, value TEXT,
                   tier TEXT, rev INTEGER, retracted INTEGER, contradicted INTEGER,
                   fn_hash_alg TEXT, fn_content_hash TEXT, assumptions_count INTEGER,
                   isolation_tier TEXT, created_seq INTEGER);
CREATE INDEX claim_subject ON claim(slice_sha256, entry_va, kind);
CREATE INDEX claim_kind ON claim(slice_sha256, kind, entry_va);
CREATE INDEX claim_by_claim_id ON claim(claim_id);
CREATE TABLE claim_impl(claim_id INTEGER PRIMARY KEY, source TEXT NOT NULL);
CREATE TABLE \"check\"(id INTEGER PRIMARY KEY, claim_id INTEGER, mode TEXT, verdict TEXT,
                     att_id TEXT, payload BLOB, signature BLOB, isolation_tier TEXT,
                     fn_hash_alg TEXT, fn_content_hash TEXT, assumptions_count INTEGER,
                     fail_input_hex TEXT, fail_observable TEXT, fail_pc INTEGER,
                     created_seq INTEGER);
CREATE INDEX check_claim ON \"check\"(claim_id);
CREATE INDEX check_att ON \"check\"(att_id);
";

/// `jobs.db` snapshot DDL read by `lyse status <job_id>`.
pub const JOBS_DDL: &str = "
CREATE TABLE job(job_id TEXT PRIMARY KEY, job_key TEXT, kind TEXT, slice_sha256 TEXT,
                 state TEXT, error_code INTEGER, created_ms INTEGER, updated_ms INTEGER);
";

/// One `claims.db` claim row.
#[derive(Debug, Clone)]
pub struct ClaimRow {
    pub id: i64,
    pub slice_sha256: String,
    pub binary_sha256: String,
    pub slice_id: String,
    pub entry_va: u64,
    pub kind: String,
    pub value: String,
    pub tier: String,
    pub rev: i64,
    pub retracted: bool,
    pub contradicted: bool,
    pub fn_hash_alg: Option<String>,
    pub fn_content_hash: Option<String>,
    pub assumptions_count: i64,
    pub isolation_tier: Option<String>,
    pub created_seq: i64,
    pub impl_source: Option<String>,
}

/// One `claims.db` check row (an attestation when `payload` is set).
#[derive(Debug, Clone, Default)]
pub struct CheckRow {
    pub id: i64,
    pub claim_id: i64,
    pub mode: String,
    pub verdict: String,
    pub att_id: Option<String>,
    pub payload: Option<Vec<u8>>,
    pub signature: Option<Vec<u8>>,
    pub isolation_tier: Option<String>,
    pub fn_hash_alg: Option<String>,
    pub fn_content_hash: Option<String>,
    pub assumptions_count: Option<i64>,
    pub fail_input_hex: Option<String>,
    pub fail_observable: Option<String>,
    pub fail_pc: Option<u64>,
    pub created_seq: i64,
}

/// One `jobs.db` row.
#[derive(Debug, Clone)]
pub struct JobRow {
    pub job_id: String,
    pub job_key: String,
    pub kind: String,
    pub slice_sha256: Option<String>,
    pub state: String,
    pub error_code: Option<i64>,
    pub created_ms: i64,
    pub updated_ms: i64,
}

/// Paths of a state tree.
#[derive(Debug, Clone)]
pub struct StateLayout {
    pub root: PathBuf,
}

impl StateLayout {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }

    pub fn samples(&self) -> PathBuf {
        self.root.join("samples")
    }
    pub fn ws(&self, slice: &SliceSha256) -> PathBuf {
        self.root.join("ws").join(slice.to_string())
    }
    pub fn trust_pub_dir(&self) -> PathBuf {
        self.root.join("trust-pub")
    }
    pub fn claims_db(&self) -> PathBuf {
        self.trust_pub_dir().join("claims.db")
    }
    pub fn pub_dir(&self) -> PathBuf {
        self.root.join("pub")
    }
    pub fn jobs_db(&self) -> PathBuf {
        self.pub_dir().join("jobs.db")
    }
    pub fn trust_pub(&self) -> PathBuf {
        self.root.join("trust.pub")
    }

    /// Create the directory skeleton of 4.1 (`out/` is `1770` in production;
    /// here it is owner-writable since every role runs as one user).
    pub fn create_skeleton(&self) -> Result<()> {
        for d in [
            self.samples(),
            self.trust_pub_dir(),
            self.pub_dir(),
            self.root.join("run"),
            self.root.join("ws"),
        ] {
            fs::create_dir_all(&d)?;
        }
        Ok(())
    }

    pub fn create_workspace(&self, slice: &SliceSha256) -> Result<PathBuf> {
        let ws = self.ws(slice);
        for sub in ["idx", "fn", "blob", "out"] {
            fs::create_dir_all(ws.join(sub))?;
        }
        Ok(ws)
    }

    /// Store slice bytes at `samples/<slice_sha256>` with mode `0444`.
    pub fn write_sample(&self, slice: &SliceSha256, bytes: &[u8]) -> Result<PathBuf> {
        let p = self.samples().join(slice.to_string());
        write_readonly(&p, bytes)?;
        Ok(p)
    }

    pub fn write_caps(&self) -> Result<()> {
        write_readonly(
            &self.pub_dir().join("caps.tsv"),
            CapabilityMatrix::wave1_default().to_tsv().as_bytes(),
        )
    }

    pub fn write_manifest(&self, ws_dir: &Path, manifest: &Manifest) -> Result<()> {
        let text = manifest
            .to_kv_string()
            .map_err(|e| crate::util::err(format!("MANIFEST: {e}")))?;
        write_readonly(&ws_dir.join("MANIFEST"), text.as_bytes())
    }
}

/// Write a file through a temporary name, set `0444`, then rename. No fsync:
/// these are test fixtures, and a crash simply means regenerating them.
pub fn write_readonly(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| crate::util::err("path has no parent"))?;
    fs::create_dir_all(dir)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| crate::util::err("bad file name"))?;
    let tmp = dir.join(format!(".{name}.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    fs::write(&tmp, bytes)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o444))?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Builder for one published SQLite snapshot.
pub struct SnapshotBuilder {
    pub conn: Connection,
    tmp: PathBuf,
    dest: PathBuf,
}

impl SnapshotBuilder {
    /// Start a snapshot at `dest` (built in a temporary file beside it).
    pub fn create(dest: &Path, ddl: &str) -> Result<Self> {
        let dir = dest
            .parent()
            .ok_or_else(|| crate::util::err("snapshot path has no parent"))?;
        fs::create_dir_all(dir)?;
        let name = dest.file_name().and_then(|n| n.to_str()).unwrap_or("db");
        let tmp = dir.join(format!(".{name}.build.{}", std::process::id()));
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let _ = fs::remove_file(format!("{}{suffix}", tmp.display()));
        }
        let conn = Connection::open(&tmp)?;
        conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=OFF;")?;
        conn.execute_batch(ddl)?;
        Ok(Self {
            conn,
            tmp,
            dest: dest.to_path_buf(),
        })
    }

    /// Run `ANALYZE`, close, check the rollback-journal header, set `0444`,
    /// and rename into place.
    pub fn publish(self) -> Result<PathBuf> {
        self.conn.execute_batch("ANALYZE;")?;
        drop(self.conn);
        let mut hdr = [0u8; 20];
        fs::File::open(&self.tmp)?.read_exact(&mut hdr)?;
        if hdr[18] != 1 || hdr[19] != 1 {
            bail!("{} is not a rollback-journal database", self.dest.display());
        }
        for suffix in ["-wal", "-shm", "-journal"] {
            if Path::new(&format!("{}{suffix}", self.tmp.display())).exists() {
                bail!("side file {suffix} exists next to {}", self.tmp.display());
            }
        }
        fs::set_permissions(&self.tmp, fs::Permissions::from_mode(0o444))?;
        fs::rename(&self.tmp, &self.dest)?;
        Ok(self.dest)
    }
}

/// Insert claim and check rows into a `CLAIMS_DDL` connection.
pub fn insert_claims(conn: &Connection, claims: &[ClaimRow], checks: &[CheckRow]) -> Result<()> {
    let tx = conn.unchecked_transaction()?;
    {
        let mut st = tx.prepare(
            "INSERT INTO claim VALUES (?1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        )?;
        let mut st_impl = tx.prepare("INSERT INTO claim_impl(claim_id, source) VALUES (?1, ?2)")?;
        for c in claims {
            st.execute(params![
                c.id,
                c.slice_sha256,
                c.binary_sha256,
                c.slice_id,
                c.entry_va as i64,
                c.kind,
                c.value,
                c.tier,
                c.rev,
                c.retracted as i64,
                c.contradicted as i64,
                c.fn_hash_alg,
                c.fn_content_hash,
                c.assumptions_count,
                c.isolation_tier,
                c.created_seq,
            ])?;
            if let Some(ref src) = c.impl_source {
                st_impl.execute(params![c.id, src])?;
            }
        }
        let mut st = tx.prepare(
            "INSERT INTO \"check\" VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )?;
        for k in checks {
            st.execute(params![
                k.id,
                k.claim_id,
                k.mode,
                k.verdict,
                k.att_id,
                k.payload,
                k.signature,
                k.isolation_tier,
                k.fn_hash_alg,
                k.fn_content_hash,
                k.assumptions_count,
                k.fail_input_hex,
                k.fail_observable,
                k.fail_pc.map(|v| v as i64),
                k.created_seq,
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// Publish `trust-pub/claims.db`.
pub fn publish_claims(
    layout: &StateLayout,
    claims: &[ClaimRow],
    checks: &[CheckRow],
) -> Result<PathBuf> {
    fs::create_dir_all(layout.trust_pub_dir())?;
    let b = SnapshotBuilder::create(&layout.claims_db(), CLAIMS_DDL)?;
    insert_claims(&b.conn, claims, checks)?;
    b.publish()
}

/// Publish `pub/jobs.db`.
pub fn publish_jobs(layout: &StateLayout, jobs: &[JobRow]) -> Result<PathBuf> {
    let b = SnapshotBuilder::create(&layout.jobs_db(), JOBS_DDL)?;
    {
        let mut st = b
            .conn
            .prepare("INSERT INTO job VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)")?;
        for j in jobs {
            st.execute(params![
                j.job_id,
                j.job_key,
                j.kind,
                j.slice_sha256,
                j.state,
                j.error_code,
                j.created_ms,
                j.updated_ms
            ])?;
        }
    }
    b.publish()
}

/// Write `fn/` file contents produced by `lyse-render` with mode `0444`.
pub fn write_fn_file(fn_dir: &Path, name: &str, contents: &str) -> Result<()> {
    write_readonly(&fn_dir.join(name), contents.as_bytes())
}
