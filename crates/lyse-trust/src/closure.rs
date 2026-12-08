#![forbid(unsafe_code)]

//! Closure transfer key for `ClaimKind::Impl` (§4.3 transfer, V3-1C).
//!
//! `fn_content_hash` v1 zeroes call targets, PC-relative displacements, and relocated
//! operands, so a caller stays byte-identical when a callee or a referenced constant
//! table changes. An `impl` claim describes the whole computation, so `lyse-trustd`
//! transfers it only when the *closure key* of the source function equals the closure
//! key of the destination function.
//!
//! The closure key is SHA-256 over a canonical encoding of the rooted graph reachable
//! from the function:
//!
//! - **Function nodes** contribute their `fn_content_hash` and their ordered out-edges.
//!   Nodes are numbered in breadth-first discovery order, and an edge to a node that is
//!   already numbered encodes only its index. Cycles therefore terminate, and two rooted
//!   graphs produce equal keys exactly when they are isomorphic under the edge order.
//! - **Edges** are ordered by call-site offset from the function entry (stable, because
//!   equal `fn_content_hash` implies equal block and instruction offsets), then by edge
//!   class and kind, then by the child's content. No absolute address enters the key.
//! - **Imports** are leaves identified by the full name bytes (and ordinal).
//! - **Data references** are leaves identified by the full raw bytes of the *cell* that
//!   contains the referenced address. Cell boundaries are only addresses that are known
//!   object starts: function entries, symbol values, import slots, and segment edges.
//!   `str` rows are deliberately not boundaries: the T0 string scanner reports any run of
//!   four printable bytes, including runs inside S-boxes and CRC tables, and splitting a
//!   table there would hide edits behind the split. In a stripped binary a cell is thus
//!   the whole remainder of the segment, which is coarse but never misses a changed byte
//!   in the referenced object. Zero-fill (`bss`) bytes are encoded by length.
//! - **Indirect calls** without a resolved target are an explicit marker leaf. The call
//!   instruction itself is covered by the caller's `fn_content_hash`, and any static
//!   pointer it loads is a data reference whose cell bytes are hashed.
//!
//! A key is *unknown* (and `impl` transfer is refused) when the closure cannot be proven
//! complete: missing or inconsistent facts, a fact table at its wire cap, a direct call to
//! an address that is neither a function entry nor an import, a data reference outside
//! every segment, an unreadable or mismatching slice copy, or a closure larger than
//! [`MAX_CLOSURE_FNS`] functions or deeper than [`MAX_CLOSURE_DEPTH`] call levels.
//!
//! INV-1A-1: slice bytes are read only as opaque ranges whose bounds come from `facts.db`,
//! after the whole slice copy is hashed and compared with its `slice_sha256` name.
//! Nothing here interprets a binary format.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;
use std::ops::Bound;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use lyse_proto::hash::Sha256Hasher;
use lyse_proto::id::{FnContentHash, FnHashAlg, Sha256, SliceSha256};
use lyse_proto::wire::{MAX_CALLS, MAX_XREFS, TransferFnEntry};
use rusqlite::{Connection, OpenFlags};

/// Maximum call depth (edges from the root) explored for one closure key.
pub const MAX_CLOSURE_DEPTH: u32 = 16;
/// Maximum number of function nodes in one closure, the root included.
pub const MAX_CLOSURE_FNS: usize = 256;

const KEY_DOMAIN: &[u8] = b"lyse-impl-closure-v1";
const CELL_DOMAIN: &[u8] = b"lyse-impl-closure-cell-v1";
const NAME_DOMAIN: &[u8] = b"lyse-impl-closure-name-v1";
const READ_CHUNK: usize = 65_536;

/// Why a closure key could not be computed. Every reason refuses `impl` transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClosureUnknown {
    /// The published `facts.db` is missing, unreadable, or has an unexpected schema.
    FactsUnavailable,
    /// The published `facts.db` names a different slice or a different function table
    /// than the authoritative table in the transfer request (for example a generation skew).
    FactsMismatch,
    /// The `call` or `xref` table reached its wire cap, so edges may be missing.
    FactsTruncated,
    /// The slice copy is missing, unreadable, too short, or does not hash to its name.
    SliceBytesUnavailable,
    /// The closure is deeper than [`MAX_CLOSURE_DEPTH`].
    DepthExceeded,
    /// The closure has more than [`MAX_CLOSURE_FNS`] functions.
    TooManyFns,
    /// A call or branch leaves the function for an address that is neither a function
    /// entry nor an import.
    UnresolvedCallTarget,
    /// A call is marked `import` but no import or symbol names its target.
    UnresolvedImport,
    /// A data reference lies outside every segment, in two overlapping segments, or in a
    /// file-backed segment without a known file offset.
    UnmappedData,
}

/// Bytes of one slice, read as opaque ranges.
pub struct SliceBytes {
    source: ByteSource,
}

enum ByteSource {
    /// A content-addressed slice copy. It is hashed in full on first use.
    File {
        path: PathBuf,
        expected: SliceSha256,
        state: FileState,
    },
    #[cfg(test)]
    Memory(Vec<u8>),
}

enum FileState {
    Unopened,
    Verified(File),
    Failed,
}

impl SliceBytes {
    /// Read from the slice copy at `path`, which must hash to `expected` (checked lazily,
    /// only when a closure needs data or import-name bytes).
    pub fn content_addressed_file(path: PathBuf, expected: SliceSha256) -> Self {
        Self {
            source: ByteSource::File {
                path,
                expected,
                state: FileState::Unopened,
            },
        }
    }

    #[cfg(test)]
    pub(crate) fn memory(bytes: Vec<u8>) -> Self {
        Self {
            source: ByteSource::Memory(bytes),
        }
    }

    /// Feed `len` bytes at slice offset `off` into `hasher`.
    fn hash_range(
        &mut self,
        off: u64,
        len: u64,
        hasher: &mut Sha256Hasher,
    ) -> Result<(), ClosureUnknown> {
        let end = off
            .checked_add(len)
            .ok_or(ClosureUnknown::SliceBytesUnavailable)?;
        match &mut self.source {
            ByteSource::File {
                path,
                expected,
                state,
            } => {
                if matches!(state, FileState::Unopened) {
                    *state = match open_verified(path, expected) {
                        Some(f) => FileState::Verified(f),
                        None => FileState::Failed,
                    };
                }
                let FileState::Verified(file) = state else {
                    return Err(ClosureUnknown::SliceBytesUnavailable);
                };
                let mut buf = vec![0u8; READ_CHUNK];
                let mut pos = off;
                while pos < end {
                    let n = usize::try_from((end - pos).min(READ_CHUNK as u64))
                        .map_err(|_| ClosureUnknown::SliceBytesUnavailable)?;
                    file.read_exact_at(&mut buf[..n], pos)
                        .map_err(|_| ClosureUnknown::SliceBytesUnavailable)?;
                    hasher.update(&buf[..n]);
                    pos += n as u64;
                }
                Ok(())
            }
            #[cfg(test)]
            ByteSource::Memory(bytes) => {
                let (Ok(s), Ok(e)) = (usize::try_from(off), usize::try_from(end)) else {
                    return Err(ClosureUnknown::SliceBytesUnavailable);
                };
                let range = bytes
                    .get(s..e)
                    .ok_or(ClosureUnknown::SliceBytesUnavailable)?;
                hasher.update(range);
                Ok(())
            }
        }
    }
}

/// Open `path` and accept it only if its full contents hash to `expected`.
///
/// Later range reads use the same open file, so a rename over `path` cannot swap bytes.
fn open_verified(path: &Path, expected: &SliceSha256) -> Option<File> {
    let file = File::open(path).ok()?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0u8; READ_CHUNK];
    let mut reader = &file;
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    (hasher.finalize() == expected.as_sha256().0).then_some(file)
}

/// Kind of a control-flow edge (a `call` row, or a `call` / `branch` `xref` row).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum ControlKind {
    Direct = 1,
    Indirect = 2,
    Tail = 3,
    Import = 4,
    XrefCall = 5,
    XrefBranch = 6,
}

/// Kind of a data reference (`read` / `write` / `addr` `xref` row).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum DataKind {
    Read = 1,
    Write = 2,
    Addr = 3,
}

/// One `fn` row.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FnRow {
    pub entry_va: u64,
    pub size: u64,
    pub fn_content_hash: FnContentHash,
}

/// One edge leaving a function: a `call` row, or an `xref` row attributed to `fn_va`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct EdgeRow {
    pub fn_va: u64,
    pub site_va: u64,
    pub target_va: u64,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum EdgeKind {
    Control(ControlKind),
    Data(DataKind),
}

impl EdgeKind {
    const fn class_and_code(self) -> (u8, u8) {
        match self {
            Self::Control(k) => (1, k as u8),
            Self::Data(k) => (2, k as u8),
        }
    }
}

/// One `seg` row.
#[derive(Debug, Clone)]
pub(crate) struct SegRow {
    pub va: u64,
    pub size: u64,
    /// `None` when the stored offset is negative (an engine's unknown-offset sentinel).
    pub file_off: Option<u64>,
    pub file_size: u64,
    pub perm: String,
    pub kind: String,
}

/// Where an import or symbol name lives in the slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NameRow {
    pub file_off: u64,
    pub byte_len: u64,
    /// Canonical handle text; identifies the name only when `byte_len == 0`.
    pub handle: String,
    pub ordinal: i64,
}

/// Rows of one slice's `facts.db` that the closure reads.
#[derive(Debug, Clone, Default)]
pub(crate) struct FactsRows {
    pub meta_slice_sha256: Option<String>,
    pub fns: Vec<FnRow>,
    pub edges: Vec<EdgeRow>,
    pub n_call_rows: usize,
    pub n_xref_rows: usize,
    pub segs: Vec<SegRow>,
    /// `(slot_va, stub_va, name)` per `imp` row.
    pub imps: Vec<(u64, u64, NameRow)>,
    /// `(va, name)` per `sym` row with a VA.
    pub syms: Vec<(u64, NameRow)>,
}

impl FactsRows {
    /// Read the closure-relevant tables from a published `facts.db`.
    pub(crate) fn read(conn: &Connection) -> Result<Self, ClosureUnknown> {
        read_rows(conn).map_err(|_| ClosureUnknown::FactsUnavailable)?
    }
}

fn read_rows(conn: &Connection) -> rusqlite::Result<Result<FactsRows, ClosureUnknown>> {
    let tx = conn.unchecked_transaction()?;
    let mut rows = FactsRows {
        meta_slice_sha256: {
            let mut stmt = tx.prepare("SELECT value FROM meta WHERE key = 'slice_sha256'")?;
            let mut q = stmt.query([])?;
            match q.next()? {
                Some(r) => Some(r.get::<_, String>(0)?),
                None => None,
            }
        },
        ..FactsRows::default()
    };

    {
        let mut stmt = tx.prepare("SELECT entry_va, size, fn_hash_ver, fn_content_hash FROM fn")?;
        let mut q = stmt.query([])?;
        while let Some(r) = q.next()? {
            rows.fns.push(FnRow {
                entry_va: r.get::<_, i64>(0)? as u64,
                size: r.get::<_, i64>(1)? as u64,
                fn_content_hash: parse_fn_hash(r.get(2)?, &r.get::<_, String>(3)?),
            });
        }
    }
    {
        let mut stmt = tx.prepare("SELECT caller_va, site_va, callee_va, kind FROM call")?;
        let mut q = stmt.query([])?;
        while let Some(r) = q.next()? {
            rows.n_call_rows += 1;
            let kind = match r.get::<_, String>(3)?.as_str() {
                "direct" => ControlKind::Direct,
                "indirect" => ControlKind::Indirect,
                "tail" => ControlKind::Tail,
                "import" => ControlKind::Import,
                _ => return Ok(Err(ClosureUnknown::FactsUnavailable)),
            };
            rows.edges.push(EdgeRow {
                fn_va: r.get::<_, i64>(0)? as u64,
                site_va: r.get::<_, i64>(1)? as u64,
                target_va: r.get::<_, i64>(2)? as u64,
                kind: EdgeKind::Control(kind),
            });
        }
    }
    {
        let mut stmt = tx.prepare("SELECT fn_va, from_va, to_va, kind FROM xref")?;
        let mut q = stmt.query([])?;
        while let Some(r) = q.next()? {
            rows.n_xref_rows += 1;
            let kind = match r.get::<_, String>(3)?.as_str() {
                "read" => EdgeKind::Data(DataKind::Read),
                "write" => EdgeKind::Data(DataKind::Write),
                "addr" => EdgeKind::Data(DataKind::Addr),
                "call" => EdgeKind::Control(ControlKind::XrefCall),
                "branch" => EdgeKind::Control(ControlKind::XrefBranch),
                _ => return Ok(Err(ClosureUnknown::FactsUnavailable)),
            };
            rows.edges.push(EdgeRow {
                fn_va: r.get::<_, i64>(0)? as u64,
                site_va: r.get::<_, i64>(1)? as u64,
                target_va: r.get::<_, i64>(2)? as u64,
                kind,
            });
        }
    }
    {
        let mut stmt = tx.prepare("SELECT va, size, file_off, file_size, perm, kind FROM seg")?;
        let mut q = stmt.query([])?;
        while let Some(r) = q.next()? {
            let file_off = r.get::<_, i64>(2)?;
            rows.segs.push(SegRow {
                va: r.get::<_, i64>(0)? as u64,
                size: r.get::<_, i64>(1)? as u64,
                file_off: u64::try_from(file_off).ok(),
                file_size: r.get::<_, i64>(3)? as u64,
                perm: r.get(4)?,
                kind: r.get(5)?,
            });
        }
    }
    {
        let mut stmt =
            tx.prepare("SELECT slot_va, stub_va, handle, ordinal, file_off, byte_len FROM imp")?;
        let mut q = stmt.query([])?;
        while let Some(r) = q.next()? {
            rows.imps.push((
                r.get::<_, i64>(0)? as u64,
                r.get::<_, i64>(1)? as u64,
                NameRow {
                    handle: r.get(2)?,
                    ordinal: r.get(3)?,
                    file_off: r.get::<_, i64>(4)? as u64,
                    byte_len: r.get::<_, i64>(5)? as u64,
                },
            ));
        }
    }
    {
        let mut stmt =
            tx.prepare("SELECT va, handle, file_off, byte_len FROM sym WHERE va IS NOT NULL")?;
        let mut q = stmt.query([])?;
        while let Some(r) = q.next()? {
            rows.syms.push((
                r.get::<_, i64>(0)? as u64,
                NameRow {
                    handle: r.get(1)?,
                    ordinal: 0,
                    file_off: r.get::<_, i64>(2)? as u64,
                    byte_len: r.get::<_, i64>(3)? as u64,
                },
            ));
        }
    }
    tx.finish()?;
    Ok(Ok(rows))
}

/// Parse a stored `(fn_hash_ver, fn_content_hash)` pair exactly as `lysed` does when it
/// builds the transfer table, so equal rows compare equal.
fn parse_fn_hash(ver: i64, hex: &str) -> FnContentHash {
    match (
        u8::try_from(ver).ok().and_then(FnHashAlg::from_u8),
        hex.parse::<Sha256>().ok(),
    ) {
        (Some(alg), Some(hash)) => FnContentHash { alg, hash },
        _ => FnContentHash {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256::ZERO,
        },
    }
}

#[derive(Debug, Clone, Copy)]
struct FnNode {
    size: u64,
    hash: FnContentHash,
}

/// A resolved edge target.
#[derive(Debug, Clone, Copy)]
enum Child {
    Fn(u64),
    /// Leaf with a tag byte and a content digest.
    Leaf(u8, Sha256),
}

const LEAF_IMPORT: u8 = b'I';
const LEAF_DATA: u8 = b'D';
const LEAF_INDIRECT: u8 = b'?';

/// Closure facts for one slice, with caches for keys, cells, and names.
pub struct SliceClosureFacts {
    fns: BTreeMap<u64, FnNode>,
    /// Deduplicated `(site_off, kind, target_va)` edges per function entry.
    edges: BTreeMap<u64, Vec<(u64, EdgeKind, u64)>>,
    /// Import names by slot VA and by stub VA.
    imports: BTreeMap<u64, Vec<NameRow>>,
    /// Symbol names by VA, used to name `import` call targets that have no `imp` row.
    sym_names: BTreeMap<u64, Vec<NameRow>>,
    segs: Vec<SegRow>,
    boundaries: BTreeSet<u64>,
    bytes: SliceBytes,
    keys: HashMap<u64, Result<Sha256, ClosureUnknown>>,
    cells: HashMap<u64, Result<Sha256, ClosureUnknown>>,
    names: HashMap<u64, Result<Sha256, ClosureUnknown>>,
}

impl SliceClosureFacts {
    /// Load closure facts from the published `facts.db` at `facts_db` and check them
    /// against `slice_sha256` and the authoritative function table `fns`.
    pub fn load(
        facts_db: &Path,
        slice_sha256: &SliceSha256,
        fns: &[TransferFnEntry],
        bytes: SliceBytes,
    ) -> Result<Self, ClosureUnknown> {
        let conn = Connection::open_with_flags(
            facts_db,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| ClosureUnknown::FactsUnavailable)?;
        let rows = FactsRows::read(&conn)?;
        Self::from_rows(rows, slice_sha256, fns, bytes)
    }

    pub(crate) fn from_rows(
        rows: FactsRows,
        slice_sha256: &SliceSha256,
        authoritative: &[TransferFnEntry],
        bytes: SliceBytes,
    ) -> Result<Self, ClosureUnknown> {
        if rows.meta_slice_sha256.as_deref() != Some(slice_sha256.to_string().as_str()) {
            return Err(ClosureUnknown::FactsMismatch);
        }
        if rows.n_call_rows >= MAX_CALLS || rows.n_xref_rows >= MAX_XREFS {
            return Err(ClosureUnknown::FactsTruncated);
        }

        let mut fns = BTreeMap::new();
        for f in &rows.fns {
            fns.insert(
                f.entry_va,
                FnNode {
                    size: f.size,
                    hash: f.fn_content_hash,
                },
            );
        }
        // The published table must be the one `lysed` sent: same entries, same hashes.
        if fns.len() != authoritative.len()
            || authoritative.iter().any(|e| {
                fns.get(&e.fn_id.entry_va)
                    .is_none_or(|n| n.hash != e.fn_content_hash)
            })
        {
            return Err(ClosureUnknown::FactsMismatch);
        }

        let mut edges: BTreeMap<u64, Vec<(u64, EdgeKind, u64)>> = BTreeMap::new();
        for e in &rows.edges {
            // Rows outside every function span carry no attribution and are not part of
            // any closure.
            if !fns.contains_key(&e.fn_va) {
                continue;
            }
            edges.entry(e.fn_va).or_default().push((
                e.site_va.wrapping_sub(e.fn_va),
                e.kind,
                e.target_va,
            ));
        }
        for list in edges.values_mut() {
            list.sort_unstable();
            list.dedup();
        }

        let mut boundaries: BTreeSet<u64> = fns.keys().copied().collect();
        let mut imports: BTreeMap<u64, Vec<NameRow>> = BTreeMap::new();
        for (slot, stub, name) in rows.imps {
            if slot != 0 {
                boundaries.insert(slot);
                imports.entry(slot).or_default().push(name.clone());
            }
            if stub != 0 && stub != slot {
                boundaries.insert(stub);
                imports.entry(stub).or_default().push(name);
            }
        }
        let mut sym_names: BTreeMap<u64, Vec<NameRow>> = BTreeMap::new();
        for (va, name) in rows.syms {
            boundaries.insert(va);
            sym_names.entry(va).or_default().push(name);
        }
        let mut segs = rows.segs;
        segs.sort_by_key(|s| s.va);
        for s in &segs {
            boundaries.insert(s.va);
            boundaries.insert(s.va.saturating_add(s.size));
        }

        Ok(Self {
            fns,
            edges,
            imports,
            sym_names,
            segs,
            boundaries,
            bytes,
            keys: HashMap::new(),
            cells: HashMap::new(),
            names: HashMap::new(),
        })
    }

    /// Closure key of the function at `entry_va`.
    pub fn closure_key(&mut self, entry_va: u64) -> Result<Sha256, ClosureUnknown> {
        if let Some(k) = self.keys.get(&entry_va) {
            return *k;
        }
        let k = self.compute_key(entry_va);
        self.keys.insert(entry_va, k);
        k
    }

    fn compute_key(&mut self, root: u64) -> Result<Sha256, ClosureUnknown> {
        if !self.fns.contains_key(&root) {
            return Err(ClosureUnknown::FactsMismatch);
        }
        let mut index: HashMap<u64, u32> = HashMap::from([(root, 0)]);
        let mut order: Vec<(u64, u32)> = vec![(root, 0)];
        let mut h = Sha256Hasher::new();
        put_bytes(&mut h, KEY_DOMAIN);

        let mut next = 0;
        while next < order.len() {
            let (va, depth) = order[next];
            next += 1;
            let node = self.fns[&va];
            let children = self.ordered_children(va, node)?;

            h.update(b"F");
            h.update(&[node.hash.alg as u8]);
            h.update(&node.hash.hash.0);
            h.update(&(children.len() as u64).to_le_bytes());
            for (site_off, kind, child) in children {
                let (class, code) = kind.class_and_code();
                h.update(&site_off.to_le_bytes());
                h.update(&[class, code]);
                match child {
                    Child::Fn(target) => {
                        let idx = match index.get(&target) {
                            Some(&i) => i,
                            None => {
                                if depth + 1 > MAX_CLOSURE_DEPTH {
                                    return Err(ClosureUnknown::DepthExceeded);
                                }
                                if order.len() >= MAX_CLOSURE_FNS {
                                    return Err(ClosureUnknown::TooManyFns);
                                }
                                let i = order.len() as u32;
                                index.insert(target, i);
                                order.push((target, depth + 1));
                                i
                            }
                        };
                        h.update(b"f");
                        h.update(&idx.to_le_bytes());
                    }
                    Child::Leaf(tag, digest) => {
                        h.update(&[tag]);
                        h.update(&digest.0);
                    }
                }
            }
        }
        Ok(Sha256(h.finalize()))
    }

    /// Resolve and canonically order the out-edges of the function at `va`.
    fn ordered_children(
        &mut self,
        va: u64,
        node: FnNode,
    ) -> Result<Vec<(u64, EdgeKind, Child)>, ClosureUnknown> {
        let raw = self.edges.get(&va).cloned().unwrap_or_default();
        let own_end = va.saturating_add(node.size);
        let mut out = Vec::with_capacity(raw.len());
        for (site_off, kind, target) in raw {
            let child = match kind {
                EdgeKind::Control(ck) => {
                    if ck == ControlKind::Indirect && target == 0 {
                        Child::Leaf(LEAF_INDIRECT, Sha256::ZERO)
                    } else if self.imports.contains_key(&target) {
                        Child::Leaf(LEAF_IMPORT, self.import_digest(target, true)?)
                    } else if ck == ControlKind::Import {
                        if !self.sym_names.contains_key(&target) {
                            return Err(ClosureUnknown::UnresolvedImport);
                        }
                        Child::Leaf(LEAF_IMPORT, self.import_digest(target, false)?)
                    } else if self.fns.contains_key(&target) {
                        Child::Fn(target)
                    } else if target > va && target < own_end {
                        // Intra-function control flow is covered by `fn_content_hash`.
                        continue;
                    } else {
                        return Err(ClosureUnknown::UnresolvedCallTarget);
                    }
                }
                EdgeKind::Data(_) => {
                    if self.imports.contains_key(&target) {
                        Child::Leaf(LEAF_IMPORT, self.import_digest(target, true)?)
                    } else if self.fns.contains_key(&target) {
                        // Address of a function: its code is part of the computation.
                        Child::Fn(target)
                    } else {
                        Child::Leaf(LEAF_DATA, self.data_digest(target)?)
                    }
                }
            };
            out.push((site_off, kind, child, target.wrapping_sub(va)));
        }
        let fns = &self.fns;
        // Order by site, kind, then child content; the target's offset from the entry
        // only breaks ties between distinct children with identical content.
        let sort_key = |c: &Child| match *c {
            Child::Fn(t) => {
                let n = fns[&t];
                (0u8, n.hash.alg as u8, n.hash.hash.0)
            }
            Child::Leaf(tag, d) => (1u8, tag, d.0),
        };
        out.sort_by_key(|e| (e.0, e.1, sort_key(&e.2), e.3));
        Ok(out.into_iter().map(|(s, k, c, _)| (s, k, c)).collect())
    }

    /// Digest of the name set at `va` (from `imp` rows, or `sym` rows for `import` calls).
    fn import_digest(&mut self, va: u64, from_imp: bool) -> Result<Sha256, ClosureUnknown> {
        if from_imp && let Some(d) = self.names.get(&va) {
            return *d;
        }
        let rows = if from_imp {
            self.imports.get(&va)
        } else {
            self.sym_names.get(&va)
        }
        .cloned()
        .unwrap_or_default();
        let mut digests = Vec::with_capacity(rows.len());
        for r in &rows {
            let mut h = Sha256Hasher::new();
            put_bytes(&mut h, NAME_DOMAIN);
            h.update(&r.ordinal.to_le_bytes());
            if r.byte_len > 0 {
                h.update(b"B");
                h.update(&r.byte_len.to_le_bytes());
                self.bytes.hash_range(r.file_off, r.byte_len, &mut h)?;
            } else {
                h.update(b"H");
                put_bytes(&mut h, r.handle.as_bytes());
            }
            digests.push(h.finalize());
        }
        digests.sort_unstable();
        digests.dedup();
        let mut h = Sha256Hasher::new();
        h.update(&[u8::from(from_imp)]);
        h.update(&(digests.len() as u64).to_le_bytes());
        for d in &digests {
            h.update(d);
        }
        let d = Sha256(h.finalize());
        if from_imp {
            self.names.insert(va, Ok(d));
        }
        Ok(d)
    }

    /// Digest of the referenced address `target`: the containing cell's bytes plus the
    /// offset of `target` inside the cell.
    fn data_digest(&mut self, target: u64) -> Result<Sha256, ClosureUnknown> {
        let mut containing = self
            .segs
            .iter()
            .filter(|s| target >= s.va && target - s.va < s.size);
        let (Some(seg), None) = (containing.next(), containing.next()) else {
            return Err(ClosureUnknown::UnmappedData);
        };
        let seg = seg.clone();
        let seg_end = seg.va.saturating_add(seg.size);
        let cell_start = self
            .boundaries
            .range(..=target)
            .next_back()
            .copied()
            .unwrap_or(seg.va)
            .max(seg.va);
        let cell_end = self
            .boundaries
            .range((Bound::Excluded(target), Bound::Unbounded))
            .next()
            .copied()
            .unwrap_or(seg_end)
            .min(seg_end);

        let cell = match self.cells.get(&cell_start) {
            Some(c) => *c,
            None => {
                let c = self.cell_digest(&seg, cell_start, cell_end);
                self.cells.insert(cell_start, c);
                c
            }
        }?;
        let mut h = Sha256Hasher::new();
        h.update(&cell.0);
        h.update(&(target - cell_start).to_le_bytes());
        Ok(Sha256(h.finalize()))
    }

    fn cell_digest(
        &mut self,
        seg: &SegRow,
        start: u64,
        end: u64,
    ) -> Result<Sha256, ClosureUnknown> {
        let file_end = seg.va.saturating_add(seg.file_size.min(seg.size));
        let file_len = end.min(file_end).saturating_sub(start);
        let zero_len = (end - start) - file_len;
        let mut h = Sha256Hasher::new();
        put_bytes(&mut h, CELL_DOMAIN);
        put_bytes(&mut h, seg.kind.as_bytes());
        put_bytes(&mut h, seg.perm.as_bytes());
        h.update(&file_len.to_le_bytes());
        h.update(&zero_len.to_le_bytes());
        if file_len > 0 {
            let base = seg.file_off.ok_or(ClosureUnknown::UnmappedData)?;
            let off = base
                .checked_add(start - seg.va)
                .ok_or(ClosureUnknown::UnmappedData)?;
            self.bytes.hash_range(off, file_len, &mut h)?;
        }
        Ok(Sha256(h.finalize()))
    }
}

fn put_bytes(h: &mut Sha256Hasher, b: &[u8]) {
    h.update(&(b.len() as u64).to_le_bytes());
    h.update(b);
}

#[cfg(test)]
mod tests {
    use super::*;
    use lyse_proto::id::{BinarySha256, FnId, SliceId};

    const CODE_SIZE: u64 = 0x1000;
    const RO_SIZE: u64 = 0x200;

    fn hash(tag: &str) -> FnContentHash {
        FnContentHash {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256::digest(tag.as_bytes()),
        }
    }

    /// One slice: a code segment at `code_va` (file offset 0) and a read-only segment at
    /// `ro_va` (file offset `CODE_SIZE`) holding `ro` bytes.
    struct Slice {
        code_va: u64,
        ro_va: u64,
        bytes: Vec<u8>,
        rows: FactsRows,
    }

    impl Slice {
        fn new(code_va: u64, ro_va: u64, ro: &[u8]) -> Self {
            assert_eq!(ro.len() as u64, RO_SIZE);
            let mut bytes = vec![0xccu8; CODE_SIZE as usize];
            bytes.extend_from_slice(ro);
            let rows = FactsRows {
                segs: vec![
                    SegRow {
                        va: code_va,
                        size: CODE_SIZE,
                        file_off: Some(0),
                        file_size: CODE_SIZE,
                        perm: "r-x".into(),
                        kind: "code".into(),
                    },
                    SegRow {
                        va: ro_va,
                        size: RO_SIZE,
                        file_off: Some(CODE_SIZE),
                        file_size: RO_SIZE,
                        perm: "r--".into(),
                        kind: "rodata".into(),
                    },
                ],
                ..FactsRows::default()
            };
            Self {
                code_va,
                ro_va,
                bytes,
                rows,
            }
        }

        /// Add a function at code offset `off`.
        fn func(mut self, off: u64, h: &str) -> Self {
            self.rows.fns.push(FnRow {
                entry_va: self.code_va + off,
                size: 0x40,
                fn_content_hash: hash(h),
            });
            self
        }

        /// Add an edge from the function at code offset `from` (site `from + site`).
        fn edge(mut self, from: u64, site: u64, target_va: u64, kind: EdgeKind) -> Self {
            self.rows.edges.push(EdgeRow {
                fn_va: self.code_va + from,
                site_va: self.code_va + from + site,
                target_va,
                kind,
            });
            self
        }

        fn call(self, from: u64, site: u64, to: u64) -> Self {
            let target = self.code_va + to;
            self.edge(from, site, target, EdgeKind::Control(ControlKind::Direct))
        }

        fn read(self, from: u64, site: u64, ro_off: u64) -> Self {
            let target = self.ro_va + ro_off;
            self.edge(from, site, target, EdgeKind::Data(DataKind::Read))
        }

        fn sym(mut self, va: u64) -> Self {
            self.rows.syms.push((
                va,
                NameRow {
                    file_off: 0,
                    byte_len: 0,
                    handle: format!("sym@{va:x}"),
                    ordinal: 0,
                },
            ));
            self
        }

        fn slice_sha(&self) -> SliceSha256 {
            SliceSha256::digest(&self.bytes)
        }

        fn authoritative(&self) -> Vec<TransferFnEntry> {
            let bin = BinarySha256::digest(&self.bytes);
            self.rows
                .fns
                .iter()
                .map(|f| TransferFnEntry {
                    fn_id: FnId {
                        binary_sha256: bin,
                        slice_id: SliceId::Thin,
                        entry_va: f.entry_va,
                    },
                    fn_content_hash: f.fn_content_hash,
                })
                .collect()
        }

        fn facts(&self) -> Result<SliceClosureFacts, ClosureUnknown> {
            let slice = self.slice_sha();
            let mut rows = self.rows.clone();
            rows.meta_slice_sha256 = Some(slice.to_string());
            SliceClosureFacts::from_rows(
                rows,
                &slice,
                &self.authoritative(),
                SliceBytes::memory(self.bytes.clone()),
            )
        }

        fn key(&self, fn_off: u64) -> Result<Sha256, ClosureUnknown> {
            self.facts()?.closure_key(self.code_va + fn_off)
        }
    }

    fn sbox() -> Vec<u8> {
        (0..RO_SIZE)
            .map(|i| (i as u8).wrapping_mul(7) ^ 0x63)
            .collect()
    }

    /// `caller` (0x000) calls `helper` (0x100) and reads the table at rodata offset 0.
    fn caller_helper_sbox(code_va: u64, ro_va: u64, helper: &str, ro: &[u8]) -> Slice {
        Slice::new(code_va, ro_va, ro)
            .func(0x000, "caller")
            .func(0x100, helper)
            .call(0x000, 0x10, 0x100)
            .read(0x000, 0x20, 0)
    }

    #[test]
    fn unchanged_closure_has_equal_keys_after_relocation() {
        let v1 = caller_helper_sbox(0x1000, 0x3000, "helper", &sbox());
        let v2 = caller_helper_sbox(0x5_0000, 0x9_0000, "helper", &sbox());
        let k1 = v1.key(0).unwrap();
        assert_eq!(k1, v2.key(0).unwrap());
        // The key covers more than the own body: a bare function has a different key.
        let bare = Slice::new(0x1000, 0x3000, &sbox()).func(0, "caller");
        assert_ne!(k1, bare.key(0).unwrap());
    }

    #[test]
    fn changed_callee_changes_caller_key() {
        let v1 = caller_helper_sbox(0x1000, 0x3000, "helper", &sbox());
        let v2 = caller_helper_sbox(0x1000, 0x3000, "helper-v2", &sbox());
        assert_ne!(v1.key(0).unwrap(), v2.key(0).unwrap());
    }

    #[test]
    fn changed_rodata_changes_caller_key_even_past_interior_references() {
        let mut changed = sbox();
        changed[0x1c0] ^= 0xff;
        // A second function references the table interior (`&sbox[5]`); that reference
        // must not split the table and hide the change at 0x1c0 from `caller`.
        let build = |ro: &[u8]| {
            caller_helper_sbox(0x1000, 0x3000, "helper", ro)
                .func(0x200, "other")
                .edge(0x200, 0x8, 0x3005, EdgeKind::Data(DataKind::Addr))
        };
        assert_ne!(
            build(&sbox()).key(0).unwrap(),
            build(&changed).key(0).unwrap()
        );
    }

    #[test]
    fn symbol_boundaries_isolate_unrelated_objects() {
        // Symbols at rodata 0x000 (the table) and 0x100 (an unrelated object).
        let build = |ro: &[u8]| {
            caller_helper_sbox(0x1000, 0x3000, "helper", ro)
                .sym(0x3000)
                .sym(0x3100)
        };
        let mut unrelated = sbox();
        unrelated[0x150] ^= 0xff;
        let mut inside = sbox();
        inside[0x0ff] ^= 0xff;
        let k = build(&sbox()).key(0).unwrap();
        assert_eq!(k, build(&unrelated).key(0).unwrap());
        assert_ne!(k, build(&inside).key(0).unwrap());
    }

    #[test]
    fn data_reference_offset_inside_the_cell_is_part_of_the_key() {
        let a = Slice::new(0x1000, 0x3000, &sbox())
            .func(0, "f")
            .read(0, 0x10, 0x10);
        let b = Slice::new(0x1000, 0x3000, &sbox())
            .func(0, "f")
            .read(0, 0x10, 0x20);
        assert_ne!(a.key(0).unwrap(), b.key(0).unwrap());
    }

    #[test]
    fn cyclic_call_graph_terminates_and_is_canonical() {
        // caller -> a -> b -> a, b -> caller, a -> a (self recursion).
        let build = |code_va: u64, b_hash: &str| {
            Slice::new(code_va, code_va + 0x10_0000, &sbox())
                .func(0x000, "caller")
                .func(0x100, "a")
                .func(0x200, b_hash)
                .call(0x000, 0x10, 0x100)
                .call(0x100, 0x10, 0x200)
                .call(0x100, 0x18, 0x100)
                .call(0x200, 0x10, 0x100)
                .call(0x200, 0x20, 0x000)
        };
        let k1 = build(0x1000, "b").key(0).unwrap();
        assert_eq!(k1, build(0x7_0000, "b").key(0).unwrap());
        assert_ne!(k1, build(0x1000, "b-v2").key(0).unwrap());
        // Every node of the cycle has a key, and they differ by root.
        let s = build(0x1000, "b");
        let mut facts = s.facts().unwrap();
        let ka = facts.closure_key(0x1100).unwrap();
        assert_ne!(ka, k1);
        assert_eq!(facts.closure_key(0x1000).unwrap(), k1);
    }

    #[test]
    fn graph_shape_matters_not_only_the_node_set() {
        // Same three functions; v1: caller -> a -> b, v2: caller -> b -> a.
        let v1 = Slice::new(0x1000, 0x3000, &sbox())
            .func(0x000, "caller")
            .func(0x100, "a")
            .func(0x200, "b")
            .call(0x000, 0x10, 0x100)
            .call(0x100, 0x10, 0x200);
        let v2 = Slice::new(0x1000, 0x3000, &sbox())
            .func(0x000, "caller")
            .func(0x100, "a")
            .func(0x200, "b")
            .call(0x000, 0x10, 0x200)
            .call(0x200, 0x10, 0x100);
        assert_ne!(v1.key(0).unwrap(), v2.key(0).unwrap());
    }

    #[test]
    fn depth_and_size_bounds_refuse_instead_of_truncating() {
        let depth = MAX_CLOSURE_DEPTH as u64;
        let mut chain = Slice::new(0x1000, 0x3000, &sbox());
        for i in 0..=depth + 1 {
            chain = chain.func(i * 0x40, &format!("f{i}"));
            if i > 0 {
                chain = chain.call((i - 1) * 0x40, 0x10, i * 0x40);
            }
        }
        // Root at depth 0 reaches depth `MAX + 1`; the node one level down fits exactly.
        assert_eq!(chain.key(0), Err(ClosureUnknown::DepthExceeded));
        assert!(chain.key(0x40).is_ok());

        let mut wide = Slice::new(0x1000, 0x3000, &sbox()).func(0, "root");
        for i in 1..=MAX_CLOSURE_FNS as u64 {
            wide = wide.func(i * 8, &format!("leaf{i}")).call(0, i, i * 8);
        }
        assert_eq!(wide.key(0), Err(ClosureUnknown::TooManyFns));
    }

    #[test]
    fn indirect_calls_are_marked_and_unresolved_direct_calls_refuse() {
        let indirect = Slice::new(0x1000, 0x3000, &sbox()).func(0, "f").edge(
            0,
            0x10,
            0,
            EdgeKind::Control(ControlKind::Indirect),
        );
        let plain = Slice::new(0x1000, 0x3000, &sbox()).func(0, "f");
        assert_ne!(indirect.key(0).unwrap(), plain.key(0).unwrap());

        let stray = Slice::new(0x1000, 0x3000, &sbox())
            .func(0, "f")
            .call(0, 0x10, 0x800);
        assert_eq!(stray.key(0), Err(ClosureUnknown::UnresolvedCallTarget));

        // Branches inside the function's own span are covered by `fn_content_hash`.
        let local = Slice::new(0x1000, 0x3000, &sbox()).func(0, "f").edge(
            0,
            0x10,
            0x1020,
            EdgeKind::Control(ControlKind::XrefBranch),
        );
        assert_eq!(local.key(0).unwrap(), plain.key(0).unwrap());
    }

    #[test]
    fn imports_are_identified_by_name_bytes() {
        // Import names live in rodata at offsets 0x100 ("memcpy") / 0x110.
        let build = |name: &[u8]| {
            let mut ro = sbox();
            ro[0x100..0x100 + name.len()].copy_from_slice(name);
            let mut s = Slice::new(0x1000, 0x3000, &ro).func(0, "f");
            s.rows.imps.push((
                0x3180,
                0x1800,
                NameRow {
                    file_off: CODE_SIZE + 0x100,
                    byte_len: name.len() as u64,
                    handle: "imp@x".into(),
                    ordinal: 0,
                },
            ));
            s.call(0, 0x10, 0x800)
        };
        let k = build(b"memcpy").key(0).unwrap();
        assert_eq!(k, build(b"memcpy").key(0).unwrap());
        assert_ne!(k, build(b"memmov").key(0).unwrap());
    }

    #[test]
    fn inconsistent_facts_refuse() {
        let s = caller_helper_sbox(0x1000, 0x3000, "helper", &sbox());
        let slice = s.slice_sha();
        let mut rows = s.rows.clone();
        rows.meta_slice_sha256 = Some(slice.to_string());

        // Authoritative table disagrees on one hash.
        let mut auth = s.authoritative();
        auth[1].fn_content_hash = hash("other");
        let r = SliceClosureFacts::from_rows(
            rows.clone(),
            &slice,
            &auth,
            SliceBytes::memory(s.bytes.clone()),
        );
        assert_eq!(r.err(), Some(ClosureUnknown::FactsMismatch));

        // `facts.db` belongs to another slice.
        let other = SliceSha256::digest(b"other slice");
        let r = SliceClosureFacts::from_rows(
            rows.clone(),
            &other,
            &s.authoritative(),
            SliceBytes::memory(s.bytes.clone()),
        );
        assert_eq!(r.err(), Some(ClosureUnknown::FactsMismatch));

        // Tables at their wire cap may have dropped edges.
        let mut capped = rows;
        capped.n_xref_rows = MAX_XREFS;
        let r = SliceClosureFacts::from_rows(
            capped,
            &slice,
            &s.authoritative(),
            SliceBytes::memory(s.bytes.clone()),
        );
        assert_eq!(r.err(), Some(ClosureUnknown::FactsTruncated));

        // A data reference outside every segment.
        let unmapped = Slice::new(0x1000, 0x3000, &sbox()).func(0, "f").edge(
            0,
            0x10,
            0xdead_0000,
            EdgeKind::Data(DataKind::Read),
        );
        assert_eq!(unmapped.key(0), Err(ClosureUnknown::UnmappedData));
    }

    #[test]
    fn slice_copy_must_hash_to_its_name() {
        let dir = std::env::temp_dir().join(format!(
            "lyse-trust-closure-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("slice");
        std::fs::write(&path, b"0123456789").unwrap();

        let mut h = Sha256Hasher::new();
        let good = SliceSha256::digest(b"0123456789");
        let mut bytes = SliceBytes::content_addressed_file(path.clone(), good);
        assert!(bytes.hash_range(2, 4, &mut h).is_ok());
        assert_eq!(
            bytes.hash_range(8, 4, &mut h),
            Err(ClosureUnknown::SliceBytesUnavailable)
        );

        let bad = SliceSha256::digest(b"something else");
        let mut bytes = SliceBytes::content_addressed_file(path, bad);
        assert_eq!(
            bytes.hash_range(0, 1, &mut h),
            Err(ClosureUnknown::SliceBytesUnavailable)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zero_va_imports_are_not_indexed_as_target_zero() {
        // Undefined dynamic symbols without GOT/PLT relocations have slot_va=0, stub_va=0.
        // Neither a data xref to 0 nor a non-indirect control edge to 0 may match them.
        let mut data_zero = Slice::new(0x1000, 0x3000, &sbox()).func(0, "f").edge(
            0,
            0x10,
            0,
            EdgeKind::Data(DataKind::Read),
        );
        data_zero.rows.imps.push((
            0,
            0,
            NameRow {
                file_off: 0,
                byte_len: 0,
                handle: "imp:puts".into(),
                ordinal: 0,
            },
        ));
        assert_eq!(data_zero.key(0), Err(ClosureUnknown::UnmappedData));

        let mut call_zero = Slice::new(0x1000, 0x3000, &sbox()).func(0, "f").edge(
            0,
            0x10,
            0,
            EdgeKind::Control(ControlKind::Direct),
        );
        call_zero.rows.imps.push((
            0,
            0,
            NameRow {
                file_off: 0,
                byte_len: 0,
                handle: "imp:puts".into(),
                ordinal: 0,
            },
        ));
        assert_eq!(call_zero.key(0), Err(ClosureUnknown::UnresolvedCallTarget));
    }
}
