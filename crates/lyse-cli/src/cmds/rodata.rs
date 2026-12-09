#![forbid(unsafe_code)]

//! `--rodata` table previews and deterministic standard crypto-constant tags.
//!
//! Bytes are printed as hex or as C array initializers of hex numbers, never decoded to
//! text, so no target text reaches the output (INV-RED-7). Tags are closed labels picked
//! from a fixed list of well-known constants.

use std::collections::HashSet;
use std::fs::File;

use lyse_proto::hash::hex_encode;

use crate::cmds::view::read_exact_at;
use crate::db::{DataRef, FactsSchema, FnContext, WorkspaceSnapshot, has, pick};
use crate::env::LyseEnv;
use crate::graph::SegInfo;
use crate::output::Budget;

/// Read-only data references previewed by `--rodata`.
pub const MAX_RODATA_REFS: usize = 6;
/// Largest table previewed inline (a 1 KiB CRC table, four AES T-table rows, ...).
pub const RODATA_TABLE_MAX: u64 = 1024;
/// Previews up to this size print as one hex line.
const INLINE_HEX_MAX: usize = 32;
/// Fallback preview when a whole table does not fit the remaining budget.
const FALLBACK_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    Le,
    Be,
}

/// One well-known constant found in a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tag {
    pub label: &'static str,
    /// Natural element width in bytes (1, 4, or 8).
    pub width: u8,
    pub endian: Endian,
}

struct Pattern {
    label: &'static str,
    bytes: &'static [u8],
    width: u8,
    endian: Endian,
}

const fn pat(label: &'static str, bytes: &'static [u8], width: u8, endian: Endian) -> Pattern {
    Pattern {
        label,
        bytes,
        width,
        endian,
    }
}

/// Fixed signatures of standard crypto and checksum constants. Word tables carry the
/// first two words (or the 8-byte constant) so a random 4-byte match cannot tag a table.
const PATTERNS: &[Pattern] = &[
    pat(
        "aes-sbox",
        &[0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5],
        1,
        Endian::Le,
    ),
    pat(
        "aes-inv-sbox",
        &[0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38],
        1,
        Endian::Le,
    ),
    pat(
        "sha256-k",
        &[0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71],
        4,
        Endian::Le,
    ),
    pat(
        "sha256-k",
        &[0x42, 0x8a, 0x2f, 0x98, 0x71, 0x37, 0x44, 0x91],
        4,
        Endian::Be,
    ),
    pat(
        "sha256-iv",
        &[0x67, 0xe6, 0x09, 0x6a, 0x85, 0xae, 0x67, 0xbb],
        4,
        Endian::Le,
    ),
    pat(
        "sha256-iv",
        &[0x6a, 0x09, 0xe6, 0x67, 0xbb, 0x67, 0xae, 0x85],
        4,
        Endian::Be,
    ),
    pat(
        "sha512-k",
        &[0x22, 0xae, 0x28, 0xd7, 0x98, 0x2f, 0x8a, 0x42],
        8,
        Endian::Le,
    ),
    pat(
        "sha512-k",
        &[0x42, 0x8a, 0x2f, 0x98, 0xd7, 0x28, 0xae, 0x22],
        8,
        Endian::Be,
    ),
    pat("chacha-sigma", b"expand 32-byte k", 4, Endian::Le),
    pat("chacha-tau", b"expand 16-byte k", 4, Endian::Le),
    pat(
        "crc32-table",
        &[0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77],
        4,
        Endian::Le,
    ),
    pat(
        "crc32-table",
        &[0x00, 0x00, 0x00, 0x00, 0x77, 0x07, 0x30, 0x96],
        4,
        Endian::Be,
    ),
    pat("crc32-poly", &[0x20, 0x83, 0xb8, 0xed], 4, Endian::Le),
    pat("crc32-poly", &[0xed, 0xb8, 0x83, 0x20], 4, Endian::Be),
    pat(
        "md5-t",
        &[0x78, 0xa4, 0x6a, 0xd7, 0x56, 0xb7, 0xc7, 0xe8],
        4,
        Endian::Le,
    ),
    pat(
        "md5-t",
        &[0xd7, 0x6a, 0xa4, 0x78, 0xe8, 0xc7, 0xb7, 0x56],
        4,
        Endian::Be,
    ),
    pat(
        "md5-sha1-iv",
        &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
        4,
        Endian::Le,
    ),
    pat(
        "md5-sha1-iv",
        &[0x67, 0x45, 0x23, 0x01, 0xef, 0xcd, 0xab, 0x89],
        4,
        Endian::Be,
    ),
    pat(
        "siphash-iv",
        &[0x75, 0x65, 0x73, 0x70, 0x65, 0x6d, 0x6f, 0x73],
        8,
        Endian::Le,
    ),
    pat(
        "siphash-iv",
        &[0x73, 0x6f, 0x6d, 0x65, 0x70, 0x73, 0x65, 0x75],
        8,
        Endian::Be,
    ),
    pat(
        "blake2-sigma",
        &[
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 14, 10, 4, 8,
        ],
        1,
        Endian::Le,
    ),
    pat(
        "crc32c-table",
        &[0x00, 0x00, 0x00, 0x00, 0x0c, 0x83, 0x6b, 0xf2],
        4,
        Endian::Le,
    ),
    pat(
        "crc32c-table",
        &[0x00, 0x00, 0x00, 0x00, 0xf2, 0x6b, 0x83, 0x0c],
        4,
        Endian::Be,
    ),
];

/// Every distinct well-known constant in `bytes`, in [`PATTERNS`] order.
pub fn crypto_tags(bytes: &[u8]) -> Vec<Tag> {
    let mut out: Vec<Tag> = Vec::new();
    for p in PATTERNS {
        if out.iter().any(|t| t.label == p.label) {
            continue;
        }
        if bytes.windows(p.bytes.len()).any(|w| w == p.bytes) {
            out.push(Tag {
                label: p.label,
                width: p.width,
                endian: p.endian,
            });
        }
    }
    out
}

fn tag_list(tags: &[Tag]) -> String {
    tags.iter().map(|t| t.label).collect::<Vec<_>>().join(",")
}

/// Element layout of a table preview: `(width, endian)`.
fn layout(len: usize, tags: &[Tag]) -> (usize, Endian) {
    if let Some(t) = tags.iter().find(|t| t.width > 1)
        && len.is_multiple_of(usize::from(t.width))
    {
        return (usize::from(t.width), t.endian);
    }
    if tags.iter().any(|t| t.width == 1) || len <= 256 || !len.is_multiple_of(4) {
        (1, Endian::Le)
    } else {
        (4, Endian::Le)
    }
}

/// `lyse mem` flags that print a table of `len` bytes as a C array in its natural layout.
fn mem_flags(len: usize, tags: &[Tag]) -> &'static str {
    match layout(len, tags) {
        (8, Endian::Le) => "--u64",
        (8, Endian::Be) => "--u64 --be",
        (4, Endian::Le) => "--u32",
        (4, Endian::Be) => "--u32 --be",
        _ => "--u8",
    }
}

/// Render `bytes` at `va` as one atomic group: a single hex line for small previews,
/// else a C array initializer (`u8[]`, `u32le[]`, ...) of hex numbers.
pub fn render_table(va: u64, bytes: &[u8], extent: u64) -> Vec<String> {
    let tags = crypto_tags(bytes);
    let n = bytes.len();
    let more = if extent > n as u64 {
        format!(" of {extent}B")
    } else {
        String::new()
    };
    let tag_suffix = if tags.is_empty() {
        String::new()
    } else {
        format!(" [{}]", tag_list(&tags))
    };
    if n <= INLINE_HEX_MAX {
        return vec![format!(
            "// rodata 0x{va:x} ({n}B{more}): {}{tag_suffix}",
            hex_encode(bytes)
        )];
    }
    let (width, endian) = layout(n, &tags);
    let (ty, per_line) = match (width, endian) {
        (8, Endian::Le) => ("u64le", 4),
        (8, Endian::Be) => ("u64be", 4),
        (4, Endian::Le) => ("u32le", 8),
        (4, Endian::Be) => ("u32be", 8),
        _ => ("u8", 16),
    };
    let elems: Vec<String> = bytes
        .chunks_exact(width)
        .map(|c| {
            let mut v: u64 = 0;
            for i in 0..width {
                let b = match endian {
                    Endian::Le => c[width - 1 - i],
                    Endian::Be => c[i],
                };
                v = (v << 8) | u64::from(b);
            }
            format!("0x{v:0w$x}", w = width * 2)
        })
        .collect();
    let mut g = vec![format!(
        "// rodata 0x{va:x} ({n}B{more}){tag_suffix} {ty}[{}] = {{",
        elems.len()
    )];
    for chunk in elems.chunks(per_line) {
        g.push(format!("//   {},", chunk.join(",")));
    }
    g.push("// };".to_string());
    g
}

/// Read up to [`RODATA_TABLE_MAX`] bytes of each data reference, bounded by the next
/// referenced object. Returns `(ref, extent, bytes)`; `bytes` is `None` when unreadable.
fn read_tables<'a>(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    refs: impl Iterator<Item = &'a DataRef>,
) -> Vec<(&'a DataRef, u64, Option<Vec<u8>>)> {
    let schema = FactsSchema::load(&snap.facts);
    let sample = File::open(env.sample_path(&snap.slice_sha256)).ok();
    refs.map(|d| {
        let extent = snap.data_extent(&schema, d.va, d.file_off, d.max_avail);
        let n = extent.clamp(1, RODATA_TABLE_MAX) as usize;
        let mut raw = vec![0u8; n];
        let ok = sample
            .as_ref()
            .is_some_and(|f| read_exact_at(f, &mut raw, d.file_off).is_ok());
        (d, extent, ok.then_some(raw))
    })
    .collect()
}

/// Digest of one referenced table for cross-workspace comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableDigest {
    pub va: u64,
    pub extent: u64,
    /// First 12 hex digits of the SHA-256 of the previewed bytes.
    pub sha12: Option<String>,
    pub tags: Vec<&'static str>,
}

impl TableDigest {
    pub fn label(&self) -> String {
        let sha = self.sha12.as_deref().unwrap_or("unreadable");
        if self.tags.is_empty() {
            format!("0x{:x}[{}B {sha}]", self.va, self.extent)
        } else {
            format!(
                "0x{:x}[{}B {sha} {}]",
                self.va,
                self.extent,
                self.tags.join(",")
            )
        }
    }
}

/// SHA-256 prefix, extent, and tags of every data reference in `refs`.
pub fn table_digests(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    refs: &[DataRef],
) -> Vec<TableDigest> {
    read_tables(env, snap, refs.iter())
        .into_iter()
        .map(|(d, extent, raw)| TableDigest {
            va: d.va,
            extent,
            sha12: raw
                .as_deref()
                .map(|r| hex_encode(&lyse_frame::sha256(r)[..6])),
            tags: raw
                .as_deref()
                .map(|r| crypto_tags(r).into_iter().map(|t| t.label).collect())
                .unwrap_or_default(),
        })
        .collect()
}

/// `--rodata`: one atomic group per read-only data reference, within `budget`.
///
/// A table that does not fit whole falls back to a 32-byte hex line plus the
/// `lyse mem` command that shows the rest.
pub fn previews(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    ctx: &FnContext,
    budget: Budget,
) -> Vec<Vec<String>> {
    if ctx.data_refs.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut used = Budget { lines: 0, bytes: 0 };
    let tables = read_tables(env, snap, ctx.data_refs.iter().take(MAX_RODATA_REFS));
    let left = tables.len();
    for (i, (d, extent, raw)) in tables.into_iter().enumerate() {
        // Keep room for one line per remaining reference.
        let reserve = Budget {
            lines: left - i - 1,
            bytes: (left - i - 1) * 96,
        };
        let room = budget.saturating_sub(used).saturating_sub(reserve);
        let group = match raw {
            Some(raw) => {
                let full = render_table(d.va, &raw, extent);
                let cost = Budget::of_lines(&full);
                if cost.lines <= room.lines && cost.bytes < room.bytes {
                    full
                } else {
                    let k = raw.len().min(FALLBACK_BYTES);
                    let more = if extent > k as u64 {
                        format!(" of {extent}B")
                    } else {
                        String::new()
                    };
                    let tags = crypto_tags(&raw);
                    let tag_suffix = if tags.is_empty() {
                        String::new()
                    } else {
                        format!(" [{}]", tag_list(&tags))
                    };
                    let line = format!(
                        "// rodata 0x{:x} ({k}B{more}): {}{tag_suffix} (rest: lyse mem 0x{:x} {} {})",
                        d.va,
                        hex_encode(&raw[..k]),
                        d.va,
                        raw.len(),
                        mem_flags(raw.len(), &tags)
                    );
                    vec![line]
                }
            }
            None => vec![format!("// rodata 0x{:x}: unreadable", d.va)],
        };
        let cost = Budget::of_lines(&group);
        if used.lines + cost.lines > budget.lines || used.bytes + cost.bytes >= budget.bytes {
            break;
        }
        used.lines += cost.lines;
        used.bytes += cost.bytes;
        out.push(group);
    }
    out
}

/// One-line table summary for `--outline`: each data reference with its extent and tags.
pub fn table_summary(env: &LyseEnv, snap: &WorkspaceSnapshot, ctx: &FnContext) -> Option<String> {
    if ctx.data_refs.is_empty() {
        return None;
    }
    let items: Vec<String> = read_tables(env, snap, ctx.data_refs.iter())
        .into_iter()
        .map(|(d, extent, raw)| {
            let tags = raw.as_deref().map(crypto_tags).unwrap_or_default();
            if tags.is_empty() {
                format!("0x{:x}[{extent}B]", d.va)
            } else {
                format!("0x{:x}[{extent}B {}]", d.va, tag_list(&tags))
            }
        })
        .collect();
    Some(format!(
        "// rodata tables({}): {} (bytes: --rodata)",
        items.len(),
        items.join(" ")
    ))
}

// ---------------------------------------------------------------------------
// Inline immutable `.rodata` numeric constant annotations for `view` & `dossier`.
// ---------------------------------------------------------------------------

/// Maximum line length for repeated vector-load inline annotations.
const INLINE_VEC_REPEAT_MAX_LEN: usize = 160;
/// Hard line length cap for any inline annotation so output stays compact (INV-OUT-1).
const INLINE_ANNOT_MAX_LEN: usize = 220;

/// Read-only `.rodata` resolver that annotates `dat_<hex>` / `DAT_<hex>` references in
/// rendered `asm` and `c` lines with hex-only numeric values, strictly excluding any
/// range overlapping `str`, `sym`, or `imp` backing bytes (INV-RED-7).
pub struct InlineRodataResolver {
    ro_segs: Vec<SegInfo>,
    fn_ranges: Vec<(u64, u64)>,
    str_va_ranges: Vec<(u64, u64)>,
    protected_off_ranges: Vec<(u64, u64)>,
    sample: Option<File>,
}

impl InlineRodataResolver {
    /// Load read-only segment metadata, function ranges (to exclude code inside `r-x`),
    /// and protected `str`/`sym`/`imp` ranges from `facts.db`.
    pub fn load(env: &LyseEnv, snap: &WorkspaceSnapshot) -> Self {
        let schema = FactsSchema::load(&snap.facts);
        let all_segs = snap.segments(&schema).unwrap_or_default();
        let ro_segs: Vec<SegInfo> = all_segs
            .into_iter()
            .filter(|s| {
                s.file_size > 0
                    && !s.perm.contains('w')
                    && s.kind != "bss"
                    && (s.is_rodata() || s.perm == "r-x")
            })
            .collect();

        // Only needed to prevent annotating code bytes inside `r-x` segments (e.g. Mach-O __TEXT,__const).
        let mut fn_ranges: Vec<(u64, u64)> = Vec::new();
        if ro_segs.iter().any(|s| s.perm == "r-x")
            && has(&schema.fn_cols, "entry_va")
            && has(&schema.fn_cols, "size")
            && let Ok(mut stmt) = snap
                .facts
                .prepare("SELECT entry_va, size FROM fn ORDER BY entry_va")
            && let Ok(rows) = stmt.query_map([], |r| {
                let va = r.get::<_, i64>(0)? as u64;
                let sz = r.get::<_, Option<i64>>(1)?.unwrap_or(0).max(0) as u64;
                Ok((va, va.saturating_add(sz.max(1))))
            })
        {
            fn_ranges.extend(rows.filter_map(Result::ok));
        }

        let mut str_va_ranges: Vec<(u64, u64)> = Vec::new();
        let mut protected_off_ranges: Vec<(u64, u64)> = Vec::new();

        // Collect all `str` VA and sample file-offset ranges across both schemas.
        if !schema.str_cols.is_empty() {
            let va_expr = if has(&schema.str_cols, "va") {
                "s.va".to_string()
            } else if has(&schema.str_cols, "loc_kind") && has(&schema.str_cols, "loc_val") {
                "CASE WHEN s.loc_kind = 'va' THEN s.loc_val END".to_string()
            } else {
                "NULL".to_string()
            };
            let off_expr = pick(&schema.str_cols, "s", &["file_off"], "NULL");
            let len_expr = pick(&schema.str_cols, "s", &["byte_len", "len"], "0");
            let blob_expr = pick(&schema.str_cols, "s", &["blob_rel"], "NULL");
            let sql = format!("SELECT {va_expr}, {off_expr}, {len_expr}, {blob_expr} FROM str s");
            if let Ok(mut stmt) = snap.facts.prepare(&sql)
                && let Ok(rows) = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, Option<i64>>(0)?.map(|v| v as u64),
                        r.get::<_, Option<i64>>(1)?.map(|v| v.max(0) as u64),
                        r.get::<_, Option<i64>>(2)?.unwrap_or(0).max(0) as u64,
                        r.get::<_, Option<String>>(3)?,
                    ))
                })
            {
                for (va, off, len, blob_rel) in rows.filter_map(Result::ok) {
                    let span = len.max(1);
                    if let Some(v) = va {
                        str_va_ranges.push((v, v.saturating_add(span)));
                    }
                    let is_sample_backed = blob_rel.as_deref().is_none_or(str::is_empty);
                    if is_sample_backed && let Some(o) = off {
                        protected_off_ranges.push((o, o.saturating_add(span)));
                    }
                }
            }
        }

        // Also protect sample-backed `sym` and `imp` string bytes (INV-RED-7).
        for (table, cols) in [("sym", &schema.sym_cols), ("imp", &schema.imp_cols)] {
            if has(cols, "file_off") && (has(cols, "byte_len") || has(cols, "len")) {
                let len_col = if has(cols, "byte_len") {
                    "byte_len"
                } else {
                    "len"
                };
                let sql = format!("SELECT file_off, {len_col} FROM {table} WHERE {len_col} > 0");
                if let Ok(mut stmt) = snap.facts.prepare(&sql)
                    && let Ok(rows) = stmt.query_map([], |r| {
                        Ok((
                            r.get::<_, i64>(0)?.max(0) as u64,
                            r.get::<_, i64>(1)?.max(0) as u64,
                        ))
                    })
                {
                    for (o, len) in rows.filter_map(Result::ok) {
                        protected_off_ranges.push((o, o.saturating_add(len)));
                    }
                }
            }
        }

        let sample = File::open(env.sample_path(&snap.slice_sha256)).ok();
        Self {
            ro_segs,
            fn_ranges,
            str_va_ranges,
            protected_off_ranges,
            sample,
        }
    }

    fn overlaps_protected(&self, va: u64, file_off: u64, len: u64) -> bool {
        let va_end = va.saturating_add(len);
        if self
            .str_va_ranges
            .iter()
            .any(|&(lo, hi)| va < hi && lo < va_end)
        {
            return true;
        }
        let off_end = file_off.saturating_add(len);
        self.protected_off_ranges
            .iter()
            .any(|&(lo, hi)| file_off < hi && lo < off_end)
    }

    fn in_fn_body(&self, va: u64) -> bool {
        self.fn_ranges.iter().any(|&(lo, hi)| va >= lo && va < hi)
    }

    /// Resolve one `dat_<hex>` VA into a closed hex-only comment annotation.
    ///
    /// Returns `None` if `va` is not in an immutable non-`.bss` segment, overlaps any
    /// `str`/`sym`/`imp` bytes, or cannot be read from the sample file.
    pub fn lookup_annotation(&self, va: u64, is_vector: bool) -> Option<String> {
        let sample = self.sample.as_ref()?;
        let seg = self
            .ro_segs
            .iter()
            .find(|s| va >= s.va && va < s.va.saturating_add(s.file_size))?;
        if !seg.is_rodata() && self.in_fn_body(va) {
            return None;
        }
        let delta = va - seg.va;
        let file_off = seg.file_off.saturating_add(delta);
        let avail = seg.file_size - delta;

        if is_vector {
            if avail < 16 || self.overlaps_protected(va, file_off, 16) {
                return None;
            }
            let mut raw = [0u8; 16];
            read_exact_at(sample, &mut raw, file_off).ok()?;
            let w0 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let w1 = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
            let w2 = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
            let w3 = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
            if w0 == w1 && w1 == w2 && w2 == w3 {
                return Some(format!(" /* [0x{va:x}] = {{0x{w0:08x} x4}} */"));
            }
            return Some(format!(
                " /* [0x{va:x}] = {{0x{w0:08x}, 0x{w1:08x}, 0x{w2:08x}, 0x{w3:08x}}} */"
            ));
        }

        if avail >= 8 && !self.overlaps_protected(va, file_off, 8) {
            let mut raw = [0u8; 8];
            read_exact_at(sample, &mut raw, file_off).ok()?;
            let u32v = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let u64v = u64::from_le_bytes(raw);
            return Some(format!(
                " /* [0x{va:x}] = u32:0x{u32v:08x} u64:0x{u64v:016x} */"
            ));
        }
        if avail >= 4 && !self.overlaps_protected(va, file_off, 4) {
            let mut raw = [0u8; 4];
            read_exact_at(sample, &mut raw, file_off).ok()?;
            let u32v = u32::from_le_bytes(raw);
            return Some(format!(" /* [0x{va:x}] = u32:0x{u32v:08x} */"));
        }
        None
    }

    /// Annotate `dat_<hex>` / `DAT_<hex>` references in rendered `asm` or `c` content.
    ///
    /// Line count and line numbers are preserved verbatim; each unique `dat_<hex>` is
    /// annotated on its first occurrence (and on repeated vector loads while the line
    /// stays `<= 160` chars).
    pub fn annotate_content(&self, content: &str) -> String {
        if !has_dat_ref(content) {
            return content.to_string();
        }
        let mut seen: HashSet<u64> = HashSet::new();
        let mut out = String::with_capacity(content.len() + 256);
        let ends_nl = content.ends_with('\n');
        let mut lines = content.lines().enumerate().peekable();
        while let Some((idx, line)) = lines.next() {
            let mut rendered = line.to_string();
            let trimmed = line.trim_start();
            let skip =
                (idx == 0 && trimmed.starts_with("// lyse gen=")) || trimmed.starts_with("//");
            if !skip && has_dat_ref(line) {
                let is_vec = is_vector_load_line(line);
                let mut line_seen: HashSet<u64> = HashSet::new();
                for va in extract_dat_vas(line) {
                    if !line_seen.insert(va) {
                        continue;
                    }
                    let first = !seen.contains(&va);
                    if !first && !is_vec {
                        continue;
                    }
                    if let Some(ann) = self.lookup_annotation(va, is_vec) {
                        let cap = if first {
                            INLINE_ANNOT_MAX_LEN
                        } else {
                            INLINE_VEC_REPEAT_MAX_LEN
                        };
                        if rendered.len() + ann.len() <= cap {
                            rendered.push_str(&ann);
                            seen.insert(va);
                        }
                    }
                }
            }
            out.push_str(&rendered);
            if lines.peek().is_some() || ends_nl {
                out.push('\n');
            }
        }
        out
    }
}

/// Fast check before invoking full `dat_<hex>` extraction.
pub fn has_dat_ref(s: &str) -> bool {
    s.contains("dat_") || s.contains("DAT_")
}

/// Extract all `dat_<hex>` / `DAT_<hex>` virtual addresses from one line, in order.
pub fn extract_dat_vas(line: &str) -> Vec<u64> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 5 <= b.len() {
        let is_prefix = (b[i] == b'd' || b[i] == b'D')
            && (b[i + 1] == b'a' || b[i + 1] == b'A')
            && (b[i + 2] == b't' || b[i + 2] == b'T')
            && b[i + 3] == b'_';
        let boundary_ok = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
        if is_prefix && boundary_ok {
            let start = i + 4;
            let mut j = start;
            while j < b.len() && b[j].is_ascii_hexdigit() {
                j += 1;
            }
            let end_ok = j == b.len() || !(b[j].is_ascii_alphanumeric() || b[j] == b'_');
            let len = j - start;
            if end_ok
                && (1..=16).contains(&len)
                && let Ok(va) = u64::from_str_radix(&line[start..j], 16)
            {
                out.push(va);
                i = j;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// `true` when `line` is a 128-bit vector load or vector operation referencing memory.
pub fn is_vector_load_line(line: &str) -> bool {
    if line.contains("SUB164") || line.contains("__int128") {
        return true;
    }
    let lower = line.to_ascii_lowercase();
    for kw in [
        "movdqa", "movdqu", "movaps", "movups", "vmovdqa", "vmovdqu", "vmovaps", "vmovups",
        "paddd", "pmuludq", "ldr q",
    ] {
        if lower.contains(kw) {
            return true;
        }
    }
    lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|tok| matches!(tok, "ld1" | "pxor" | "por" | "pand"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const AES_SBOX_HEAD: [u8; 16] = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
        0x76,
    ];

    fn crc32_table() -> Vec<u8> {
        let mut out = Vec::with_capacity(1024);
        for n in 0u32..256 {
            let mut c = n;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xedb8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            out.extend_from_slice(&c.to_le_bytes());
        }
        out
    }

    #[test]
    fn tags_standard_constants_in_either_byte_order() {
        let labels = |b: &[u8]| {
            crypto_tags(b)
                .into_iter()
                .map(|t| t.label)
                .collect::<Vec<_>>()
        };
        assert_eq!(labels(&AES_SBOX_HEAD), vec!["aes-sbox"]);
        assert_eq!(labels(&crc32_table()), vec!["crc32-table", "crc32-poly"]);
        let k_be: Vec<u8> = [0x428a_2f98u32, 0x7137_4491]
            .iter()
            .flat_map(|w| w.to_be_bytes())
            .collect();
        let k = crypto_tags(&k_be);
        assert_eq!(k[0].label, "sha256-k");
        assert_eq!(k[0].endian, Endian::Be);
        let iv: Vec<u8> = [0x6a09_e667u32, 0xbb67_ae85]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        assert_eq!(labels(&iv), vec!["sha256-iv"]);
        assert_eq!(labels(b"xxexpand 32-byte kyy"), vec!["chacha-sigma"]);
        assert_eq!(labels(&0xd76a_a478u32.to_le_bytes()), Vec::<&str>::new());
        let md5: Vec<u8> = [0xd76a_a478u32, 0xe8c7_b756]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        assert_eq!(labels(&md5), vec!["md5-t"]);
        assert_eq!(
            labels(&0x736f_6d65_7073_6575u64.to_le_bytes()),
            vec!["siphash-iv"]
        );
        assert!(crypto_tags(&[0u8; 64]).is_empty());
    }

    #[test]
    fn small_tables_stay_one_hex_line() {
        let g = render_table(0x404040, &AES_SBOX_HEAD, 16);
        assert_eq!(
            g,
            vec![
                "// rodata 0x404040 (16B): 637c777bf26b6fc53001672bfed7ab76 [aes-sbox]".to_string()
            ]
        );
        let g = render_table(0x10, &[1, 2, 3], 64);
        assert_eq!(g, vec!["// rodata 0x10 (3B of 64B): 010203".to_string()]);
    }

    #[test]
    fn large_tables_render_as_c_initializers() {
        let crc = crc32_table();
        let g = render_table(0x4a2000, &crc, 1024);
        assert_eq!(
            g[0],
            "// rodata 0x4a2000 (1024B) [crc32-table,crc32-poly] u32le[256] = {"
        );
        assert_eq!(g.len(), 1 + 32 + 1);
        assert!(g[1].starts_with("//   0x00000000,0x77073096,0xee0e612c,"));
        assert_eq!(g.last().unwrap(), "// };");

        let mut sbox = AES_SBOX_HEAD.to_vec();
        sbox.resize(256, 0);
        let g = render_table(0x1000, &sbox, 256);
        assert_eq!(g[0], "// rodata 0x1000 (256B) [aes-sbox] u8[256] = {");
        assert_eq!(g.len(), 1 + 16 + 1);
        assert!(g[1].starts_with("//   0x63,0x7c,0x77,0x7b,"));
        for line in &g {
            assert!(line.len() < 100, "{line}");
        }
    }

    #[test]
    fn extract_dat_vas_and_vector_line_detection() {
        assert_eq!(
            extract_dat_vas("0x401000: movdqa xmm1, [dat_402100]"),
            vec![0x402100]
        );
        assert_eq!(
            extract_dat_vas("v = DAT_00402110 + dat_402120;"),
            vec![0x402110, 0x402120]
        );
        assert!(extract_dat_vas("foo_dat_402100 + dat_xyz").is_empty());

        assert!(is_vector_load_line("0x401000: movdqa xmm1, [dat_402100]"));
        assert!(is_vector_load_line("0x401004: vmovdqu ymm0, [dat_402100]"));
        assert!(is_vector_load_line("0x401008: ldr q0, [dat_402100]"));
        assert!(is_vector_load_line("0x40100c: ld1 {v0.4s}, [x0]"));
        assert!(is_vector_load_line("x = SUB164(dat_402100, 0);"));
        assert!(is_vector_load_line("unsigned __int128 v = dat_402100;"));
        assert!(!is_vector_load_line("0x401010: mov eax, [dat_402100]"));
        assert!(!is_vector_load_line("support(dat_402100);"));
        assert!(!is_vector_load_line("expand_key(dat_402100);"));
    }

    #[test]
    fn inline_rodata_annotates_vectors_and_scalars_and_skips_strings_and_bss() {
        let dir = std::env::temp_dir().join(format!("lyse-rodata-ut-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sample_path = dir.join("sample.bin");

        let mut raw = vec![0u8; 0x100];
        // 0x404000 (off 0x00): string region (must be skipped!)
        raw[0x00..0x10].copy_from_slice(b"SECRET_CANARY!!\0");
        // 0x404020 (off 0x20): 4x identical u32le 0x2545f491
        for lane in 0..4 {
            raw[0x20 + lane * 4..0x24 + lane * 4].copy_from_slice(&0x2545_f491u32.to_le_bytes());
        }
        // 0x404030 (off 0x30): 4 distinct u32le lanes
        for (lane, val) in [0x1111_1111u32, 0x2222_2222, 0x3333_3333, 0x4444_4444]
            .into_iter()
            .enumerate()
        {
            raw[0x30 + lane * 4..0x34 + lane * 4].copy_from_slice(&val.to_le_bytes());
        }
        // 0x404040 (off 0x40): scalar u32 + u64
        raw[0x40..0x48].copy_from_slice(&0x0102_0304_dead_beefu64.to_le_bytes());
        std::fs::write(&sample_path, &raw).unwrap();

        let resolver = InlineRodataResolver {
            ro_segs: vec![SegInfo {
                va: 0x404000,
                file_off: 0,
                file_size: 0x100,
                perm: "r--".to_string(),
                kind: "rodata".to_string(),
            }],
            fn_ranges: Vec::new(),
            str_va_ranges: vec![(0x404000, 0x404010)],
            protected_off_ranges: vec![(0x00, 0x10)],
            sample: Some(File::open(&sample_path).unwrap()),
        };

        let asm = "\
// lyse gen=1 va=0x401000 kind=asm engine=lyse-disasm
0x401000: movdqa xmm0, [dat_404020]
0x401008: movdqa xmm1, [dat_404030]
0x401010: mov eax, [dat_404040]
0x401016: mov ecx, [dat_404040]
0x40101c: movdqa xmm2, [dat_404000]
0x401024: mov eax, [dat_404004]
0x40102a: mov eax, [dat_602000]
";
        let out = resolver.annotate_content(asm);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 8);
        assert_eq!(
            lines[1],
            "0x401000: movdqa xmm0, [dat_404020] /* [0x404020] = {0x2545f491 x4} */"
        );
        assert_eq!(
            lines[2],
            "0x401008: movdqa xmm1, [dat_404030] /* [0x404030] = {0x11111111, 0x22222222, 0x33333333, 0x44444444} */"
        );
        assert_eq!(
            lines[3],
            "0x401010: mov eax, [dat_404040] /* [0x404040] = u32:0xdeadbeef u64:0x01020304deadbeef */"
        );
        // Second scalar use is not repeated.
        assert_eq!(lines[4], "0x401016: mov ecx, [dat_404040]");
        // String start, string interior, and unmapped/bss addresses are NEVER annotated.
        assert_eq!(lines[5], "0x40101c: movdqa xmm2, [dat_404000]");
        assert_eq!(lines[6], "0x401024: mov eax, [dat_404004]");
        assert_eq!(lines[7], "0x40102a: mov eax, [dat_602000]");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
