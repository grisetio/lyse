#![forbid(unsafe_code)]

//! `--rodata` table previews and deterministic standard crypto-constant tags.
//!
//! Bytes are printed as hex or as C array initializers of hex numbers, never decoded to
//! text, so no target text reaches the output (INV-RED-7). Tags are closed labels picked
//! from a fixed list of well-known constants.

use std::collections::{BTreeSet, HashSet};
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
/// Largest data object described for `--data` bindings (16 KiB).
pub const DATA_BIND_MAX_BYTES: u64 = 16 * 1024;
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

/// Closed tag of a 256-byte table holding every byte value exactly once (a bijective
/// substitution box) that no standard constant above names.
const SBOX_256: Tag = Tag {
    label: "sbox-256",
    width: 1,
    endian: Endian::Le,
};

/// `true` when `b` is 256 bytes holding every value `0..=255` once.
fn is_byte_permutation(b: &[u8]) -> bool {
    if b.len() != 256 {
        return false;
    }
    let mut seen = [false; 256];
    for &x in b {
        let slot = &mut seen[usize::from(x)];
        if *slot {
            return false;
        }
        *slot = true;
    }
    true
}

/// Suggested `--data` length and closed tags for the `bytes` a binding at a table start
/// may cover (at most [`DATA_BIND_MAX_BYTES`]). A leading 256-byte permutation is tagged
/// `sbox-256` (unless a standard S-box tag already names it), and the length snaps to
/// 256 when only zero padding follows it. Only the length and closed labels leave here.
pub fn bind_shape(bytes: &[u8]) -> (u64, Vec<Tag>) {
    let mut len = bytes.len();
    let sbox = bytes.len() >= 256 && is_byte_permutation(&bytes[..256]);
    if sbox && bytes[256..].iter().all(|&b| b == 0) {
        len = 256;
    }
    let mut tags = crypto_tags(&bytes[..len]);
    if sbox
        && !tags
            .iter()
            .any(|t| t.label.starts_with("aes-") && t.width == 1)
    {
        tags.push(SBOX_256);
    }
    (len as u64, tags)
}

/// `a`, then every tag of `b` whose label `a` lacks.
fn merge_tags(mut a: Vec<Tag>, b: &[Tag]) -> Vec<Tag> {
    for t in b {
        if !a.iter().any(|x| x.label == t.label) {
            a.push(*t);
        }
    }
    a
}

/// `--data` length and closed tags for data reference `d` at `file_off`: up to
/// [`WorkspaceSnapshot::bind_extent`] (which spans unreferenced `str` rows but stops at
/// referenced objects and `sym`/`imp` name bytes), the next start in `starts` inside the
/// same segment, and [`DATA_BIND_MAX_BYTES`], then shaped by [`bind_shape`]. The bytes
/// read past [`WorkspaceSnapshot::data_extent`] only feed the length and closed labels,
/// never output (INV-RED-7). `None` when empty or unreadable.
fn bind_for_ref(
    snap: &WorkspaceSnapshot,
    schema: &FactsSchema,
    sample: &File,
    d: &DataRef,
    file_off: u64,
    starts: &BTreeSet<u64>,
) -> Option<(u64, Vec<Tag>)> {
    let mut extent = snap.bind_extent(schema, d.va, file_off, d.max_avail);
    if let Some(&next) = starts.range(d.va.saturating_add(1)..).next()
        && next - d.va < d.max_avail
    {
        extent = extent.min(next - d.va);
    }
    let extent = extent.min(DATA_BIND_MAX_BYTES);
    if extent == 0 {
        return None;
    }
    let mut raw = vec![0u8; usize::try_from(extent).ok()?];
    read_exact_at(sample, &mut raw, file_off).ok()?;
    Some(bind_shape(&raw))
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

/// Recommended `--data` element layout for a data object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindLayout {
    pub bind_ty: &'static str,
    pub c_ty: &'static str,
    pub width: u8,
    pub mem_flag: &'static str,
}

/// Pick the recommended `--data` element type from crypto tags (`width=1 -> u8`,
/// `width=4, Le -> u32`, `width=4, Be -> u32be`, `width=8, Le -> u64`,
/// `width=8, Be -> u64be`; otherwise default `u8` so byte-offset expressions stay safe).
pub fn bind_layout(bind_len: u64, tags: &[Tag]) -> BindLayout {
    if let Some(t) = tags.iter().find(|t| t.width > 1)
        && bind_len.is_multiple_of(u64::from(t.width))
    {
        return match (t.width, t.endian) {
            (4, Endian::Le) => BindLayout {
                bind_ty: "u32",
                c_ty: "uint32_t",
                width: 4,
                mem_flag: "--u32",
            },
            (4, Endian::Be) => BindLayout {
                bind_ty: "u32be",
                c_ty: "uint32_t",
                width: 4,
                mem_flag: "--u32 --be",
            },
            (8, Endian::Le) => BindLayout {
                bind_ty: "u64",
                c_ty: "uint64_t",
                width: 8,
                mem_flag: "--u64",
            },
            (8, Endian::Be) => BindLayout {
                bind_ty: "u64be",
                c_ty: "uint64_t",
                width: 8,
                mem_flag: "--u64 --be",
            },
            _ => BindLayout {
                bind_ty: "u8",
                c_ty: "uint8_t",
                width: 1,
                mem_flag: "--u8",
            },
        };
    }
    BindLayout {
        bind_ty: "u8",
        c_ty: "uint8_t",
        width: 1,
        mem_flag: "--u8",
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
/// `lyse mem` command that shows the rest. Printed bytes stop at
/// [`WorkspaceSnapshot::data_extent`]; `--data` hints use the longer binding extent of
/// [`bind_for_ref`], and a whole table whose binding length or tags differ from its
/// preview gets one `// bind:` line (spec and closed tags only).
pub fn previews(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    ctx: &FnContext,
    budget: Budget,
) -> Vec<Vec<String>> {
    if ctx.data_refs.is_empty() {
        return Vec::new();
    }
    let schema = FactsSchema::load(&snap.facts);
    let sample = File::open(env.sample_path(&snap.slice_sha256)).ok();
    let ref_vas: BTreeSet<u64> = ctx.data_refs.iter().map(|d| d.va).collect();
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
                let preview_tags = crypto_tags(&raw);
                let bind = sample
                    .as_ref()
                    .and_then(|f| bind_for_ref(snap, &schema, f, d, d.file_off, &ref_vas));
                let (bind_len, tags) = match bind {
                    Some((len, bind_tags)) => (len, merge_tags(preview_tags.clone(), &bind_tags)),
                    None => (extent.clamp(1, DATA_BIND_MAX_BYTES), preview_tags.clone()),
                };
                let bl = bind_layout(bind_len, &tags);
                let mut full = render_table(d.va, &raw, extent);
                if bind_len != extent || tags.len() != preview_tags.len() {
                    let mut line =
                        format!("// bind: --data 0x{:x}:{bind_len}:{}", d.va, bl.bind_ty);
                    if !tags.is_empty() {
                        line.push_str(&format!(" # 0x{:x}={}", d.va, tag_list(&tags)));
                    }
                    full.push(line);
                }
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
                    let tag_suffix = if tags.is_empty() {
                        String::new()
                    } else {
                        format!(" [{}]", tag_list(&tags))
                    };
                    let line = format!(
                        "// rodata 0x{:x} ({k}B{more}): {}{tag_suffix} (rest: lyse mem 0x{:x} {} {} | bind: --data 0x{:x}:{}:{})",
                        d.va,
                        hex_encode(&raw[..k]),
                        d.va,
                        bind_len,
                        bl.mem_flag,
                        d.va,
                        bind_len,
                        bl.bind_ty,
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

/// Most tables named by [`InlineRodataResolver::compact_bind_line_for_vas`].
const COMPACT_BIND_MAX_REFS: usize = 4;
/// Byte cap of the [`InlineRodataResolver::compact_bind_line_for_vas`] line.
const COMPACT_BIND_MAX_LEN: usize = 160;

/// `// bind: SPEC...` within [`COMPACT_BIND_MAX_LEN`] bytes, then ` # 0xVA=tags` for
/// each shown table while they fit. `None` when no spec fits.
fn format_bind_line(specs: &[String], tags: &[String]) -> Option<String> {
    let mut line = String::from("// bind:");
    for spec in specs {
        if line.len() + 1 + spec.len() <= COMPACT_BIND_MAX_LEN {
            line.push(' ');
            line.push_str(spec);
        }
    }
    if line.len() == "// bind:".len() {
        return None;
    }
    let mut sep = " #";
    for tag in tags {
        let addr = tag.split('=').next().unwrap_or_default();
        if line.contains(&format!("--data {addr}:"))
            && line.len() + sep.len() + 1 + tag.len() <= COMPACT_BIND_MAX_LEN
        {
            line.push_str(sep);
            line.push(' ');
            line.push_str(tag);
            sep = "";
        }
    }
    Some(line)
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
    /// Sample-backed `sym` and `imp` name bytes, which `--data` refuses to bind.
    sym_imp_off_ranges: Vec<(u64, u64)>,
    sample: Option<File>,
}

/// Load all sample-backed `sym` and `imp` file-offset exclusion ranges, failing closed
/// (`None`) on any schema, SQLite, negative-offset, or arithmetic overflow error.
fn load_sym_imp_off_ranges(
    facts: &rusqlite::Connection,
    schema: &FactsSchema,
) -> Option<Vec<(u64, u64)>> {
    let mut protected_off_ranges: Vec<(u64, u64)> = Vec::new();
    for (table, cols) in [("sym", &schema.sym_cols), ("imp", &schema.imp_cols)] {
        if cols.is_empty() {
            continue;
        }
        let len_cols: Vec<&str> = ["byte_len", "len"]
            .into_iter()
            .filter(|c| has(cols, c))
            .collect();
        if !has(cols, "file_off") || len_cols.is_empty() {
            return None;
        }
        let sql = format!("SELECT file_off, {} FROM {table}", len_cols.join(", "));
        let mut stmt = facts.prepare(&sql).ok()?;
        let mut rows = stmt.query([]).ok()?;
        while let Some(row) = rows.next().ok()? {
            let mut len = 0u64;
            for i in 0..len_cols.len() {
                if let Some(raw_len) = row.get::<_, Option<i64>>(i + 1).ok()? {
                    len = len.max(u64::try_from(raw_len).ok()?);
                }
            }
            if len == 0 {
                continue;
            }
            let raw_off = row.get::<_, Option<i64>>(0).ok()??;
            let o = u64::try_from(raw_off).ok()?;
            let end = o.checked_add(len)?;
            protected_off_ranges.push((o, end));
        }
    }
    Some(protected_off_ranges)
}

struct StrRanges {
    vas: Vec<(u64, u64)>,
    offs: Vec<(u64, u64)>,
}

/// Load all `str` VA and sample-backed file-offset exclusion ranges, failing closed
/// (`None`) if the `str` table is missing, lacks location/length columns, errors during
/// query/row decoding, or overflows.
fn load_str_ranges(facts: &rusqlite::Connection, schema: &FactsSchema) -> Option<StrRanges> {
    if schema.str_cols.is_empty() {
        return None;
    }
    let va_expr = if has(&schema.str_cols, "va") {
        "s.va".to_string()
    } else if has(&schema.str_cols, "loc_kind") && has(&schema.str_cols, "loc_val") {
        "CASE WHEN s.loc_kind = 'va' THEN s.loc_val END".to_string()
    } else {
        "NULL".to_string()
    };
    let off_expr = pick(&schema.str_cols, "s", &["file_off"], "NULL");
    if va_expr == "NULL" && off_expr == "NULL" {
        return None;
    }
    if !(has(&schema.str_cols, "byte_len") || has(&schema.str_cols, "len")) {
        return None;
    }
    let len_expr = pick(&schema.str_cols, "s", &["byte_len", "len"], "0");
    let blob_expr = pick(&schema.str_cols, "s", &["blob_rel"], "NULL");
    let sql = format!("SELECT {va_expr}, {off_expr}, {len_expr}, {blob_expr} FROM str s");
    let mut stmt = facts.prepare(&sql).ok()?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, Option<i64>>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })
        .ok()?;
    let mut str_va_ranges: Vec<(u64, u64)> = Vec::new();
    let mut protected_off_ranges: Vec<(u64, u64)> = Vec::new();
    for row in rows {
        let (va, off, raw_len, blob_rel) = row.ok()?;
        let len = u64::try_from(raw_len.unwrap_or(0)).ok()?;
        let span = len.max(1);
        if let Some(raw_va) = va {
            let v = raw_va as u64;
            let end = v.checked_add(span)?;
            str_va_ranges.push((v, end));
        }
        let is_sample_backed = blob_rel.as_deref().is_none_or(str::is_empty);
        if is_sample_backed && let Some(raw_off) = off {
            let o = u64::try_from(raw_off).ok()?;
            let end = o.checked_add(span)?;
            protected_off_ranges.push((o, end));
        }
    }
    Some(StrRanges {
        vas: str_va_ranges,
        offs: protected_off_ranges,
    })
}

impl InlineRodataResolver {
    fn disabled() -> Self {
        Self {
            ro_segs: Vec::new(),
            fn_ranges: Vec::new(),
            str_va_ranges: Vec::new(),
            protected_off_ranges: Vec::new(),
            sym_imp_off_ranges: Vec::new(),
            sample: None,
        }
    }

    /// Load read-only segment metadata, function ranges (to exclude code inside `r-x`),
    /// and protected `str`/`sym`/`imp` ranges from `facts.db`.
    ///
    /// Fails closed (`sample = None`, emitting zero annotations) if any required
    /// exclusion query fails or any range arithmetic overflows.
    pub fn load(env: &LyseEnv, snap: &WorkspaceSnapshot) -> Self {
        let schema = FactsSchema::load(&snap.facts);
        let Ok(all_segs) = snap.segments(&schema) else {
            return Self::disabled();
        };
        let sample = File::open(env.sample_path(&snap.slice_sha256)).ok();
        Self::from_facts(&snap.facts, &schema, all_segs, sample)
    }

    fn from_facts(
        facts: &rusqlite::Connection,
        schema: &FactsSchema,
        all_segs: Vec<SegInfo>,
        sample: Option<File>,
    ) -> Self {
        let ro_segs: Vec<SegInfo> = all_segs
            .into_iter()
            .filter(|s| {
                s.file_size > 0
                    && !s.perm.contains('w')
                    && s.kind != "bss"
                    && (s.is_rodata() || s.perm == "r-x")
            })
            .collect();
        if ro_segs.is_empty() || sample.is_none() {
            return Self::disabled();
        }

        // Only needed to prevent annotating code bytes inside `r-x` segments (e.g. Mach-O __TEXT,__const).
        let mut fn_ranges: Vec<(u64, u64)> = Vec::new();
        if ro_segs.iter().any(|s| s.perm == "r-x") {
            if !has(&schema.fn_cols, "entry_va") || !has(&schema.fn_cols, "size") {
                return Self::disabled();
            }
            let Ok(mut stmt) = facts.prepare("SELECT entry_va, size FROM fn ORDER BY entry_va")
            else {
                return Self::disabled();
            };
            let Ok(rows) = stmt.query_map([], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, Option<i64>>(1)?))
            }) else {
                return Self::disabled();
            };
            for row in rows {
                let Ok((raw_va, raw_sz)) = row else {
                    return Self::disabled();
                };
                let Ok(sz) = u64::try_from(raw_sz.unwrap_or(0)) else {
                    return Self::disabled();
                };
                let va = raw_va as u64;
                let Some(end) = va.checked_add(sz.max(1)) else {
                    return Self::disabled();
                };
                fn_ranges.push((va, end));
            }
        }

        let Some(StrRanges {
            vas: str_va_ranges,
            offs: mut protected_off_ranges,
        }) = load_str_ranges(facts, schema)
        else {
            return Self::disabled();
        };

        // Also protect sample-backed `sym` and `imp` string bytes (INV-RED-7).
        let Some(sym_imp_offs) = load_sym_imp_off_ranges(facts, schema) else {
            return Self::disabled();
        };
        protected_off_ranges.extend(sym_imp_offs.iter().copied());

        Self {
            ro_segs,
            fn_ranges,
            str_va_ranges,
            protected_off_ranges,
            sym_imp_off_ranges: sym_imp_offs,
            sample,
        }
    }

    /// One-line `// bind:` summary for `data_refs` (in order), then for `dat_<hex>` VAs
    /// taken from rendered `c`/`asm` (`extra_vas`) that fall outside every covered range.
    ///
    /// An extra VA is resolved like a data reference: it must lie in an immutable
    /// read-only segment, pass the fail-closed [`Self::bindable_off`] checks, and not
    /// start a C string. `data_refs` extents stop at `snap.bind_extent` (which spans
    /// unreferenced `str` rows inside binary tables), at [`DATA_BIND_MAX_BYTES`], and at the
    /// next `data_refs` VA in the same segment (so scalar byte accesses like `dat_402011`
    /// inside an already-referenced 16-byte object never clamp it down to 1 byte); a
    /// leading 256-byte permutation followed by zero padding snaps to 256 bytes.
    /// Emits only `--data 0xVA:LEN:TY` specs and closed `# 0xVA=tag` labels, never
    /// target bytes, within [`COMPACT_BIND_MAX_LEN`] bytes.
    pub fn compact_bind_line_for_vas(
        &self,
        snap: &WorkspaceSnapshot,
        data_refs: &[DataRef],
        extra_vas: &[u64],
    ) -> Option<String> {
        if data_refs.is_empty() && extra_vas.is_empty() {
            return None;
        }
        let sample = self.sample.as_ref()?;
        let schema = FactsSchema::load(&snap.facts);
        let ref_vas: BTreeSet<u64> = data_refs.iter().map(|d| d.va).collect();
        let mut specs: Vec<String> = Vec::new();
        let mut tags: Vec<String> = Vec::new();
        let mut covered: Vec<(u64, u64)> = Vec::new();

        // The binding at `d` stops at its `bind_extent` and the next of `starts`; it must
        // then pass the fail-closed `--data` checks. Returns `(spec, tag, len)`.
        let resolve_entry =
            |d: &DataRef, starts: &BTreeSet<u64>| -> Option<(String, Option<String>, u64)> {
                let file_off = self.bindable_off(d, 1)?;
                let (len, t) = bind_for_ref(snap, &schema, sample, d, file_off, starts)?;
                if self.bindable_off(d, len)? != file_off || self.starts_in_c_string(d, file_off) {
                    return None;
                }
                let bl = bind_layout(len, &t);
                let spec = format!("--data 0x{:x}:{len}:{}", d.va, bl.bind_ty);
                let tag = (!t.is_empty()).then(|| format!("0x{:x}={}", d.va, tag_list(&t)));
                Some((spec, tag, len))
            };

        // Coalesce element-by-element accesses (`dat_402010`, `dat_402011`, ...) into one
        // start VA: only a gap of >= 8 bytes begins a separate candidate table, and an
        // `extra_va` within 8 bytes after an existing `data_refs` VA is an interior field.
        // Filter out unbindable/string VAs first so a short string right before a table
        // never suppresses the table's start VA.
        let mut extra_starts: BTreeSet<u64> = BTreeSet::new();
        let mut prev_va: Option<u64> = None;
        for va in extra_vas.iter().copied().collect::<BTreeSet<u64>>() {
            let Some(d) = self.data_ref_at(va) else {
                continue;
            };
            let Some(off) = self.bindable_off(&d, 1) else {
                continue;
            };
            if self.starts_in_c_string(&d, off) {
                continue;
            }
            let near_prev_extra = prev_va.is_some_and(|p| va.saturating_sub(p) < 8);
            let near_ref = ref_vas
                .range(..=va)
                .next_back()
                .is_some_and(|&r| va.saturating_sub(r) < 8);
            if !near_prev_extra && !near_ref {
                extra_starts.insert(va);
            }
            prev_va = Some(va);
        }
        let mut all_starts = ref_vas.clone();
        all_starts.extend(extra_starts.iter().copied());

        // 1. Real `xref` data references first (authoritative table starts). Clamp only
        // against other `ref_vas`, never against `extra_starts`, so interior lane loads
        // (`dat_402008`, `dat_402010` inside a larger table) never truncate the binding.
        for d in data_refs {
            if specs.len() == COMPACT_BIND_MAX_REFS {
                break;
            }
            if let Some((spec, tag, len)) = resolve_entry(d, &ref_vas) {
                specs.push(spec);
                if let Some(t) = tag {
                    tags.push(t);
                }
                if let Some(end) = d.va.checked_add(len) {
                    covered.push((d.va, end));
                }
            }
        }

        // 2. Fallback `dat_<hex>` table starts not covered by any emitted range above.
        for &va in &extra_starts {
            if specs.len() == COMPACT_BIND_MAX_REFS {
                break;
            }
            if covered.iter().any(|&(lo, hi)| va >= lo && va < hi) {
                continue;
            }
            let Some(d) = self.data_ref_at(va) else {
                continue;
            };
            if let Some((spec, tag, len)) = resolve_entry(&d, &all_starts) {
                specs.push(spec);
                if let Some(t) = tag {
                    tags.push(t);
                }
                if let Some(end) = d.va.checked_add(len) {
                    covered.push((d.va, end));
                }
            }
        }

        format_bind_line(&specs, &tags)
    }

    /// A [`DataRef`] for `va` inside one of the read-only segments, or `None`.
    fn data_ref_at(&self, va: u64) -> Option<DataRef> {
        let seg = self.ro_segs.iter().find(|s| {
            s.va.checked_add(s.file_size)
                .is_some_and(|end| va >= s.va && va < end)
        })?;
        let delta = va - seg.va;
        Some(DataRef {
            va,
            perm: seg.perm.clone(),
            file_off: seg.file_off.checked_add(delta)?,
            max_avail: seg.file_size - delta,
            str_byte_len: None,
        })
    }

    fn overlaps_protected(&self, va: u64, file_off: u64, len: u64) -> bool {
        let Some(va_end) = va.checked_add(len) else {
            return true;
        };
        if self
            .str_va_ranges
            .iter()
            .any(|&(lo, hi)| va < hi && lo < va_end)
        {
            return true;
        }
        let Some(off_end) = file_off.checked_add(len) else {
            return true;
        };
        self.protected_off_ranges
            .iter()
            .any(|&(lo, hi)| file_off < hi && lo < off_end)
    }

    fn in_fn_body(&self, va: u64) -> bool {
        self.fn_ranges.iter().any(|&(lo, hi)| va >= lo && va < hi)
    }

    /// File offset of `len` bytes at data reference `d` when `lyse calc --data` would
    /// accept them: fully file-backed inside one immutable non-`.bss` segment, in a
    /// `rodata`/`data` segment or outside every function body of a code segment, and
    /// clear of `sym`/`imp` name bytes. Returns `None` on any doubt or overflow.
    fn bindable_off(&self, d: &DataRef, len: u64) -> Option<u64> {
        self.sample.as_ref()?;
        let va = d.va;
        let end = va.checked_add(len)?;
        let seg = self.ro_segs.iter().find(|s| {
            s.va.checked_add(s.file_size)
                .is_some_and(|seg_end| va >= s.va && end <= seg_end)
        })?;
        if seg.is_code() {
            if self.fn_ranges.iter().any(|&(lo, hi)| lo < end && va < hi) {
                return None;
            }
        } else if !matches!(seg.kind.to_ascii_lowercase().as_str(), "rodata" | "data") {
            return None;
        }
        let file_off = seg.file_off.checked_add(va - seg.va)?;
        let off_end = file_off.checked_add(len)?;
        if self
            .sym_imp_off_ranges
            .iter()
            .any(|&(lo, hi)| file_off < hi && lo < off_end)
        {
            return None;
        }
        Some(file_off)
    }

    /// `true` when data reference `d` (at `file_off`) starts inside a recorded `str` run
    /// followed by NUL, that is, a C string rather than a binary table. Printable runs
    /// that T0 finds inside binary tables (`"c|w{"` in the AES S-box) are not followed by
    /// NUL and stay bindable. Fails closed (`true`) when the terminator is unreadable.
    fn starts_in_c_string(&self, d: &DataRef, file_off: u64) -> bool {
        let Some(sample) = self.sample.as_ref() else {
            return true;
        };
        self.str_va_ranges
            .iter()
            .filter(|&&(lo, hi)| lo <= d.va && d.va < hi)
            .any(|&(_, hi)| {
                let t = hi - d.va;
                if t >= d.max_avail {
                    return true;
                }
                let mut next = [0u8; 1];
                file_off.checked_add(t).is_none_or(|off| {
                    read_exact_at(sample, &mut next, off).is_err() || next[0] == 0
                })
            })
    }

    /// Resolve one `dat_<hex>` VA into a closed hex-only comment annotation.
    ///
    /// Returns `None` if `va` is not in an immutable non-`.bss` segment, overlaps any
    /// `str`/`sym`/`imp` bytes, overflows range arithmetic, or cannot be read from the sample file.
    pub fn lookup_annotation(&self, va: u64, is_vector: bool) -> Option<String> {
        let sample = self.sample.as_ref()?;
        let seg = self.ro_segs.iter().find(|s| {
            s.va.checked_add(s.file_size)
                .is_some_and(|end| va >= s.va && va < end)
        })?;
        if !seg.is_rodata() && self.in_fn_body(va) {
            return None;
        }
        let delta = va.checked_sub(seg.va)?;
        let file_off = seg.file_off.checked_add(delta)?;
        let avail = seg.file_size.checked_sub(delta)?;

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

/// Most `dat_<hex>` VAs [`dat_vas_in`] collects from one rendered body.
const MAX_RENDERED_DAT_VAS: usize = 32;

/// Distinct `dat_<hex>` / `DAT_<hex>` VAs referenced by code lines of rendered `c`/`asm`
/// (the `// lyse gen=` header and `//` comment lines are skipped), in first-use order.
pub fn dat_vas_in(text: &str) -> Vec<u64> {
    let mut out: Vec<u64> = Vec::new();
    if !has_dat_ref(text) {
        return out;
    }
    for line in text.lines() {
        if line.trim_start().starts_with("//") || !has_dat_ref(line) {
            continue;
        }
        for va in extract_dat_vas(line) {
            if !out.contains(&va) {
                out.push(va);
                if out.len() == MAX_RENDERED_DAT_VAS {
                    return out;
                }
            }
        }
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
            sym_imp_off_ranges: Vec::new(),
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

    #[test]
    fn inline_rodata_fails_closed_on_missing_or_corrupt_exclusions_and_overflow() {
        let dir = std::env::temp_dir().join(format!("lyse-rodata-fc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sample_path = dir.join("sample.bin");
        let mut raw = vec![0x42u8; 0x100];
        raw[0x20..0x28].copy_from_slice(&0x0102_0304_dead_beefu64.to_le_bytes());
        std::fs::write(&sample_path, &raw).unwrap();

        let segs = || {
            vec![SegInfo {
                va: 0x404000,
                file_off: 0,
                file_size: 0x100,
                perm: "r--".to_string(),
                kind: "rodata".to_string(),
            }]
        };
        let rx_segs = || {
            vec![SegInfo {
                va: 0x401000,
                file_off: 0,
                file_size: 0x100,
                perm: "r-x".to_string(),
                kind: "code".to_string(),
            }]
        };

        // 1. Missing `str` table -> fails closed (sample = None, zero annotations).
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        let schema = FactsSchema::load(&conn);
        let r = InlineRodataResolver::from_facts(
            &conn,
            &schema,
            segs(),
            Some(File::open(&sample_path).unwrap()),
        );
        assert!(r.sample.is_none());
        assert_eq!(r.lookup_annotation(0x404020, false), None);

        // 2. Corrupt `str` row (non-integer `file_off`) -> row mapping fails -> fails closed.
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE str(va INTEGER, file_off INTEGER, byte_len INTEGER, blob_rel TEXT);
             INSERT INTO str VALUES (4210688, 'not-an-int', 12, NULL);",
        )
        .unwrap();
        let schema = FactsSchema::load(&conn);
        let r = InlineRodataResolver::from_facts(
            &conn,
            &schema,
            segs(),
            Some(File::open(&sample_path).unwrap()),
        );
        assert!(r.sample.is_none());
        assert_eq!(r.lookup_annotation(0x404020, false), None);

        // 3. Corrupt `imp` row when `byte_len > 0` -> fails closed.
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE str(va INTEGER, file_off INTEGER, byte_len INTEGER, blob_rel TEXT);
             CREATE TABLE imp(file_off INTEGER, byte_len INTEGER);
             INSERT INTO imp VALUES (NULL, 8);",
        )
        .unwrap();
        let schema = FactsSchema::load(&conn);
        let r = InlineRodataResolver::from_facts(
            &conn,
            &schema,
            segs(),
            Some(File::open(&sample_path).unwrap()),
        );
        assert!(r.sample.is_none());

        // 4. `r-x` segment present without `fn(entry_va, size)` -> fails closed.
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE str(va INTEGER, file_off INTEGER, byte_len INTEGER, blob_rel TEXT);",
        )
        .unwrap();
        let schema = FactsSchema::load(&conn);
        let r = InlineRodataResolver::from_facts(
            &conn,
            &schema,
            rx_segs(),
            Some(File::open(&sample_path).unwrap()),
        );
        assert!(r.sample.is_none());

        // 5. Overflow in `str` VA range (`u64::MAX - 2 + 16`) -> fails closed.
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE str(va INTEGER, file_off INTEGER, byte_len INTEGER, blob_rel TEXT);
             INSERT INTO str VALUES (-3, 0, 16, NULL);",
        )
        .unwrap();
        let schema = FactsSchema::load(&conn);
        let r = InlineRodataResolver::from_facts(
            &conn,
            &schema,
            segs(),
            Some(File::open(&sample_path).unwrap()),
        );
        assert!(r.sample.is_none());

        // 6. Runtime overflow in `overlaps_protected` and `lookup_annotation` -> fails closed.
        let overflow_resolver = InlineRodataResolver {
            ro_segs: vec![SegInfo {
                va: u64::MAX - 8,
                file_off: 0,
                file_size: 0x100,
                perm: "r--".to_string(),
                kind: "rodata".to_string(),
            }],
            fn_ranges: Vec::new(),
            str_va_ranges: Vec::new(),
            protected_off_ranges: Vec::new(),
            sym_imp_off_ranges: Vec::new(),
            sample: Some(File::open(&sample_path).unwrap()),
        };
        assert!(overflow_resolver.overlaps_protected(u64::MAX - 2, 0, 8));
        assert!(overflow_resolver.overlaps_protected(0x404020, u64::MAX - 2, 8));
        assert_eq!(
            overflow_resolver.lookup_annotation(u64::MAX - 4, false),
            None
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rodata_preview_fallback_hint_includes_mem_and_bind_data() {
        let dir =
            std::env::temp_dir().join(format!("lyse-rodata-bind-hint-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let samples_dir = dir.join("samples");
        let ws_dir = dir.join("ws");
        std::fs::create_dir_all(&samples_dir).unwrap();
        std::fs::create_dir_all(&ws_dir).unwrap();

        // Build sample: [0x000..0x200) rodata (0x404000) holding a string, then an S-box at 0x404040.
        let mut raw = vec![0u8; 0x200];
        raw[0x00..0x10].copy_from_slice(b"SECRET_STRING!!\0");
        raw[0x40..0x50].copy_from_slice(&AES_SBOX_HEAD);
        let slice = lyse_proto::id::SliceSha256::digest(&raw);
        std::fs::write(samples_dir.join(slice.to_string()), &raw).unwrap();

        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE seg(va INTEGER, size INTEGER, file_off INTEGER, file_size INTEGER, perm TEXT, kind TEXT);
             CREATE TABLE str(va INTEGER PRIMARY KEY, file_off INTEGER, byte_len INTEGER, blob_rel TEXT);
             CREATE TABLE imp(slot_va INTEGER PRIMARY KEY, stub_va INTEGER, file_off INTEGER, byte_len INTEGER);
             CREATE TABLE sym(handle TEXT PRIMARY KEY, va INTEGER, file_off INTEGER, byte_len INTEGER);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO seg VALUES (?1, 512, 0, 512, 'r--', 'rodata')",
            [0x404000i64],
        )
        .unwrap();
        // String at 0x404000 (16B).
        conn.execute("INSERT INTO str VALUES (?1, 0, 16, NULL)", [0x404000i64])
            .unwrap();

        let snap = WorkspaceSnapshot {
            slice_sha256: slice,
            ws_dir,
            manifest: lyse_proto::manifest::Manifest {
                manifest_version: lyse_proto::manifest::MANIFEST_VERSION,
                slice_sha256: slice,
                generation: 1,
                claims_seq: 0,
                tier: lyse_proto::attest::IsolationTier::MicrovmStrict,
                app_fns: 1,
                lib_fns: 0,
                pseudocode_fns: 0,
                asm_fns: 0,
                idx_files: std::collections::BTreeMap::new(),
            },
            facts: conn,
        };
        let env = LyseEnv {
            state_dir: dir.clone(),
            trust_pub_path: dir.join("trust.pub"),
            ws_override: None,
        };

        let ctx = FnContext {
            data_refs: vec![DataRef {
                va: 0x404040,
                perm: "r--".to_string(),
                file_off: 0x40,
                max_avail: 0x100,
                str_byte_len: None,
            }],
            ..FnContext::default()
        };
        let fallback = previews(
            &env,
            &snap,
            &ctx,
            Budget {
                lines: 2,
                bytes: 512,
            },
        );
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].len(), 1);
        assert!(
            fallback[0][0]
                .contains("(rest: lyse mem 0x404040 256 --u8 | bind: --data 0x404040:256:u8)"),
            "{}",
            fallback[0][0]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Rendered C naming `.rodata` VAs; the comment line's VA must be ignored.
    fn rodata_render_with_dats() -> String {
        "// lyse gen=1 fn=0x401000 kind=c engine=kuna\n\
         // see dat_404444\n\
         x = dat_404140[i] + DAT_404180[j];\n\
         s = dat_404000; n = dat_404300; t = dat_404040; dat_404140;\n\
         u = dat_500000;\n"
            .to_string()
    }

    #[test]
    fn compact_bind_line_names_bindable_tables_without_bytes() {
        let dir =
            std::env::temp_dir().join(format!("lyse-rodata-compact-bind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let samples_dir = dir.join("samples");
        let ws_dir = dir.join("ws");
        std::fs::create_dir_all(&samples_dir).unwrap();
        std::fs::create_dir_all(&ws_dir).unwrap();

        // 0x404000: C string; 0x404040: S-box (printable 4-byte `str` prefix); 0x404140:
        // plain table up to the `sym` name at 0x404300; 0x404400..: `const` segment.
        let mut raw = vec![0u8; 0x500];
        raw[0x00..0x10].copy_from_slice(b"SECRET_STRING!!\0");
        raw[0x40..0x50].copy_from_slice(&AES_SBOX_HEAD);
        raw[0x140..0x150].copy_from_slice(&[0x11; 16]);
        // A printable run from 0x40403f into the S-box, not NUL-terminated: still bindable.
        raw[0x3f] = b'?';
        raw[0x300..0x308].copy_from_slice(b"SYMNAME\0");
        let slice = lyse_proto::id::SliceSha256::digest(&raw);
        std::fs::write(samples_dir.join(slice.to_string()), &raw).unwrap();

        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE seg(va INTEGER, size INTEGER, file_off INTEGER, file_size INTEGER, perm TEXT, kind TEXT);
             CREATE TABLE str(va INTEGER PRIMARY KEY, file_off INTEGER, byte_len INTEGER, blob_rel TEXT);
             CREATE TABLE imp(slot_va INTEGER PRIMARY KEY, stub_va INTEGER, file_off INTEGER, byte_len INTEGER);
             CREATE TABLE sym(handle TEXT PRIMARY KEY, va INTEGER, file_off INTEGER, byte_len INTEGER);
             INSERT INTO seg VALUES (4210688, 1024, 0, 1024, 'r--', 'rodata');
             INSERT INTO seg VALUES (4211712, 256, 1024, 256, 'r--', 'const');
             INSERT INTO str VALUES (4210688, 0, 16, NULL);
             INSERT INTO str VALUES (4210752, 64, 4, NULL);
             INSERT INTO str VALUES (4210751, 63, 5, NULL);
             CREATE TABLE xref(fn_va INTEGER, to_va INTEGER);
             INSERT INTO sym VALUES ('sym@x', 4211456, 768, 8);
             INSERT INTO xref VALUES (4198400, 4210752), (4198400, 4211008);",
        )
        .unwrap();

        let snap = WorkspaceSnapshot {
            slice_sha256: slice,
            ws_dir,
            manifest: lyse_proto::manifest::Manifest {
                manifest_version: lyse_proto::manifest::MANIFEST_VERSION,
                slice_sha256: slice,
                generation: 1,
                claims_seq: 0,
                tier: lyse_proto::attest::IsolationTier::MicrovmStrict,
                app_fns: 1,
                lib_fns: 0,
                pseudocode_fns: 0,
                asm_fns: 0,
                idx_files: std::collections::BTreeMap::new(),
            },
            facts: conn,
        };
        let env = LyseEnv {
            state_dir: dir.clone(),
            trust_pub_path: dir.join("trust.pub"),
            ws_override: None,
        };
        let dref = |va: u64, str_byte_len: Option<u64>| DataRef {
            va,
            perm: "r--".to_string(),
            file_off: va - 0x404000,
            max_avail: 0x404400 - va,
            str_byte_len,
        };
        let ctx = FnContext {
            data_refs: vec![
                dref(0x404000, Some(16)), // NUL-terminated string: skipped
                dref(0x404004, None),     // inside a string: skipped
                dref(0x404040, Some(4)),  // S-box with printable prefix: kept
                dref(0x404140, None),     // plain table up to the sym name: kept
                dref(0x404300, None),     // sym name bytes: skipped
                DataRef {
                    va: 0x404400,
                    perm: "r--".to_string(),
                    file_off: 0x400,
                    max_avail: 0x100,
                    str_byte_len: None,
                }, // `const` segment, which `--data` rejects: skipped
            ],
            ..FnContext::default()
        };
        let resolver = InlineRodataResolver::load(&env, &snap);
        let line = resolver
            .compact_bind_line_for_vas(&snap, &ctx.data_refs, &[])
            .unwrap();
        assert_eq!(
            line,
            "// bind: --data 0x404040:256:u8 --data 0x404140:448:u8 # 0x404040=aes-sbox"
        );
        assert!(!line.contains("SECRET") && !line.contains("SYMNAME"));

        // `dat_<hex>` VAs from rendered code that `xref` missed: bound after the data
        // refs, each clamped at the next referenced VA; strings, `sym` bytes, VAs outside
        // every read-only segment, and duplicates of data refs are dropped.
        let rendered = rodata_render_with_dats();
        let extra = dat_vas_in(&rendered);
        assert_eq!(
            extra,
            vec![0x404140, 0x404180, 0x404000, 0x404300, 0x404040, 0x50_0000]
        );
        let line = resolver
            .compact_bind_line_for_vas(&snap, &ctx.data_refs[2..3], &extra)
            .unwrap();
        assert_eq!(
            line,
            "// bind: --data 0x404040:256:u8 --data 0x404140:64:u8 --data 0x404180:384:u8 # 0x404040=aes-sbox"
        );
        assert!(line.len() <= COMPACT_BIND_MAX_LEN);
        // Rendered VAs alone (no `xref` data refs at all) still bind.
        assert_eq!(
            resolver.compact_bind_line_for_vas(&snap, &[], &[0x404140]),
            Some("// bind: --data 0x404140:448:u8".to_string())
        );
        // Interior lane loads (`+8`, `+16`) inside an authoritative `data_refs` table must
        // neither truncate the table nor emit duplicate bindings.
        assert_eq!(
            resolver.compact_bind_line_for_vas(&snap, &ctx.data_refs[2..3], &[0x404048, 0x404050]),
            Some("// bind: --data 0x404040:256:u8 # 0x404040=aes-sbox".to_string())
        );
        // An unbindable C-string VA fewer than 8 bytes before a table must not suppress it.
        // The binding runs past the unreferenced printable run at 0x40403f up to the
        // referenced S-box at 0x404040.
        assert_eq!(
            resolver.compact_bind_line_for_vas(&snap, &[], &[0x40400c, 0x404010]),
            Some("// bind: --data 0x404010:48:u8".to_string())
        );

        // Fails closed without the sample file.
        std::fs::remove_file(samples_dir.join(slice.to_string())).unwrap();
        assert_eq!(
            InlineRodataResolver::load(&env, &snap).compact_bind_line_for_vas(
                &snap,
                &ctx.data_refs,
                &extra
            ),
            None
        );
        assert_eq!(resolver.compact_bind_line_for_vas(&snap, &[], &[]), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bind_line_fits_its_byte_cap() {
        let specs: Vec<String> = (0..4)
            .map(|i| format!("--data 0x{:x}:16384:u32be", 0x1_0000_0000_0000u64 + i))
            .collect();
        let tags: Vec<String> = (0..4)
            .map(|i| format!("0x{:x}=crc32-table,crc32-poly", 0x1_0000_0000_0000u64 + i))
            .collect();
        let line = format_bind_line(&specs, &tags).unwrap();
        assert!(line.len() <= COMPACT_BIND_MAX_LEN, "{line}");
        assert_eq!(line.matches("--data ").count(), 4, "{line}");
        // No room left for tags after four long specs: they are dropped, never cut.
        assert!(!line.contains('#'), "{line}");
        let line = format_bind_line(&specs[..2], &tags).unwrap();
        assert_eq!(
            line,
            "// bind: --data 0x1000000000000:16384:u32be --data 0x1000000000001:16384:u32be \
             # 0x1000000000000=crc32-table,crc32-poly 0x1000000000001=crc32-table,crc32-poly"
        );
        assert!(line.len() <= COMPACT_BIND_MAX_LEN, "{line}");
        // Tags only name tables shown on the line.
        let line = format_bind_line(&specs[..1], &tags[1..2]).unwrap();
        assert!(!line.contains('#'), "{line}");
        assert_eq!(format_bind_line(&[], &[]), None);
    }

    /// A bijective 256-byte S-box whose only `L`,`E`,`A`,`K` bytes sit at `+87..+91`.
    fn sbox_with_printable_run() -> Vec<u8> {
        let mut sbox: Vec<u8> = (0..=255u8)
            .map(|i| i.wrapping_mul(167).wrapping_add(13))
            .collect();
        for (k, &b) in b"LEAK".iter().enumerate() {
            let at = sbox.iter().position(|&x| x == b).unwrap();
            sbox.swap(at, 87 + k);
        }
        assert!(is_byte_permutation(&sbox));
        sbox
    }

    /// Workspace with a 1 KiB `rodata` segment at 0x402000 (file offset 0): `sbox` at
    /// 0x402020, zero padding after it, plus the extra `facts` rows of `sql`.
    fn sbox_workspace(
        tag: &str,
        sample: &[u8],
        sql: &str,
    ) -> (std::path::PathBuf, WorkspaceSnapshot, LyseEnv) {
        let dir = std::env::temp_dir().join(format!("lyse-rodata-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let samples_dir = dir.join("samples");
        let ws_dir = dir.join("ws");
        std::fs::create_dir_all(&samples_dir).unwrap();
        std::fs::create_dir_all(&ws_dir).unwrap();
        let slice = lyse_proto::id::SliceSha256::digest(sample);
        std::fs::write(samples_dir.join(slice.to_string()), sample).unwrap();
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE seg(va INTEGER, size INTEGER, file_off INTEGER, file_size INTEGER, perm TEXT, kind TEXT);
             CREATE TABLE str(va INTEGER PRIMARY KEY, file_off INTEGER, byte_len INTEGER, blob_rel TEXT);
             CREATE TABLE imp(slot_va INTEGER PRIMARY KEY, stub_va INTEGER, file_off INTEGER, byte_len INTEGER);
             CREATE TABLE sym(handle TEXT PRIMARY KEY, va INTEGER, file_off INTEGER, byte_len INTEGER);
             CREATE TABLE xref(fn_va INTEGER, to_va INTEGER);
             INSERT INTO seg VALUES (4202496, 1024, 0, 1024, 'r--', 'rodata');",
        )
        .unwrap();
        conn.execute_batch(sql).unwrap();
        let snap = WorkspaceSnapshot {
            slice_sha256: slice,
            ws_dir,
            manifest: lyse_proto::manifest::Manifest {
                manifest_version: lyse_proto::manifest::MANIFEST_VERSION,
                slice_sha256: slice,
                generation: 1,
                claims_seq: 0,
                tier: lyse_proto::attest::IsolationTier::MicrovmStrict,
                app_fns: 1,
                lib_fns: 0,
                pseudocode_fns: 0,
                asm_fns: 0,
                idx_files: std::collections::BTreeMap::new(),
            },
            facts: conn,
        };
        let env = LyseEnv {
            state_dir: dir.clone(),
            trust_pub_path: dir.join("trust.pub"),
            ws_override: None,
        };
        (dir, snap, env)
    }

    fn sbox_ref() -> DataRef {
        DataRef {
            va: 0x402020,
            perm: "r--".to_string(),
            file_off: 0x20,
            max_avail: 0x3e0,
            str_byte_len: None,
        }
    }

    #[test]
    fn sbox_binding_spans_unreferenced_string_without_printing_its_bytes() {
        let sbox = sbox_with_printable_run();
        let mut raw = vec![0u8; 0x400];
        raw[0x20..0x120].copy_from_slice(&sbox);
        // T0's blind scan indexed `LEAK` (+87) as a `str` row; only the S-box is referenced.
        let (dir, snap, env) = sbox_workspace(
            "sbox",
            &raw,
            "INSERT INTO str VALUES (4202615, 119, 4, NULL);
             INSERT INTO xref VALUES (4198400, 4202528);",
        );
        let schema = FactsSchema::load(&snap.facts);
        let d = sbox_ref();
        assert_eq!(snap.data_extent(&schema, d.va, d.file_off, d.max_avail), 87);
        assert_eq!(
            snap.bind_extent(&schema, d.va, d.file_off, d.max_avail),
            0x3e0
        );
        let ctx = FnContext {
            data_refs: vec![d],
            ..FnContext::default()
        };
        let leaked = |text: &str| {
            text.contains("0x4c,0x45") || text.contains("4c45414b") || text.contains("LEAK")
        };

        // Whole preview: 87 bytes, then the 256-byte binding with its closed tag.
        let groups = previews(&env, &snap, &ctx, Budget::FULL);
        assert_eq!(groups.len(), 1);
        let text = groups[0].join("\n");
        assert!(
            groups[0][0].starts_with("// rodata 0x402020 (87B) u8[87] = {"),
            "{text}"
        );
        assert_eq!(
            groups[0].last().unwrap(),
            "// bind: --data 0x402020:256:u8 # 0x402020=sbox-256"
        );
        assert!(!leaked(&text), "{text}");

        // Fallback line: 32 preview bytes, binding past the string handle.
        let groups = previews(
            &env,
            &snap,
            &ctx,
            Budget {
                lines: 2,
                bytes: 512,
            },
        );
        let line = &groups[0][0];
        assert!(
            line.starts_with("// rodata 0x402020 (32B of 87B): "),
            "{line}"
        );
        assert!(
            line.ends_with(
                " [sbox-256] (rest: lyse mem 0x402020 256 --u8 | bind: --data 0x402020:256:u8)"
            ),
            "{line}"
        );
        assert!(!leaked(line), "{line}");

        // Compact `// bind:` line of `view`/`dossier`.
        let resolver = InlineRodataResolver::load(&env, &snap);
        let line = resolver
            .compact_bind_line_for_vas(&snap, &ctx.data_refs, &[])
            .unwrap();
        assert_eq!(line, "// bind: --data 0x402020:256:u8 # 0x402020=sbox-256");
        assert_eq!(
            resolver.compact_bind_line_for_vas(&snap, &[], &[0x402020]),
            Some(line)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sbox_binding_stops_at_a_referenced_string_after_the_table() {
        let sbox = sbox_with_printable_run();
        let mut raw = vec![0u8; 0x400];
        raw[0x20..0x120].copy_from_slice(&sbox);
        raw[0x120..0x128].copy_from_slice(b"SECRET!\0");
        let (dir, snap, env) = sbox_workspace(
            "sbox-ref-str",
            &raw,
            "INSERT INTO str VALUES (4202784, 288, 8, NULL);
             INSERT INTO xref VALUES (4198400, 4202528), (4198400, 4202784);",
        );
        let schema = FactsSchema::load(&snap.facts);
        let d = sbox_ref();
        assert_eq!(
            snap.bind_extent(&schema, d.va, d.file_off, d.max_avail),
            256
        );
        let ctx = FnContext {
            data_refs: vec![d],
            ..FnContext::default()
        };
        let line = InlineRodataResolver::load(&env, &snap)
            .compact_bind_line_for_vas(&snap, &ctx.data_refs, &[])
            .unwrap();
        assert_eq!(line, "// bind: --data 0x402020:256:u8 # 0x402020=sbox-256");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bind_shape_snaps_zero_padded_sboxes_only() {
        let sbox = sbox_with_printable_run();
        let label = |tags: &[Tag]| tags.iter().map(|t| t.label).collect::<Vec<_>>();
        // Exactly 256 bytes.
        let (len, tags) = bind_shape(&sbox);
        assert_eq!((len, label(&tags)), (256, vec!["sbox-256"]));
        // Zero padding after the table snaps to 256.
        let mut padded = sbox.clone();
        padded.resize(992, 0);
        let (len, tags) = bind_shape(&padded);
        assert_eq!((len, label(&tags)), (256, vec!["sbox-256"]));
        // Non-zero data after byte 256 keeps the full binding.
        padded[300] = 0x11;
        let (len, tags) = bind_shape(&padded);
        assert_eq!((len, label(&tags)), (992, vec!["sbox-256"]));
        // A standard AES S-box keeps its own tag.
        let mut aes = sbox.clone();
        for (k, &b) in AES_SBOX_HEAD[..8].iter().enumerate() {
            let at = aes.iter().position(|&x| x == b).unwrap();
            aes.swap(at, k);
        }
        aes.resize(300, 0);
        let (len, tags) = bind_shape(&aes);
        assert_eq!((len, label(&tags)), (256, vec!["aes-sbox"]));
        // A repeated byte is no permutation; neither is a short table.
        let mut dup = sbox.clone();
        dup[1] = dup[0];
        assert_eq!(bind_shape(&dup), (256, Vec::new()));
        assert_eq!(bind_shape(&sbox[..255]), (255, Vec::new()));
    }
}
