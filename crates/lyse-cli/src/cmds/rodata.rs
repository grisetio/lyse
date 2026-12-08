#![forbid(unsafe_code)]

//! `--rodata` table previews and deterministic standard crypto-constant tags.
//!
//! Bytes are printed as hex or as C array initializers of hex numbers, never decoded to
//! text, so no target text reaches the output (INV-RED-7). Tags are closed labels picked
//! from a fixed list of well-known constants.

use std::fs::File;

use lyse_proto::hash::hex_encode;

use crate::cmds::view::read_exact_at;
use crate::db::{DataRef, FactsSchema, FnContext, WorkspaceSnapshot};
use crate::env::LyseEnv;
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
}
