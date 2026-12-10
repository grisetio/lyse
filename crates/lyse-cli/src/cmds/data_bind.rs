#![forbid(unsafe_code)]

//! `--data [name=]0xVA:LEN[:type]`: bind a static table of the target as a C array for
//! `lyse calc` and `lyse claim impl`.
//!
//! An agent porting a cipher or checksum otherwise copies an S-box or CRC table out of
//! `lyse mem --u32` by hand. `--data` reads the exact bytes from the workspace sample
//! and hands them to the C source as `const <type> <name>[N]` plus `const size_t
//! <name>_len = N` (element count). The reader fails closed: every SQLite error,
//! arithmetic overflow, unmapped or zero-filled (`.bss`) range, segment crossing,
//! code range inside a function body, or overlap with a sample-backed `sym` / `imp`
//! byte range is an error, never a silent skip.
//!
//! Bytes only ever become hex numeric literals (`0x..`). A range that T0 also lists in
//! `str` (a ChaCha constant, an AES S-box) is allowed: `calc` stdout is gated to
//! `[0-9a-fx\n]` (INV-RED-7) and `claim impl` source is shown framed (INV-RED-6).

use std::fs::File;

use lyse_proto::exit_code::ExitCode;
use rusqlite::Connection;

use crate::cmds::calc;
use crate::cmds::view::read_exact_at;
use crate::db::{SegRow, WorkspaceSnapshot};
use crate::env::LyseEnv;
use crate::error::CliError;

/// Most `--data` bindings on one command.
pub const MAX_BINDINGS: usize = 16;
/// Most bytes in one binding.
pub const MAX_BINDING_BYTES: u64 = 16_384;
/// Most bytes across all bindings of one command.
pub const MAX_TOTAL_BYTES: u64 = 65_536;
/// Longest binding name (the `^[A-Za-z_][A-Za-z0-9_]{0,31}$` rule).
const MAX_NAME_LEN: usize = 32;

/// The `--data` grammar, for usage text and errors.
pub const SPEC_HINT: &str = "[name=]0xVA:LEN[:u8|u16|u32|u64|u16be|u32be|u64be]";

/// C17 / C23 keywords and common compiler extension keywords.
const C_KEYWORDS: &[&str] = &[
    "auto",
    "break",
    "case",
    "char",
    "const",
    "continue",
    "default",
    "do",
    "double",
    "else",
    "enum",
    "extern",
    "float",
    "for",
    "goto",
    "if",
    "inline",
    "int",
    "long",
    "register",
    "restrict",
    "return",
    "short",
    "signed",
    "sizeof",
    "static",
    "struct",
    "switch",
    "typedef",
    "union",
    "unsigned",
    "void",
    "volatile",
    "while",
    "_Alignas",
    "_Alignof",
    "_Atomic",
    "_Bool",
    "_Complex",
    "_Generic",
    "_Imaginary",
    "_Noreturn",
    "_Static_assert",
    "_Thread_local",
    "alignas",
    "alignof",
    "bool",
    "constexpr",
    "false",
    "nullptr",
    "static_assert",
    "thread_local",
    "true",
    "typeof",
    "typeof_unqual",
    "asm",
    "fortran",
];

/// Typedefs and macros of the four allowed headers that a binding name would shadow
/// or break (`_t`, `_MAX`, `_MIN`, `_C`, and `_WIDTH` suffixes are rejected by rule).
const HEADER_NAMES: &[&str] = &["NULL", "offsetof", "CHAR_BIT", "MB_LEN_MAX", "noreturn"];

/// Names the `calc` prelude declares (besides the Ghidra intrinsics and the crypto
/// helpers of [`calc::CRYPTO_HELPERS`]).
const PRELUDE_NAMES: &[&str] = &[
    "out_hex", "out_u64", "memcpy", "memset", "memmove", "memcmp", "strlen", "calc",
];

/// Ghidra / Kuna intrinsic families defined in the `calc` prelude.
const INTRINSIC_PREFIXES: &[&str] = &[
    "CONCAT", "ZEXT", "SEXT", "SUB", "CARRY", "SCARRY", "SBORROW",
];

/// Element type of a binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElemType {
    /// Bytes per element: 1, 2, 4, or 8.
    pub width: usize,
    /// Big-endian decoding (`u16be`, `u32be`, `u64be`).
    pub big_endian: bool,
}

impl ElemType {
    fn parse(s: &str) -> Option<Self> {
        let (width, big_endian) = match s {
            "u8" => (1, false),
            "u16" | "u16le" => (2, false),
            "u32" | "u32le" => (4, false),
            "u64" | "u64le" => (8, false),
            "u16be" => (2, true),
            "u32be" => (4, true),
            "u64be" => (8, true),
            _ => return None,
        };
        Some(Self { width, big_endian })
    }

    /// The C element type.
    pub fn c_type(self) -> &'static str {
        match self.width {
            1 => "uint8_t",
            2 => "uint16_t",
            4 => "uint32_t",
            _ => "uint64_t",
        }
    }

    /// Elements per initializer line.
    fn per_line(self) -> usize {
        match self.width {
            1 | 2 => 16,
            4 => 8,
            _ => 4,
        }
    }
}

/// One parsed `--data` spec (not yet checked against the workspace).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSpec {
    pub name: String,
    pub va: u64,
    pub len: u64,
    pub elem: ElemType,
}

impl DataSpec {
    /// Number of `elem` elements.
    pub fn count(&self) -> u64 {
        self.len / self.elem.width as u64
    }
}

/// A spec bound to the exact sample bytes at `[va, va + len)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBinding {
    pub spec: DataSpec,
    pub bytes: Vec<u8>,
}

impl ResolvedBinding {
    /// The decoded element values in order.
    pub fn values(&self) -> impl Iterator<Item = u64> + '_ {
        let elem = self.spec.elem;
        self.bytes.chunks_exact(elem.width).map(move |chunk| {
            let mut v = 0u64;
            if elem.big_endian {
                for &b in chunk {
                    v = (v << 8) | u64::from(b);
                }
            } else {
                for &b in chunk.iter().rev() {
                    v = (v << 8) | u64::from(b);
                }
            }
            v
        })
    }
}

fn usage(msg: impl std::fmt::Display) -> CliError {
    CliError::usage(format!("E_INVALID_REQUEST: --data {msg}"))
}

/// Appends a one-line `# hint:` recovery example to a `--data` usage error that has none.
pub fn with_data_hint(mut e: CliError, hint: &str) -> CliError {
    if e.code == ExitCode::UsageError && !e.message.contains("\n# hint:") {
        e.message.push('\n');
        e.message.push_str(hint);
    }
    e
}

/// Parse every `--data` spec and enforce the count, size, and name rules. Touches no
/// file: callers run this before opening any workspace.
pub fn parse_data_specs(specs: &[String]) -> Result<Vec<DataSpec>, CliError> {
    if specs.len() > MAX_BINDINGS {
        return Err(usage(format!(
            "accepts at most {MAX_BINDINGS} bindings per command"
        )));
    }
    let mut out: Vec<DataSpec> = Vec::with_capacity(specs.len());
    let mut total = 0u64;
    for raw in specs {
        let spec = parse_data_spec(raw)?;
        total = total
            .checked_add(spec.len)
            .filter(|&t| t <= MAX_TOTAL_BYTES)
            .ok_or_else(|| usage(format!("bindings exceed {MAX_TOTAL_BYTES} bytes in total")))?;
        let len_name = format!("{}_len", spec.name);
        for prev in &out {
            let prev_len = format!("{}_len", prev.name);
            if prev.name == spec.name || prev.name == len_name || prev_len == spec.name {
                return Err(usage(format!(
                    "binding names collide: `{}` and `{}` (each binding also defines <name>_len)",
                    prev.name, spec.name
                )));
            }
        }
        out.push(spec);
    }
    Ok(out)
}

/// Parse one `[name=]0xVA:LEN[:type]` spec.
pub fn parse_data_spec(raw: &str) -> Result<DataSpec, CliError> {
    let (name, rest) = match raw.split_once('=') {
        Some((n, r)) => (Some(n), r),
        None => (None, raw),
    };
    let mut parts = rest.split(':');
    let va_s = parts.next().unwrap_or_default();
    let len_s = parts.next().ok_or_else(|| {
        usage(format!(
            "spec '{raw}' is missing :LEN (expected {SPEC_HINT}; LEN is a byte count, e.g. 0x402000:256:u8)"
        ))
    })?;
    let ty_s = parts.next();
    if parts.next().is_some() {
        return Err(usage(format!(
            "spec '{raw}' has too many fields (expected {SPEC_HINT})"
        )));
    }
    let va = crate::cmds::parse_hex_va(va_s).map_err(|_| {
        usage(format!(
            "spec '{raw}': VA must be 0x<hex> (expected {SPEC_HINT})"
        ))
    })?;
    if len_s.is_empty() || !len_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(usage(format!(
            "spec '{raw}': LEN must be a decimal byte count 1..={MAX_BINDING_BYTES} (e.g. 0x402000:256:u8)"
        )));
    }
    let len = len_s
        .parse::<u64>()
        .ok()
        .filter(|&n| (1..=MAX_BINDING_BYTES).contains(&n))
        .ok_or_else(|| {
            usage(format!(
                "spec '{raw}': LEN must be a decimal byte count 1..={MAX_BINDING_BYTES} (e.g. 0x402000:256:u8)"
            ))
        })?;
    let elem = match ty_s {
        None => ElemType {
            width: 1,
            big_endian: false,
        },
        Some(t) => ElemType::parse(t).ok_or_else(|| {
            usage(format!(
                "spec '{raw}': unknown type '{t}' (expected u8|u16|u32|u64|u16be|u32be|u64be)"
            ))
        })?,
    };
    if len % elem.width as u64 != 0 {
        return Err(usage(format!(
            "spec '{raw}': LEN {len} is not a multiple of the {}-byte {} element",
            elem.width,
            elem.c_type()
        )));
    }
    va.checked_add(len)
        .ok_or_else(|| usage(format!("spec '{raw}': VA + LEN overflows")))?;
    let name = match name {
        Some(n) => {
            validate_name(n)?;
            n.to_string()
        }
        None => format!("dat_{va:x}"),
    };
    Ok(DataSpec {
        name,
        va,
        len,
        elem,
    })
}

/// Enforce `^[A-Za-z_][A-Za-z0-9_]{0,31}$` and reject names that collide with C,
/// the allowed headers, the `calc` prelude and runner, or `calc`'s banned identifiers.
fn validate_name(name: &str) -> Result<(), CliError> {
    let b = name.as_bytes();
    let shaped = !b.is_empty()
        && b.len() <= MAX_NAME_LEN
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_');
    if !shaped {
        return Err(usage(format!(
            "name '{name}' must match [A-Za-z_][A-Za-z0-9_]{{0,31}}"
        )));
    }
    if let Some(why) = reserved_reason(name).or_else(|| reserved_reason(&format!("{name}_len"))) {
        return Err(usage(format!("name '{name}' is reserved ({why})")));
    }
    Ok(())
}

/// Why `ident` cannot name a binding, if it cannot.
fn reserved_reason(ident: &str) -> Option<&'static str> {
    if C_KEYWORDS.contains(&ident) {
        return Some("C keyword");
    }
    if calc::FORBIDDEN_IDENTS.contains(&ident) || ident == "naked" {
        return Some("calc or impl forbids it");
    }
    if ident.starts_with(calc::RUNNER_PREFIX) {
        return Some("runner prefix");
    }
    if PRELUDE_NAMES.contains(&ident) || calc::CRYPTO_HELPERS.iter().any(|(n, _)| *n == ident) {
        return Some("calc prelude");
    }
    if is_intrinsic_name(ident) {
        return Some("Ghidra intrinsic");
    }
    let b = ident.as_bytes();
    if b.len() >= 2 && b[0] == b'_' && (b[1] == b'_' || b[1].is_ascii_uppercase()) {
        return Some("implementation-reserved");
    }
    if HEADER_NAMES.contains(&ident)
        || ["_t", "_MAX", "_MIN", "_C", "_WIDTH"]
            .iter()
            .any(|s| ident.ends_with(s))
    {
        return Some("standard header name");
    }
    None
}

/// `CONCAT44`, `SUB168`, ...: an intrinsic family prefix followed by digits only.
fn is_intrinsic_name(ident: &str) -> bool {
    INTRINSIC_PREFIXES.iter().any(|p| {
        ident
            .strip_prefix(p)
            .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
    })
}

// ---------------------------------------------------------------------------
// Fail-closed workspace reader
// ---------------------------------------------------------------------------

/// Parse `specs`, open the workspace read-only, check every range, and read its
/// exact bytes from the sample. Any doubt is an error.
pub fn resolve_data_bindings(
    env: &LyseEnv,
    specs: &[String],
) -> Result<Vec<ResolvedBinding>, CliError> {
    let parsed = parse_data_specs(specs)?;
    if parsed.is_empty() {
        return Ok(Vec::new());
    }
    let snap = WorkspaceSnapshot::open(env)?;
    let checker = RangeChecker::load(&snap.facts)?;
    let mut planned: Vec<(DataSpec, u64)> = Vec::with_capacity(parsed.len());
    for spec in parsed {
        let file_off = checker.check(&snap, &spec)?;
        planned.push((spec, file_off));
    }
    let sample_path = env.sample_path(&snap.slice_sha256);
    let file = File::open(&sample_path).map_err(|_| {
        CliError::integrity(format!(
            "E_INTEGRITY_FAILURE: missing sample file {}",
            sample_path.display()
        ))
    })?;
    planned
        .into_iter()
        .map(|(spec, file_off)| {
            let mut bytes = vec![0u8; spec.len as usize];
            read_exact_at(&file, &mut bytes, file_off)?;
            Ok(ResolvedBinding { spec, bytes })
        })
        .collect()
}

/// Facts the range checks need, loaded once per command.
#[derive(Debug)]
struct RangeChecker {
    /// The `seg` permission column (`perm` in the daemon schema, `perms` in older
    /// fixtures), if any.
    perm_col: Option<&'static str>,
    /// Sample-backed `sym` / `imp` byte ranges `[lo, hi)`.
    sample_ranges: Vec<(&'static str, u64, u64)>,
}

fn sql_err(what: &str, e: rusqlite::Error) -> CliError {
    CliError::integrity(format!(
        "E_INTEGRITY_FAILURE: --data cannot read {what}: {e}"
    ))
}

/// Column names of `table`, lowercased (empty when the table does not exist).
fn table_columns(conn: &Connection, table: &str) -> Result<Vec<String>, CliError> {
    let mut stmt = conn
        .prepare("SELECT name FROM pragma_table_info(?1)")
        .map_err(|e| sql_err("the schema", e))?;
    let rows = stmt
        .query_map([table], |r| {
            r.get::<_, String>(0).map(|s| s.to_ascii_lowercase())
        })
        .map_err(|e| sql_err("the schema", e))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| sql_err("the schema", e))
}

fn integrity_err(table: &str, detail: &str) -> CliError {
    CliError::integrity(format!(
        "E_INTEGRITY_FAILURE: corrupt {table} metadata for --data check: {detail}"
    ))
}

impl RangeChecker {
    fn load(conn: &Connection) -> Result<Self, CliError> {
        let seg_cols = table_columns(conn, "seg")?;
        let perm_col = ["perm", "perms"]
            .into_iter()
            .find(|c| seg_cols.iter().any(|s| s == c));
        let mut sample_ranges = Vec::new();
        for table in ["sym", "imp"] {
            let cols = table_columns(conn, table)?;
            if cols.is_empty() {
                continue;
            }
            let has = |c: &str| cols.iter().any(|s| s == c);
            let len_cols: Vec<&str> = ["byte_len", "len"].into_iter().filter(|c| has(c)).collect();
            if !has("file_off") || len_cols.is_empty() {
                return Err(integrity_err(
                    table,
                    "missing file_off or length column; cannot verify symbol/import exclusions",
                ));
            }
            let sql = format!("SELECT file_off, {} FROM {table}", len_cols.join(", "));
            let mut stmt = conn.prepare(&sql).map_err(|e| sql_err(table, e))?;
            let mut rows = stmt.query([]).map_err(|e| sql_err(table, e))?;
            while let Some(row) = rows.next().map_err(|e| sql_err(table, e))? {
                let mut len = 0u64;
                for i in 0..len_cols.len() {
                    if let Some(raw_l) = row
                        .get::<_, Option<i64>>(i + 1)
                        .map_err(|e| sql_err(table, e))?
                    {
                        let l = u64::try_from(raw_l)
                            .map_err(|_| integrity_err(table, "negative byte length"))?;
                        len = len.max(l);
                    }
                }
                if len == 0 {
                    continue;
                }
                let raw_off = row
                    .get::<_, Option<i64>>(0)
                    .map_err(|e| sql_err(table, e))?
                    .ok_or_else(|| integrity_err(table, "NULL file_off with positive length"))?;
                let lo = u64::try_from(raw_off)
                    .map_err(|_| integrity_err(table, "negative file_off"))?;
                let hi = lo
                    .checked_add(len)
                    .ok_or_else(|| integrity_err(table, "file_off + len overflow"))?;
                sample_ranges.push((table, lo, hi));
            }
        }
        Ok(Self {
            perm_col,
            sample_ranges,
        })
    }

    /// Check one range and return its sample file offset.
    fn check(&self, snap: &WorkspaceSnapshot, spec: &DataSpec) -> Result<u64, CliError> {
        let va = spec.va;
        let len = spec.len;
        let what = format!("0x{va:x}:{len}");
        let end_va = va
            .checked_add(len)
            .ok_or_else(|| usage(format!("{what}: VA + LEN overflows")))?;
        let unmapped =
            || CliError::not_found(format!("E_NOT_FOUND: --data {what}: 0x{va:x} is unmapped"));
        let seg = snap.lookup_seg(va)?.ok_or_else(unmapped)?;
        let seg_end = seg
            .va
            .checked_add(seg.size)
            .ok_or_else(|| usage(format!("{what}: segment bounds overflow")))?;
        if va < seg.va || va >= seg_end {
            return Err(unmapped());
        }
        if end_va > seg_end {
            return Err(usage(format!(
                "{what} crosses the end of its segment at 0x{seg_end:x}; bind each segment separately"
            )));
        }
        if seg.kind.eq_ignore_ascii_case("bss") {
            return Err(usage(format!(
                "{what} is in .bss (zero-filled at load, no file bytes to bind)"
            )));
        }
        let off_in_seg = va - seg.va;
        let backed_end = off_in_seg
            .checked_add(len)
            .ok_or_else(|| usage(format!("{what}: segment offset overflows")))?;
        if backed_end > seg.file_size {
            return Err(usage(format!(
                "{what} is not fully file-backed (segment has {} file bytes from 0x{:x})",
                seg.file_size, seg.va
            )));
        }
        let file_off = seg
            .file_off
            .checked_add(off_in_seg)
            .ok_or_else(|| usage(format!("{what}: file offset overflows")))?;
        let file_end = file_off
            .checked_add(len)
            .ok_or_else(|| usage(format!("{what}: file offset + LEN overflows")))?;

        let kind = seg.kind.to_ascii_lowercase();
        let exec = matches!(kind.as_str(), "code" | "text") || self.seg_is_exec(snap, &seg)?;
        if exec {
            if let Some(fn_va) = overlapping_fn(&snap.facts, va, end_va)? {
                return Err(usage(format!(
                    "{what} overlaps the body of function 0x{fn_va:x}; only data inside code segments can be bound"
                )));
            }
        } else if !matches!(kind.as_str(), "rodata" | "data") {
            let shown = if kind.len() <= 16 && kind.bytes().all(|b| b.is_ascii_alphanumeric()) {
                kind.as_str()
            } else {
                "other"
            };
            return Err(usage(format!(
                "{what} is in a `{shown}` segment; only rodata, initialized data, and non-function code bytes can be bound"
            )));
        }
        if let Some((table, lo, _)) = self
            .sample_ranges
            .iter()
            .find(|&&(_, lo, hi)| lo < file_end && file_off < hi)
        {
            return Err(usage(format!(
                "{what} overlaps a `{table}` name at file offset 0x{lo:x}; symbol and import names cannot be bound"
            )));
        }
        Ok(file_off)
    }

    /// The segment's permission string has `x`.
    fn seg_is_exec(&self, snap: &WorkspaceSnapshot, seg: &SegRow) -> Result<bool, CliError> {
        let Some(col) = self.perm_col else {
            return Ok(false);
        };
        let sql = format!("SELECT {col} FROM seg WHERE va = ?1 LIMIT 1");
        let mut stmt = snap.facts.prepare(&sql).map_err(|e| sql_err("seg", e))?;
        let perm = stmt
            .query_row([seg.va as i64], |r| r.get::<_, Option<String>>(0))
            .map_err(|e| sql_err("seg", e))?;
        Ok(perm.is_some_and(|p| p.contains('x')))
    }
}

/// The entry of a function whose body overlaps `[lo, hi)`, if any. A function with
/// size 0 counts as covering its entry byte.
fn overlapping_fn(conn: &Connection, lo: u64, hi: u64) -> Result<Option<u64>, CliError> {
    let mut stmt = conn
        .prepare("SELECT entry_va, size FROM fn")
        .map_err(|e| sql_err("fn", e))?;
    let mut rows = stmt.query([]).map_err(|e| sql_err("fn", e))?;
    while let Some(row) = rows.next().map_err(|e| sql_err("fn", e))? {
        let entry = row.get::<_, i64>(0).map_err(|e| sql_err("fn", e))? as u64;
        let size = match row.get::<_, Option<i64>>(1).map_err(|e| sql_err("fn", e))? {
            Some(s) => {
                u64::try_from(s).map_err(|_| integrity_err("fn", "negative function size"))?
            }
            None => 0,
        };
        let end = entry
            .checked_add(size.max(1))
            .ok_or_else(|| integrity_err("fn", "entry_va + size overflow"))?;
        if entry < hi && lo < end {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// C renderers (hex numeric literals only)
// ---------------------------------------------------------------------------

/// The initializer body: hex literals, `per_line` per line.
fn initializer(b: &ResolvedBinding) -> String {
    let digits = b.spec.elem.width * 2;
    let per_line = b.spec.elem.per_line();
    let values: Vec<String> = b.values().map(|v| format!("0x{v:0digits$x}")).collect();
    let mut out = String::with_capacity(values.len() * (digits + 3) + 8);
    for chunk in values.chunks(per_line) {
        out.push_str("    ");
        out.push_str(&chunk.join(","));
        out.push_str(",\n");
    }
    out
}

/// Trusted `calc` prelude declarations of every binding (`extern const`).
pub fn render_calc_extern_decls(bindings: &[ResolvedBinding]) -> String {
    let mut out = String::new();
    for b in bindings {
        let s = &b.spec;
        out.push_str(&format!(
            "extern const {} {}[{}];\nextern const size_t {}_len;\n",
            s.elem.c_type(),
            s.name,
            s.count(),
            s.name
        ));
    }
    out
}

/// One-line `# data: ...` receipt of resolved bindings (element count and byte
/// length, zero target bytes) so agents catch byte-vs-element mistakes immediately.
pub fn format_binding_summary(bindings: &[ResolvedBinding]) -> String {
    let items: Vec<String> = bindings
        .iter()
        .map(|b| {
            let s = &b.spec;
            format!(
                "{}={}[{}] ({}B @ 0x{:x})",
                s.name,
                s.elem.c_type(),
                s.count(),
                s.len,
                s.va
            )
        })
        .collect();
    format!("# data: {}", items.join(", "))
}

/// The separate trusted translation unit (`lyse_data.c`) defining every binding.
pub fn render_calc_data_unit(bindings: &[ResolvedBinding]) -> String {
    let mut out = String::from("#include <stdint.h>\n#include <stddef.h>\n");
    for b in bindings {
        let s = &b.spec;
        out.push_str(&format!(
            "const {} {}[{}] = {{\n{}}};\nconst size_t {}_len = {};\n",
            s.elem.c_type(),
            s.name,
            s.count(),
            initializer(b),
            s.name,
            s.count()
        ));
    }
    out
}

/// `static const` definitions prepended to a `claim impl` source. The two headers
/// come first so the element types exist; the candidate may include them again.
pub fn render_claim_static_decls(bindings: &[ResolvedBinding]) -> String {
    if bindings.is_empty() {
        return String::new();
    }
    let mut out = String::from("#include <stdint.h>\n#include <stddef.h>\n");
    for b in bindings {
        let s = &b.spec;
        out.push_str(&format!(
            "static const {} {}[{}] = {{\n{}}};\nstatic const size_t {}_len = {};\n",
            s.elem.c_type(),
            s.name,
            s.count(),
            initializer(b),
            s.name,
            s.count()
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(s: &str) -> Result<DataSpec, CliError> {
        parse_data_spec(s)
    }

    fn bind(s: &str, bytes: &[u8]) -> ResolvedBinding {
        let spec = spec(s).unwrap();
        assert_eq!(spec.len as usize, bytes.len());
        ResolvedBinding {
            spec,
            bytes: bytes.to_vec(),
        }
    }

    #[test]
    fn parses_specs_with_defaults_and_types() {
        let s = spec("0x402100:1024:u32").unwrap();
        assert_eq!(
            s,
            DataSpec {
                name: "dat_402100".into(),
                va: 0x402100,
                len: 1024,
                elem: ElemType {
                    width: 4,
                    big_endian: false
                },
            }
        );
        assert_eq!(s.count(), 256);
        let s = spec("sbox=0X10:256").unwrap();
        assert_eq!(
            (s.name.as_str(), s.va, s.len, s.elem.width),
            ("sbox", 0x10, 256, 1)
        );
        for (t, w, be) in [
            ("u8", 1, false),
            ("u16", 2, false),
            ("u16le", 2, false),
            ("u16be", 2, true),
            ("u32le", 4, false),
            ("u32be", 4, true),
            ("u64", 8, false),
            ("u64le", 8, false),
            ("u64be", 8, true),
        ] {
            let s = spec(&format!("0x1000:16:{t}")).unwrap();
            assert_eq!((s.elem.width, s.elem.big_endian), (w, be), "{t}");
        }
    }

    #[test]
    fn rejects_malformed_specs() {
        for (bad, needle) in [
            ("0x1000", "missing :LEN"),
            ("1000:4", "VA must be 0x<hex>"),
            ("0x:4", "VA must be 0x<hex>"),
            ("0x1000:0", "LEN must be"),
            ("0x1000:0x10", "LEN must be"),
            ("0x1000:-1", "LEN must be"),
            ("0x1000:16385", "LEN must be"),
            ("0x1000:4:i32", "unknown type"),
            ("0x1000:4:u32:x", "too many fields"),
            ("0x1000:6:u32", "not a multiple of the 4-byte"),
            ("0x1000:3:u16be", "not a multiple of the 2-byte"),
            ("0x1000:12:u64", "not a multiple of the 8-byte"),
            ("0xffffffffffffffff:2", "overflows"),
            ("=0x1000:4", "must match"),
            ("9x=0x1000:4", "must match"),
            ("a-b=0x1000:4", "must match"),
            ("abcdefghijklmnopqrstuvwxyzABCDEFG=0x1000:4", "must match"),
        ] {
            let err = spec(bad).unwrap_err();
            assert_eq!(err.code, ExitCode::UsageError, "{bad}");
            assert!(
                err.message.starts_with("E_INVALID_REQUEST: --data "),
                "{bad}: {}",
                err.message
            );
            assert!(err.message.contains(needle), "{bad}: {}", err.message);
        }
        // 32 characters is the longest name.
        assert!(spec("abcdefghijklmnopqrstuvwxyzABCDEF=0x1000:4").is_ok());
    }

    #[test]
    fn rejects_reserved_and_colliding_names() {
        for name in [
            "int",
            "static",
            "_Bool",
            "typeof",
            "asm",
            "extern",
            "read",
            "main",
            "open",
            "lyse_runner_x",
            "out_hex",
            "out_u64",
            "memcpy",
            "memset",
            "memmove",
            "memcmp",
            "strlen",
            "calc",
            "CONCAT44",
            "SUB168",
            "ZEXT48",
            "SEXT48",
            "CARRY4",
            "SCARRY8",
            "SBORROW4",
            "__x",
            "_Foo",
            "uint32_t",
            "size_t",
            "UINT32_MAX",
            "INT8_MIN",
            "UINT64_C",
            "NULL",
            "CHAR_BIT",
            "true",
            "bool",
            "out",
        ] {
            let res = spec(&format!("{name}=0x1000:4"));
            if name == "out" {
                assert!(res.is_ok(), "{name}");
                continue;
            }
            let err = res.unwrap_err();
            assert!(
                err.message.contains("is reserved"),
                "{name}: {}",
                err.message
            );
        }
        // The crypto helpers are reserved too, at any table size.
        for name in [
            "rotl32", "rotr32", "rotl64", "rotr64", "bswap16", "bswap32", "bswap64", "modinv32",
            "modinv64", "inv_sbox",
        ] {
            let err = spec(&format!("{name}=0x1000:8")).unwrap_err();
            assert!(
                err.message.contains("is reserved (calc prelude)"),
                "{name}: {}",
                err.message
            );
        }
        let err = spec("inv_sbox=0x1000:256").unwrap_err();
        assert!(
            err.message.contains("'inv_sbox' is reserved"),
            "{}",
            err.message
        );
        // `CONCAT` alone, `SUBkey`, and lowercase helper names stay usable.
        for name in ["CONCAT", "SUBkey", "concat44", "sub84", "sbox", "_x"] {
            assert!(spec(&format!("{name}=0x1000:4")).is_ok(), "{name}");
        }

        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let err = parse_data_specs(&s(&["t=0x1000:4", "t=0x2000:4"])).unwrap_err();
        assert!(err.message.contains("collide"), "{}", err.message);
        let err = parse_data_specs(&s(&["t=0x1000:4", "t_len=0x2000:4"])).unwrap_err();
        assert!(err.message.contains("collide"), "{}", err.message);
        let err = parse_data_specs(&s(&["t_len=0x1000:4", "t=0x2000:4"])).unwrap_err();
        assert!(err.message.contains("collide"), "{}", err.message);
        // Default names collide when the same VA is bound twice.
        let err = parse_data_specs(&s(&["0x1000:4", "0x1000:8"])).unwrap_err();
        assert!(err.message.contains("collide"), "{}", err.message);
        assert_eq!(
            parse_data_specs(&s(&["0x1000:4", "0x2000:8:u64be"]))
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn enforces_count_and_size_caps() {
        let sixteen: Vec<String> = (0..16)
            .map(|i| format!("0x{:x}:4096", 0x1000 * (i + 1)))
            .collect();
        assert_eq!(parse_data_specs(&sixteen).unwrap().len(), 16);
        let mut seventeen = sixteen.clone();
        seventeen.push("0x99000:1".into());
        let err = parse_data_specs(&seventeen).unwrap_err();
        assert!(
            err.message.contains("at most 16 bindings"),
            "{}",
            err.message
        );

        assert!(spec("0x1000:16384").is_ok());
        assert!(spec("0x1000:16385").is_err());

        let four: Vec<String> = (0..4)
            .map(|i| format!("0x{:x}:16384", 0x10000 * (i + 1)))
            .collect();
        assert_eq!(parse_data_specs(&four).unwrap().len(), 4);
        let mut five = four.clone();
        five.push("0x90000:1".into());
        let err = parse_data_specs(&five).unwrap_err();
        assert!(
            err.message.contains("65536 bytes in total"),
            "{}",
            err.message
        );
    }

    #[test]
    fn decodes_little_and_big_endian_exactly() {
        let bytes = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let vals = |s: &str| bind(s, &bytes).values().collect::<Vec<_>>();
        assert_eq!(
            vals("0x1000:8:u8"),
            bytes.iter().map(|&b| u64::from(b)).collect::<Vec<_>>()
        );
        assert_eq!(vals("0x1000:8:u16"), [0x0201, 0x0403, 0x0605, 0x0807]);
        assert_eq!(vals("0x1000:8:u16be"), [0x0102, 0x0304, 0x0506, 0x0708]);
        assert_eq!(vals("0x1000:8:u32"), [0x0403_0201, 0x0807_0605]);
        assert_eq!(vals("0x1000:8:u32le"), [0x0403_0201, 0x0807_0605]);
        assert_eq!(vals("0x1000:8:u32be"), [0x0102_0304, 0x0506_0708]);
        assert_eq!(vals("0x1000:8:u64"), [0x0807_0605_0403_0201]);
        assert_eq!(vals("0x1000:8:u64be"), [0x0102_0304_0506_0708]);
    }

    #[test]
    fn renders_hex_only_c() {
        let a = bind("0x402100:8:u32be", &[0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 1]);
        let b = bind("key=0x10:2", b"<<");
        let both = [a, b];
        assert_eq!(
            render_calc_extern_decls(&both),
            "extern const uint32_t dat_402100[2];\nextern const size_t dat_402100_len;\n\
             extern const uint8_t key[2];\nextern const size_t key_len;\n"
        );
        assert_eq!(
            render_calc_data_unit(&both),
            "#include <stdint.h>\n#include <stddef.h>\n\
             const uint32_t dat_402100[2] = {\n    0xdeadbeef,0x00000001,\n};\nconst size_t dat_402100_len = 2;\n\
             const uint8_t key[2] = {\n    0x3c,0x3c,\n};\nconst size_t key_len = 2;\n"
        );
        let claim = render_claim_static_decls(&both);
        assert!(claim.starts_with(
            "#include <stdint.h>\n#include <stddef.h>\nstatic const uint32_t dat_402100[2] = {\n"
        ));
        assert!(claim.contains("static const size_t key_len = 2;\n"));
        // Only the two header names carry `<`; the planted `<<` became 0x3c literals.
        assert_eq!(claim.matches('<').count(), 2, "{claim}");
        assert_eq!(render_claim_static_decls(&[]), "");

        // 16 u8 per line; u64 is 16 hex digits wide, 4 per line.
        let wide = bind("0x1000:32:u64", &[0xff; 32]);
        assert_eq!(
            initializer(&wide),
            "    0xffffffffffffffff,0xffffffffffffffff,0xffffffffffffffff,0xffffffffffffffff,\n"
        );
        let bytes = bind("0x1000:17", &[0xab; 17]);
        assert_eq!(initializer(&bytes).lines().count(), 2);
    }

    #[test]
    fn rejects_naked_and_corrupt_sym_imp_fn_metadata() {
        assert!(parse_data_spec("naked=0x1000:4").is_err());

        // Missing file_off on non-empty `sym` schema must fail closed.
        let c1 = Connection::open_in_memory().unwrap();
        c1.execute_batch("CREATE TABLE seg(va INT, perm TEXT); CREATE TABLE sym(name TEXT);")
            .unwrap();
        let err = RangeChecker::load(&c1).unwrap_err();
        assert_eq!(err.code, lyse_proto::exit_code::ExitCode::IntegrityFailure);

        // Negative length or NULL file_off with positive length must fail closed.
        let c2 = Connection::open_in_memory().unwrap();
        c2.execute_batch(
            "CREATE TABLE seg(va INT, perm TEXT);
             CREATE TABLE sym(file_off INT, byte_len INT);
             INSERT INTO sym VALUES (NULL, 8);",
        )
        .unwrap();
        let err = RangeChecker::load(&c2).unwrap_err();
        assert_eq!(err.code, lyse_proto::exit_code::ExitCode::IntegrityFailure);

        let c3 = Connection::open_in_memory().unwrap();
        c3.execute_batch(
            "CREATE TABLE seg(va INT, perm TEXT);
             CREATE TABLE imp(file_off INT, len INT);
             INSERT INTO imp VALUES (0, -4);",
        )
        .unwrap();
        let err = RangeChecker::load(&c3).unwrap_err();
        assert_eq!(err.code, lyse_proto::exit_code::ExitCode::IntegrityFailure);

        // Negative function size in `fn` must fail closed.
        let c4 = Connection::open_in_memory().unwrap();
        c4.execute_batch(
            "CREATE TABLE fn(entry_va INT, size INT); INSERT INTO fn VALUES (4096, -1);",
        )
        .unwrap();
        let err = overlapping_fn(&c4, 0x1000, 0x1004).unwrap_err();
        assert_eq!(err.code, lyse_proto::exit_code::ExitCode::IntegrityFailure);
    }

    #[test]
    fn formats_binding_summary_with_element_counts_and_byte_sizes() {
        let bindings = vec![
            bind("S=0x402000:256:u8", &[0; 256]),
            bind("T=0x402100:256:u32", &[0; 256]),
            bind("0x402200:16:u64be", &[0; 16]),
        ];
        assert_eq!(
            format_binding_summary(&bindings),
            "# data: S=uint8_t[256] (256B @ 0x402000), T=uint32_t[64] (256B @ 0x402100), dat_402200=uint64_t[2] (16B @ 0x402200)"
        );
    }
}
