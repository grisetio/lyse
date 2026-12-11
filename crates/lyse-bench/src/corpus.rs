//! `lyse-bench corpus`: corpus conformance over the built fixtures of
//! `tests/corpus/manifest.toml` (ARCHITECTURE.md 3.9, 8.1, 9.5 Steps 3 to 6).
//!
//! Gates, each run only when its fixtures and workers are present:
//!
//! - `manifest`: every `pinned` target present under `<corpus-dir>/bin/<id>`
//!   matches its manifest `sha256` and `size`.
//! - `slice-split`: the universal Mach-O splits into exactly the `x86_64` and
//!   `arm64` slices, with the same slice IDs on a second scan.
//! - `cap:<matrix_key>`: INV-CAP-1 `index` and `disasm` conformance. `w-native`
//!   `SliceScan` and `AnalyzeT0T1` on every built target of the row give
//!   functions, well-formed `fn_content_hash` values, and closed Token IR
//!   listings, and Mach-O chained fixups (and PAC on arm64e) parse cleanly.
//! - `boundary-recall:<isa>`: Step 3. DWARF `DW_TAG_subprogram` entry
//!   addresses of each debug twin (from the `.dSYM` bundle on Mach-O) against
//!   `w-native` T0+T1 `entry_va` on the stripped copy. Recall at least 0.95
//!   per ISA; precision is reported.
//! - `t0-timing`: Step 3. `AnalyzeT0T1` wall time on the Lua binaries, median
//!   of three runs, under 2000 ms on every one.
//! - `decomp-fast`: Step 5. `w-kuna` `DecompileT2` per-function latency on a
//!   function sample of the Lua binary, closed Token IR output, p50 at most
//!   100 ms (kill gate: p50 at least 1000 ms).
//! - `decomp-deep`: Step 7. `w-ghidra` `DecompileT3` on a few functions of a
//!   small target gives closed Token IR (needs headless Ghidra).
//! - `mech-check`, `check-bytes`, `check-equiv`: Step 6 on the `verify`
//!   fixtures. `const` claims over function entry bytes (true and mutated),
//!   then `impl` claims from the known C sources (true and mutated).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use lyse_proto::attest::{CheckMode, Verdict};
use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::claim::{
    ClaimKind, ClaimValue, ConstClaimValue, DomainParamType, ImplClaimValue, InputParamDomain,
};
use lyse_proto::id::{BinarySha256, FnHashAlg, FnId, Sha256, SliceId, SliceSha256};
use lyse_proto::token::Token;
use lyse_proto::wire::{
    FnRecord, MAX_FRAME_LEN, SliceRecord, T0T1Facts, WireCodec, WorkerRequest, WorkerResponse,
};

use crate::util::{
    Captured, Result, TempDir, discover_bin, err, random_bytes, repo_root, run_capture, which,
};
use crate::workers::{SliceFacts, WorkerRun, decode_responses, json_str, run_w_native};

const USAGE: &str = "\
lyse-bench corpus: corpus conformance, boundary recall, and T0/T2 timing (ARCHITECTURE.md 9.5)

USAGE:
  lyse-bench corpus [--manifest <TOML>] [--corpus-dir <DIR>] [--w-native <BIN>]
                    [--w-kuna <BIN>] [--kuna-bin <BIN>] [--w-ghidra <BIN>]
                    [--ghidra-headless <BIN>] [--ghidra-scripts <DIR>] [--w-verify <BIN>]
                    [--sleigh-dir <DIR>] [--clang <BIN>] [--verify-src <DIR>]
                    [--t2-samples <N>] [--out <JSON>] [--keep] [--verbose]

  --manifest <TOML>       corpus manifest (default tests/corpus/manifest.toml)
  --corpus-dir <DIR>      built corpus; fixtures are read from <DIR>/bin/<id>
                          (default: the parent of the manifest's [corpus] dir)
  --w-native <BIN>        T0/T1 worker (else $LYSE_W_NATIVE, target dirs, PATH); required
  --w-kuna <BIN>          T2 worker; enables decomp-fast (else $LYSE_W_KUNA, ...)
  --kuna-bin <BIN>        pinned kuna CLI for w-kuna (else $LYSE_KUNA, /usr/bin/kuna, PATH)
  --w-ghidra <BIN>        T3 worker; enables decomp-deep with --ghidra-headless
  --ghidra-headless <BIN> analyzeHeadless (else $GHIDRA_HEADLESS, PATH)
  --ghidra-scripts <DIR>  w-ghidra Java scripts (default guest/crates/w-ghidra/java)
  --w-verify <BIN>        Zone 2B verifier; enables check-bytes and check-equiv
  --sleigh-dir <DIR>      SLEIGH processor specs (else $LYSE_SLEIGH_DIR,
                          /tmp/lyse-sleigh-specs/Ghidra/Processors)
  --clang <BIN>           compiler passed to w-verify (default /usr/bin/clang)
  --verify-src <DIR>      C sources of the verify program (default: the manifest
                          [[program]] source, then <corpus-dir>/src/verify)
  --t2-samples <N>        functions timed by decomp-fast (default 40)
  --out <JSON>            write the full report as JSON
  --keep                  keep the scratch directory
  --verbose               print per-target details

A gate runs only when its fixtures and workers are present; the others are
listed as skipped. Exits 0 only when at least one gate ran and every gate that
ran passed.
";

/// Step 3 boundary-recall threshold per ISA.
pub const RECALL_GATE: f64 = 0.95;
/// Step 3 T0 budget on the corpus median binary, in ms.
pub const T0_GATE_MS: f64 = 2000.0;
/// Step 5 T2 p50 target, in ms.
pub const T2_TARGET_MS: f64 = 100.0;
/// Step 5 T2 kill gate, in ms.
pub const T2_KILL_MS: f64 = 1000.0;

/// Mach-O CPU types of the universal fixture's slices.
const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;

// ---------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------

/// One `[[target]]` of the manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Target {
    pub id: String,
    pub matrix_key: String,
    pub format: String,
    pub isa: String,
    pub program: String,
    pub variant: String,
    pub debug_of: Option<String>,
    pub slices: Vec<String>,
    pub purposes: Vec<String>,
    pub status: String,
    pub sha256: String,
    pub size: u64,
}

impl Target {
    pub fn has(&self, purpose: &str) -> bool {
        self.purposes.iter().any(|p| p == purpose)
    }
}

/// The parts of `manifest.toml` the suites use.
#[derive(Debug, Clone, Default)]
pub struct Manifest {
    pub schema_version: u64,
    pub dir: Option<String>,
    pub leak_marker_seed: Option<String>,
    /// `[[program]]` id to `source`.
    pub programs: BTreeMap<String, String>,
    pub targets: Vec<Target>,
}

impl Manifest {
    pub fn target(&self, id: &str) -> Option<&Target> {
        self.targets.iter().find(|t| t.id == id)
    }
}

/// A TOML value of the subset the manifest uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TomlValue {
    Str(String),
    Int(u64),
    Bool(bool),
    Array(Vec<String>),
}

/// Cut a `#` comment that is outside a string.
fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut esc = false;
    for (i, c) in line.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
        } else if c == '"' {
            in_str = true;
        } else if c == '#' {
            return &line[..i];
        }
    }
    line
}

/// Parse a basic TOML string starting at `s[0] == '"'`. Returns the string and the rest.
fn parse_toml_str(s: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = s.char_indices();
    if chars.next()?.1 != '"' {
        return None;
    }
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, &s[i + 1..])),
            '\\' => match chars.next()?.1 {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            },
            c => out.push(c),
        }
    }
    None
}

/// Parse the value side of `key = value` (strings, integers, booleans, and
/// arrays of strings).
pub fn parse_toml_value(v: &str) -> Option<TomlValue> {
    let v = v.trim();
    if v.starts_with('"') {
        let (s, rest) = parse_toml_str(v)?;
        return rest.trim().is_empty().then_some(TomlValue::Str(s));
    }
    if let Some(inner) = v.strip_prefix('[') {
        let mut items = Vec::new();
        let mut rest = inner.trim_start();
        loop {
            if let Some(r) = rest.strip_prefix(']') {
                return r.trim().is_empty().then_some(TomlValue::Array(items));
            }
            let (s, r) = parse_toml_str(rest)?;
            items.push(s);
            rest = r.trim_start();
            if let Some(r) = rest.strip_prefix(',') {
                rest = r.trim_start();
            } else if !rest.starts_with(']') {
                return None;
            }
        }
    }
    match v {
        "true" => return Some(TomlValue::Bool(true)),
        "false" => return Some(TomlValue::Bool(false)),
        _ => {}
    }
    v.replace('_', "").parse().ok().map(TomlValue::Int)
}

/// Parse the manifest. Unknown keys are ignored; malformed lines are errors.
pub fn parse_manifest(text: &str) -> Result<Manifest> {
    let mut m = Manifest::default();
    let mut section = String::new();
    let mut cur: Option<Target> = None;
    let mut prog: Option<(String, String)> = None;
    let mut pending = String::new();
    let mut pending_line = 0usize;
    for (n, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim();
        if line.is_empty() && pending.is_empty() {
            continue;
        }
        // Multi-line arrays: accumulate until the brackets balance.
        if !pending.is_empty() {
            pending.push(' ');
            pending.push_str(line);
            if !line.contains(']') {
                continue;
            }
        } else if line.starts_with('[') {
            let name = line.trim_matches(|c| c == '[' || c == ']').trim();
            if let Some(t) = cur.take() {
                m.targets.push(t);
            }
            if let Some((id, src)) = prog.take() {
                m.programs.insert(id, src);
            }
            section = name.to_string();
            match (line.starts_with("[["), name) {
                (true, "target") => cur = Some(Target::default()),
                (true, "program") => prog = Some((String::new(), String::new())),
                _ => {}
            }
            continue;
        } else {
            pending_line = n + 1;
            let opens = line.contains('[')
                && line
                    .split_once('=')
                    .is_some_and(|(_, v)| v.trim_start().starts_with('[') && !v.contains(']'));
            pending.push_str(line);
            if opens {
                continue;
            }
        }
        let stmt = std::mem::take(&mut pending);
        let (k, v) = stmt.split_once('=').ok_or_else(|| {
            err(format!(
                "manifest line {pending_line}: expected key = value"
            ))
        })?;
        let k = k.trim();
        let v = parse_toml_value(v).ok_or_else(|| {
            err(format!(
                "manifest line {pending_line}: unsupported value for {k}"
            ))
        })?;
        let s = |v: &TomlValue| match v {
            TomlValue::Str(s) => s.clone(),
            TomlValue::Int(i) => i.to_string(),
            TomlValue::Bool(b) => b.to_string(),
            TomlValue::Array(a) => a.join(","),
        };
        if let Some(t) = cur.as_mut() {
            match k {
                "id" => t.id = s(&v),
                "matrix_key" => t.matrix_key = s(&v),
                "format" => t.format = s(&v),
                "isa" => t.isa = s(&v),
                "program" => t.program = s(&v),
                "variant" => t.variant = s(&v),
                "debug_of" => t.debug_of = Some(s(&v)),
                "status" => t.status = s(&v),
                "sha256" => t.sha256 = s(&v),
                "size" => {
                    t.size = match v {
                        TomlValue::Int(i) => i,
                        _ => {
                            return Err(err(format!(
                                "manifest line {pending_line}: size must be an integer"
                            )));
                        }
                    }
                }
                "purposes" | "slices" => {
                    let TomlValue::Array(a) = v else {
                        return Err(err(format!(
                            "manifest line {pending_line}: {k} must be an array"
                        )));
                    };
                    if k == "purposes" {
                        t.purposes = a;
                    } else {
                        t.slices = a;
                    }
                }
                _ => {}
            }
        } else if let Some(p) = prog.as_mut() {
            match k {
                "id" => p.0 = s(&v),
                "source" => p.1 = s(&v),
                _ => {}
            }
        } else {
            match (section.as_str(), k) {
                ("", "schema_version") => {
                    if let TomlValue::Int(i) = v {
                        m.schema_version = i;
                    }
                }
                ("corpus", "dir") => m.dir = Some(s(&v)),
                ("corpus", "leak_marker_seed") => m.leak_marker_seed = Some(s(&v)),
                _ => {}
            }
        }
    }
    if !pending.is_empty() {
        return Err(err(format!(
            "manifest line {pending_line}: unterminated array"
        )));
    }
    if let Some(t) = cur.take() {
        m.targets.push(t);
    }
    if let Some((id, src)) = prog.take() {
        m.programs.insert(id, src);
    }
    let mut ids = BTreeSet::new();
    for t in &m.targets {
        if t.id.is_empty() {
            return Err(err("manifest: a [[target]] has no id"));
        }
        if !ids.insert(t.id.clone()) {
            return Err(err(format!("manifest: duplicate target id {}", t.id)));
        }
    }
    Ok(m)
}

// ---------------------------------------------------------------------------
// Minimal JSON reader (markers.json, shared with the leak suite)
// ---------------------------------------------------------------------------

/// A parsed JSON value. Numbers keep their source text.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(kv) => kv.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

impl JsonParser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> Option<()> {
        self.ws();
        (self.b.get(self.i) == Some(&c)).then(|| self.i += 1)
    }

    fn string(&mut self) -> Option<String> {
        self.eat(b'"')?;
        let mut out: Vec<u16> = Vec::new();
        let mut bytes: Vec<u8> = Vec::new();
        let flush = |bytes: &mut Vec<u8>, out: &mut Vec<u16>| {
            out.extend(String::from_utf8_lossy(bytes).encode_utf16());
            bytes.clear();
        };
        loop {
            let c = *self.b.get(self.i)?;
            self.i += 1;
            match c {
                b'"' => {
                    flush(&mut bytes, &mut out);
                    return Some(String::from_utf16_lossy(&out));
                }
                b'\\' => {
                    flush(&mut bytes, &mut out);
                    let e = *self.b.get(self.i)?;
                    self.i += 1;
                    match e {
                        b'n' => out.push(u16::from(b'\n')),
                        b't' => out.push(u16::from(b'\t')),
                        b'r' => out.push(u16::from(b'\r')),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'u' => {
                            let h = std::str::from_utf8(self.b.get(self.i..self.i + 4)?).ok()?;
                            out.push(u16::from_str_radix(h, 16).ok()?);
                            self.i += 4;
                        }
                        other => out.push(u16::from(other)),
                    }
                }
                c => bytes.push(c),
            }
        }
    }

    fn value(&mut self) -> Option<Json> {
        self.depth += 1;
        if self.depth > 128 {
            return None;
        }
        self.ws();
        let v = match *self.b.get(self.i)? {
            b'{' => {
                self.i += 1;
                let mut kv = Vec::new();
                if self.eat(b'}').is_none() {
                    loop {
                        let k = self.string()?;
                        self.eat(b':')?;
                        kv.push((k, self.value()?));
                        if self.eat(b',').is_none() {
                            self.eat(b'}')?;
                            break;
                        }
                    }
                }
                Json::Obj(kv)
            }
            b'[' => {
                self.i += 1;
                let mut a = Vec::new();
                if self.eat(b']').is_none() {
                    loop {
                        a.push(self.value()?);
                        if self.eat(b',').is_none() {
                            self.eat(b']')?;
                            break;
                        }
                    }
                }
                Json::Arr(a)
            }
            b'"' => Json::Str(self.string()?),
            b't' if self.b[self.i..].starts_with(b"true") => {
                self.i += 4;
                Json::Bool(true)
            }
            b'f' if self.b[self.i..].starts_with(b"false") => {
                self.i += 5;
                Json::Bool(false)
            }
            b'n' if self.b[self.i..].starts_with(b"null") => {
                self.i += 4;
                Json::Null
            }
            _ => {
                let start = self.i;
                while self.i < self.b.len()
                    && matches!(
                        self.b[self.i],
                        b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
                    )
                {
                    self.i += 1;
                }
                if start == self.i {
                    return None;
                }
                Json::Num(String::from_utf8_lossy(&self.b[start..self.i]).into_owned())
            }
        };
        self.depth -= 1;
        Some(v)
    }
}

/// Parse one JSON document.
pub fn parse_json(text: &str) -> Option<Json> {
    let mut p = JsonParser {
        b: text.as_bytes(),
        i: 0,
        depth: 0,
    };
    let v = p.value()?;
    p.ws();
    (p.i == p.b.len()).then_some(v)
}

/// Fixture id to marker text from `markers.json`. Accepted shapes:
/// `{"<id>": "<marker>"}`, `{"markers": {...}}`, `{"<id>": {"marker": ".."}}`,
/// and `[{"id": "<id>", "marker": "<marker>"}]` (also under `"markers"`/`"targets"`).
pub fn parse_markers(text: &str) -> Result<BTreeMap<String, String>> {
    let doc = parse_json(text).ok_or_else(|| err("markers.json: not valid JSON"))?;
    let root = doc
        .get("markers")
        .or_else(|| doc.get("targets"))
        .unwrap_or(&doc);
    let mut out = BTreeMap::new();
    match root {
        Json::Obj(kv) => {
            for (k, v) in kv {
                let m = v
                    .as_str()
                    .or_else(|| v.get("marker").and_then(Json::as_str));
                if let Some(m) = m {
                    out.insert(k.clone(), m.to_string());
                }
            }
        }
        Json::Arr(a) => {
            for e in a {
                if let (Some(id), Some(m)) = (
                    e.get("id").and_then(Json::as_str),
                    e.get("marker").and_then(Json::as_str),
                ) {
                    out.insert(id.to_string(), m.to_string());
                }
            }
        }
        _ => {}
    }
    if out.is_empty() {
        return Err(err("markers.json: no (id, marker) entries"));
    }
    for (id, m) in &out {
        if m.len() < 8 {
            return Err(err(format!(
                "markers.json: marker of {id} is shorter than 8 bytes"
            )));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// DWARF ground truth
// ---------------------------------------------------------------------------

/// Highest addresses linkers use as tombstones for discarded functions.
fn is_tombstone(a: u64) -> bool {
    a == 0 || a >= 0xffff_ffff_ffff_fff0 || a == 0xffff_ffff
}

fn parse_hex_prefix(s: &str) -> Option<u64> {
    let s = s.trim_start();
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    let end = h.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(h.len());
    u64::from_str_radix(&h[..end], 16).ok()
}

/// Address on a `DW_AT_low_pc` line of `llvm-dwarfdump` or Apple `dwarfdump`:
/// `DW_AT_low_pc (0x0000000000401000)` or, for DWARF 5 `addrx` forms,
/// `DW_AT_low_pc [DW_FORM_addrx] (indexed (00000000) address = 0x1130 ".text")`.
fn low_pc_of(line: &str) -> Option<u64> {
    if let Some(i) = line.find("address = ") {
        return parse_hex_prefix(&line[i + "address = ".len()..]);
    }
    let i = line.find("(0x")?;
    parse_hex_prefix(&line[i + 1..])
}

/// Entry addresses of every concrete `DW_TAG_subprogram` in `dwarfdump
/// --debug-info` output. Declarations, abstract instances (no `low_pc`), and
/// linker tombstones are excluded.
pub fn parse_dwarfdump_subprograms(text: &str) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    let mut in_sub = false;
    let mut low: Option<u64> = None;
    let mut decl = false;
    let mut finish = |in_sub: bool, low: Option<u64>, decl: bool| {
        if let (true, Some(a), false) = (in_sub, low, decl)
            && !is_tombstone(a)
        {
            out.insert(a);
        }
    };
    for line in text.lines() {
        let t = line.trim_start();
        let header = t.starts_with("0x")
            && t.split_once(':')
                .is_some_and(|(a, _)| a[2..].chars().all(|c| c.is_ascii_hexdigit()));
        if header {
            finish(in_sub, low, decl);
            in_sub = t.contains("DW_TAG_subprogram");
            low = None;
            decl = false;
        } else if in_sub {
            if t.starts_with("DW_AT_low_pc") {
                low = low_pc_of(t);
            } else if t.starts_with("DW_AT_declaration") {
                decl = true;
            }
        }
    }
    finish(in_sub, low, decl);
    out
}

/// Text-symbol addresses from `nm` output (`<addr> <type> <name>`, types `t`/`T`).
pub fn parse_nm_text_symbols(text: &str) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    for line in text.lines() {
        let mut f = line.split_whitespace();
        let (Some(a), Some(ty), Some(_name)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        if !matches!(ty, "t" | "T") {
            continue;
        }
        if let Ok(v) = u64::from_str_radix(a, 16)
            && !is_tombstone(v)
        {
            out.insert(v);
        }
    }
    out
}

/// DWARF files that hold the ground truth of `debug_bin`: the `.dSYM` bundle
/// next to it when there is one, else the binary itself.
fn dwarf_files(debug_bin: &Path) -> Vec<PathBuf> {
    let mut dsym = debug_bin.as_os_str().to_owned();
    dsym.push(".dSYM");
    let dir = PathBuf::from(dsym).join("Contents/Resources/DWARF");
    let mut out: Vec<PathBuf> = fs::read_dir(&dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    if out.is_empty() {
        out.push(debug_bin.to_path_buf());
    }
    out
}

/// Ground-truth entry addresses and the tool that produced them.
pub fn dwarf_truth(debug_bin: &Path) -> Result<(BTreeSet<u64>, String)> {
    let files = dwarf_files(debug_bin);
    let tools: Vec<PathBuf> = ["llvm-dwarfdump", "dwarfdump"]
        .iter()
        .filter_map(|t| which(t))
        .collect();
    let mut tried = Vec::new();
    for tool in &tools {
        let mut all = BTreeSet::new();
        for f in &files {
            let c = run_capture(
                Command::new(tool).arg("--debug-info").arg(f),
                None,
                Duration::from_secs(300),
            )?;
            if c.ok() {
                all.extend(parse_dwarfdump_subprograms(&String::from_utf8_lossy(
                    &c.stdout,
                )));
            }
        }
        let name = tool
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !all.is_empty() {
            let src = if files.len() == 1 && files[0] == debug_bin {
                name
            } else {
                format!("{name} (.dSYM)")
            };
            return Ok((all, src));
        }
        tried.push(name);
    }
    for nm in ["llvm-nm", "nm"] {
        let Some(tool) = which(nm) else { continue };
        let c = run_capture(
            Command::new(&tool).arg("-n").arg(debug_bin),
            None,
            Duration::from_secs(120),
        )?;
        let s = parse_nm_text_symbols(&String::from_utf8_lossy(&c.stdout));
        if !s.is_empty() {
            return Ok((s, format!("{nm} (dwarfdump found no subprograms)")));
        }
        tried.push(nm.to_string());
    }
    Err(err(format!(
        "no ground truth for {}: tried {}",
        debug_bin.display(),
        if tried.is_empty() {
            "nothing (no llvm-dwarfdump, dwarfdump, or nm)".to_string()
        } else {
            tried.join(", ")
        }
    )))
}

/// Exact recall and precision of `recovered` against `truth`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Recall {
    pub truth: usize,
    pub recovered: usize,
    pub hits: usize,
    pub missed: Vec<u64>,
}

impl Recall {
    pub fn compute(truth: &BTreeSet<u64>, recovered: &BTreeSet<u64>) -> Self {
        let hits = truth.intersection(recovered).count();
        Self {
            truth: truth.len(),
            recovered: recovered.len(),
            hits,
            missed: truth.difference(recovered).copied().take(16).collect(),
        }
    }

    pub fn add(&mut self, o: &Recall) {
        self.truth += o.truth;
        self.recovered += o.recovered;
        self.hits += o.hits;
        self.missed.extend(o.missed.iter().copied());
        self.missed.truncate(16);
    }

    pub fn recall(&self) -> f64 {
        if self.truth == 0 {
            0.0
        } else {
            self.hits as f64 / self.truth as f64
        }
    }

    pub fn precision(&self) -> f64 {
        if self.recovered == 0 {
            0.0
        } else {
            self.hits as f64 / self.recovered as f64
        }
    }
}

/// Truth restricted to executable segments of the analyzed slice, so data
/// symbols and addresses outside the image do not count.
pub fn truth_in_code(truth: &BTreeSet<u64>, facts: &T0T1Facts) -> BTreeSet<u64> {
    truth
        .iter()
        .copied()
        .filter(|&a| {
            facts
                .segs
                .iter()
                .any(|s| s.perms & 0b100 != 0 && s.va <= a && a < s.va.saturating_add(s.size))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Gate results
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    Skip,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::Skip => "skip",
        }
    }
}

#[derive(Debug, Clone)]
pub struct GateResult {
    pub name: String,
    pub status: Status,
    pub summary: String,
    pub metrics: Vec<(String, f64)>,
    pub details: Vec<String>,
}

impl GateResult {
    fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: Status::Pass,
            summary: String::new(),
            metrics: Vec::new(),
            details: Vec::new(),
        }
    }

    fn skip(name: impl Into<String>, why: impl Into<String>) -> Self {
        let mut g = Self::new(name);
        g.status = Status::Skip;
        g.summary = why.into();
        g
    }

    fn fail(&mut self, why: impl Into<String>) {
        self.status = Status::Fail;
        self.details.push(why.into());
    }

    fn metric(&mut self, k: &str, v: f64) {
        self.metrics.push((k.to_string(), v));
    }
}

/// Step 3 recall gate for one ISA over its stripped/debug pairs.
pub fn recall_gate(isa: &str, rows: &[(String, Recall)]) -> GateResult {
    let mut g = GateResult::new(format!("boundary-recall:{isa}"));
    let mut total = Recall::default();
    for (id, r) in rows {
        total.add(r);
        g.details.push(format!(
            "{id}: recall {:.4} ({}/{}), precision {:.4} ({} recovered)",
            r.recall(),
            r.hits,
            r.truth,
            r.precision(),
            r.recovered
        ));
    }
    g.metric("recall", total.recall());
    g.metric("precision", total.precision());
    g.metric("truth", total.truth as f64);
    g.metric("hits", total.hits as f64);
    g.metric("recovered", total.recovered as f64);
    g.summary = format!(
        "recall {:.4} ({}/{}) >= {RECALL_GATE}, precision {:.4}",
        total.recall(),
        total.hits,
        total.truth,
        total.precision()
    );
    if total.truth == 0 {
        g.fail("no ground-truth entry addresses");
    } else if total.recall() < RECALL_GATE {
        g.fail(format!(
            "recall {:.4} below {RECALL_GATE}{}; first missed: {}",
            total.recall(),
            if total.recall() < 0.90 {
                " (below the 0.90 kill gate)"
            } else {
                ""
            },
            total
                .missed
                .iter()
                .map(|a| format!("0x{a:x}"))
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }
    g
}

/// Nearest-rank percentile of an ascending slice.
pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let rank = (p * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

pub fn median(v: &[f64]) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(f64::total_cmp);
    match s.len() {
        0 => f64::NAN,
        n if n % 2 == 1 => s[n / 2],
        n => (s[n / 2 - 1] + s[n / 2]) / 2.0,
    }
}

/// Step 3 T0 gate: the median of runs of each binary under [`T0_GATE_MS`].
pub fn t0_gate(rows: &[(String, Vec<f64>)]) -> GateResult {
    let mut g = GateResult::new("t0-timing");
    let mut worst = 0.0f64;
    let mut meds = Vec::new();
    for (id, runs) in rows {
        let m = median(runs);
        meds.push(m);
        worst = worst.max(m);
        g.details.push(format!(
            "{id}: median {m:.1} ms over {} runs ({})",
            runs.len(),
            runs.iter()
                .map(|r| format!("{r:.1}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        if m >= T0_GATE_MS {
            g.fail(format!("{id}: T0+T1 median {m:.1} ms >= {T0_GATE_MS} ms"));
        }
    }
    if rows.is_empty() {
        g.fail("no t0-timing binary was analyzed");
    }
    g.metric("max_median_ms", worst);
    g.metric("corpus_median_ms", median(&meds));
    g.summary = format!(
        "slowest median {worst:.1} ms < {T0_GATE_MS} ms ({} binaries)",
        rows.len()
    );
    g
}

/// Step 5 T2 gate over per-function latencies (ms) and output failures.
#[cfg_attr(not(test), allow(dead_code))]
pub fn t2_gate(lat_ms: &[f64], bad_outputs: usize, requested: usize) -> GateResult {
    t2_gate_for("decomp-fast", lat_ms, bad_outputs, requested, None)
}

/// Step 5 T2 gate for a named gate (e.g. `decomp-fast:<matrix_key>`) with
/// optional warm-up / prepare latency recorded as `t2_prepare_ms`.
pub fn t2_gate_for(
    name: impl Into<String>,
    lat_ms: &[f64],
    bad_outputs: usize,
    requested: usize,
    prepare_ms: Option<f64>,
) -> GateResult {
    let mut g = GateResult::new(name);
    let mut s = lat_ms.to_vec();
    s.sort_by(f64::total_cmp);
    let p50 = percentile(&s, 0.50);
    let p95 = percentile(&s, 0.95);
    g.metric("p50_ms", p50);
    g.metric("p95_ms", p95);
    if let Some(prep) = prepare_ms {
        g.metric("t2_prepare_ms", prep);
    }
    g.metric("functions", requested as f64);
    g.metric("ok", s.len() as f64);
    g.metric("bad_outputs", bad_outputs as f64);
    g.summary = format!(
        "p50 {p50:.1} ms, p95 {p95:.1} ms over {}/{requested} functions (target <= {T2_TARGET_MS} ms, kill >= {T2_KILL_MS} ms)",
        s.len()
    );
    if s.is_empty() {
        g.fail("no function decompiled");
        return g;
    }
    if p50 >= T2_KILL_MS {
        g.fail(format!(
            "KILL GATE: p50 {p50:.1} ms >= {T2_KILL_MS} ms (T2 leaves Wave 1)"
        ));
    } else if p50 > T2_TARGET_MS {
        g.fail(format!(
            "p50 {p50:.1} ms above the {T2_TARGET_MS} ms target"
        ));
    }
    // A decompiler may decline some functions; most must succeed with closed output.
    if bad_outputs * 10 > requested {
        g.fail(format!(
            "{bad_outputs}/{requested} functions gave an error or an invalid token stream"
        ));
    }
    g
}

// ---------------------------------------------------------------------------
// Worker plumbing
// ---------------------------------------------------------------------------

/// `w-native` output for one fixture.
#[derive(Debug, Clone, Default)]
pub struct NativeOut {
    pub scan_format: Option<TargetFormatIsa>,
    pub slices: Vec<SliceRecord>,
    pub facts: Vec<SliceFacts>,
    pub errors: Vec<String>,
    pub analyze_ms: Vec<f64>,
}

fn run_problems(r: &WorkerRun) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(e) = &r.decode_error {
        out.push(format!("{}: {e}", r.label));
    }
    for resp in &r.responses {
        if let WorkerResponse::Error(e) = resp {
            out.push(format!("{}: worker error {e}", r.label));
        }
    }
    if r.captured.timed_out {
        out.push(format!("{}: timed out", r.label));
    } else if r.responses.is_empty() {
        out.push(format!(
            "{}: no response (exit {})",
            r.label,
            r.captured.code()
        ));
    }
    out
}

pub fn native(bin: &Path, sample: &Path) -> Result<NativeOut> {
    let (runs, facts) = run_w_native(bin, sample)?;
    let mut o = NativeOut {
        facts,
        ..NativeOut::default()
    };
    for (i, r) in runs.iter().enumerate() {
        o.errors.extend(run_problems(r));
        if i == 0 {
            if let Some(WorkerResponse::SliceTable { format, slices }) = r.responses.first() {
                o.scan_format = Some(*format);
                o.slices = slices.clone();
            }
        } else {
            o.analyze_ms.push(r.captured.elapsed.as_secs_f64() * 1000.0);
        }
    }
    Ok(o)
}

/// A long-lived worker: one request at a time, each response timed.
struct Session {
    child: Child,
    stdin: Option<ChildStdin>,
    rx: Receiver<Option<Vec<u8>>>,
}

impl Session {
    fn spawn(cmd: &mut Command) -> Result<Self> {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd
            .spawn()
            .map_err(|e| err(format!("cannot spawn {:?}: {e}", cmd.get_program())))?;
        let stdin = child.stdin.take();
        let mut out = child.stdout.take().ok_or_else(|| err("no stdout pipe"))?;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            loop {
                let mut hdr = [0u8; 4];
                if out.read_exact(&mut hdr).is_err() {
                    let _ = tx.send(None);
                    return;
                }
                let len = u32::from_le_bytes(hdr) as usize;
                if len > MAX_FRAME_LEN {
                    let _ = tx.send(None);
                    return;
                }
                let mut frame = hdr.to_vec();
                frame.resize(4 + len, 0);
                if out.read_exact(&mut frame[4..]).is_err() {
                    let _ = tx.send(None);
                    return;
                }
                if tx.send(Some(frame)).is_err() {
                    return;
                }
            }
        });
        Ok(Self { child, stdin, rx })
    }

    fn call(
        &mut self,
        req: &WorkerRequest,
        timeout: Duration,
    ) -> Result<(WorkerResponse, Duration)> {
        let frame = req.encode_frame().map_err(|e| err(e.to_string()))?;
        let pipe = self
            .stdin
            .as_mut()
            .ok_or_else(|| err("worker stdin closed"))?;
        let start = Instant::now();
        pipe.write_all(&frame)?;
        pipe.flush()?;
        match self.rx.recv_timeout(timeout) {
            Ok(Some(f)) => {
                let r = WorkerResponse::decode_frame(&f, MAX_FRAME_LEN)
                    .map_err(|e| err(format!("undecodable frame: {e}")))?;
                Ok((r, start.elapsed()))
            }
            Ok(None) => Err(err("worker closed its output")),
            Err(_) => Err(err(format!("no response within {timeout:?}"))),
        }
    }

    fn finish(mut self) {
        drop(self.stdin.take());
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Every token of a stream passes the host-table checks (INV-RED-3).
pub fn tokens_closed(tokens: &[Token]) -> std::result::Result<(), String> {
    if tokens.is_empty() {
        return Err("empty token stream".into());
    }
    for (i, t) in tokens.iter().enumerate() {
        t.validate()
            .map_err(|e| format!("token {i} {t:?}: {e:?}"))?;
    }
    Ok(())
}

fn expected_format(matrix_key: &str) -> Option<TargetFormatIsa> {
    Some(match matrix_key {
        "elf-x86_64" => TargetFormatIsa::ElfX86_64,
        "elf-aarch64" => TargetFormatIsa::ElfAarch64,
        "macho-x86_64" => TargetFormatIsa::MachoX86_64,
        "macho-arm64" => TargetFormatIsa::MachoArm64,
        "macho-arm64e" => TargetFormatIsa::MachoArm64e,
        "pe-x86_64" => TargetFormatIsa::PeX86_64,
        "elf-x86" => TargetFormatIsa::ElfX86,
        "elf-arm32" => TargetFormatIsa::ElfArm32,
        "pe-x86" => TargetFormatIsa::PeX86,
        "elf-riscv64" => TargetFormatIsa::ElfRiscv64,
        "elf-riscv32" => TargetFormatIsa::ElfRiscv32,
        "elf-mips" => TargetFormatIsa::ElfMips,
        _ => return None,
    })
}

/// File bytes at a virtual address of a thin slice.
fn read_va(bytes: &[u8], facts: &T0T1Facts, va: u64, len: usize) -> Option<Vec<u8>> {
    let s = facts
        .segs
        .iter()
        .find(|s| s.va <= va && va.saturating_add(len as u64) <= s.va + s.file_size)?;
    let off = usize::try_from(s.file_off + (va - s.va)).ok()?;
    bytes.get(off..off + len).map(<[u8]>::to_vec)
}

/// `imports_count` of the `LC_DYLD_CHAINED_FIXUPS` header of a thin 64-bit
/// Mach-O, or `None` when the file has no chained fixups.
pub fn macho_chained_imports(b: &[u8]) -> Option<u32> {
    const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
    let u32_at = |o: usize| {
        b.get(o..o.checked_add(4)?)
            .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
    };
    if u32_at(0)? != 0xfeed_facf {
        return None;
    }
    let ncmds = u32_at(16)? as usize;
    let mut off = 32usize;
    for _ in 0..ncmds.min(4096) {
        let cmd = u32_at(off)?;
        let size = u32_at(off + 4)? as usize;
        if cmd == LC_DYLD_CHAINED_FIXUPS {
            let dataoff = u32_at(off + 8)? as usize;
            // dyld_chained_fixups_header: version, starts, imports, symbols, imports_count.
            return u32_at(dataoff.checked_add(16)?);
        }
        if size < 8 {
            return None;
        }
        off = off.checked_add(size)?;
    }
    None
}

/// INV-CAP-1 `index`/`disasm` checks of one target. `bytes` is the fixture
/// file. Returns problems.
pub fn check_capability(t: &Target, o: &NativeOut, bytes: &[u8]) -> Vec<String> {
    let mut p: Vec<String> = o.errors.clone();
    let want = expected_format(&t.matrix_key);
    if o.slices.len() != 1 || o.slices.first().map(|s| s.slice_id) != Some(SliceId::Thin) {
        p.push(format!(
            "SliceScan: {} slices (one thin slice expected)",
            o.slices.len()
        ));
    }
    let Some(sf) = o.facts.first() else {
        p.push("AnalyzeT0T1 gave no facts".into());
        return p;
    };
    let f = &sf.facts;
    if want.is_some() && Some(f.format) != want {
        p.push(format!(
            "format {:?}, {:?} expected for {}",
            f.format, want, t.matrix_key
        ));
    }
    if f.fns.is_empty() {
        p.push("no functions".into());
    }
    let entries: BTreeSet<u64> = f.fns.iter().map(|x| x.entry_va).collect();
    if entries.len() != f.fns.len() {
        p.push(format!(
            "{} duplicate entry_va values",
            f.fns.len() - entries.len()
        ));
    }
    let bad_hash = f
        .fns
        .iter()
        .filter(|x| {
            x.fn_content_hash.alg != FnHashAlg::LyseFnHashV1 || x.fn_content_hash.hash.0 == [0; 32]
        })
        .count();
    if bad_hash > 0 {
        p.push(format!(
            "{bad_hash} functions without a lyse-fnhash-v1 fn_content_hash"
        ));
    }
    let outside = f
        .fns
        .iter()
        .filter(|x| {
            !f.segs
                .iter()
                .any(|s| s.perms & 0b100 != 0 && s.va <= x.entry_va && x.entry_va < s.va + s.size)
        })
        .count();
    if outside > 0 {
        p.push(format!(
            "{outside} function entries outside executable segments"
        ));
    }
    if f.asm_streams.is_empty() {
        p.push("no disassembly streams".into());
    }
    for st in &f.asm_streams {
        if !entries.contains(&st.entry_va) {
            p.push(format!(
                "asm stream at 0x{:x} is not a function entry",
                st.entry_va
            ));
            break;
        }
        if let Err(e) = tokens_closed(&st.tokens) {
            p.push(format!("asm 0x{:x}: {e}", st.entry_va));
            break;
        }
    }
    if t.has("chained-fixups") {
        match macho_chained_imports(bytes) {
            Some(n) if n > 0 && f.imps.is_empty() => p.push(format!(
                "chained fixups: {n} imports in LC_DYLD_CHAINED_FIXUPS, none resolved"
            )),
            Some(_) => {}
            None => p.push("chained fixups: no LC_DYLD_CHAINED_FIXUPS load command".into()),
        }
    }
    p
}

// ---------------------------------------------------------------------------
// Verify program sources
// ---------------------------------------------------------------------------

/// One top-level C function definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CFunc {
    pub name: String,
    pub ret: String,
    pub params: Vec<String>,
    pub text: String,
    pub reads_const: Option<String>,
}

/// Replace comments and preprocessor lines with spaces (offsets are kept).
fn blank_comments(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    let mut line_start = true;
    while i < b.len() {
        if line_start && b[i] == b'#' {
            while i < b.len() && b[i] != b'\n' {
                out[i] = b' ';
                i += 1;
            }
            continue;
        }
        if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                out[i] = b' ';
                i += 1;
            }
            continue;
        }
        if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                if b[i] != b'\n' {
                    out[i] = b' ';
                }
                i += 1;
            }
            let end = (i + 2).min(b.len());
            out[i..end].fill(b' ');
            i += 2;
            continue;
        }
        if b[i] == b'"' || b[i] == b'\'' {
            let q = b[i];
            i += 1;
            while i < b.len() && b[i] != q {
                if b[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
            continue;
        }
        if b[i] == b'\n' {
            line_start = true;
        } else if !b[i].is_ascii_whitespace() {
            line_start = false;
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Top-level function definitions of a C file (no macros, no K&R).
pub fn extract_c_functions(src: &str) -> Vec<CFunc> {
    let clean = blank_comments(src);
    let b = clean.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut stmt_start = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'{' if depth == 0 => {
                let header = clean[stmt_start..i].trim();
                // Matching close brace.
                let mut d = 0usize;
                let mut j = i;
                while j < b.len() {
                    match b[j] {
                        b'{' => d += 1,
                        b'}' => {
                            d -= 1;
                            if d == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                if j >= b.len() {
                    break;
                }
                if let Some(f) = c_header(header) {
                    let start = stmt_start + clean[stmt_start..i].find(header).unwrap_or(0);
                    out.push(CFunc {
                        text: clean[start..=j].to_string(),
                        ..f
                    });
                }
                i = j + 1;
                stmt_start = i;
                continue;
            }
            b';' if depth == 0 => stmt_start = i + 1,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    out
}

/// `h` without `__attribute__((...))` specifiers.
fn strip_attributes(h: &str) -> String {
    let mut out = String::new();
    let mut rest = h;
    while let Some(k) = rest.find("__attribute__") {
        out.push_str(&rest[..k]);
        let after = &rest[k + "__attribute__".len()..];
        let Some(open) = after.find('(').filter(|o| after[..*o].trim().is_empty()) else {
            out.push_str("__attribute__");
            rest = after;
            continue;
        };
        let mut d = 0usize;
        let mut end = after.len();
        for (i, c) in after.char_indices().skip(open) {
            match c {
                '(' => d += 1,
                ')' => {
                    d -= 1;
                    if d == 0 {
                        end = i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        out.push(' ');
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn c_header(h: &str) -> Option<CFunc> {
    let h = strip_attributes(h);
    let h = h.trim();
    if h.contains('=') || !h.ends_with(')') {
        return None;
    }
    let close = h.len() - 1;
    let mut d = 0usize;
    let mut open = None;
    for (k, c) in h.char_indices().rev() {
        match c {
            ')' => d += 1,
            '(' => {
                d -= 1;
                if d == 0 {
                    open = Some(k);
                    break;
                }
            }
            _ => {}
        }
    }
    let open = open?;
    let before = h[..open].trim_end();
    let name_start = before
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |k| k + 1);
    let name = &before[name_start..];
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let ret: Vec<&str> = before[..name_start]
        .split_whitespace()
        .filter(|w| !matches!(*w, "static" | "inline" | "extern" | "__inline__"))
        .collect();
    if ret.is_empty() || ret.iter().any(|w| w.contains('(')) {
        return None;
    }
    let plist = h[open + 1..close].trim();
    let params = if plist.is_empty() || plist == "void" {
        Vec::new()
    } else {
        plist
            .split(',')
            .map(|p| {
                let p = p.trim();
                // Drop the parameter name.
                let cut = p
                    .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .map_or(0, |k| k + 1);
                let ty = p[..cut].trim();
                if ty.is_empty() { p } else { ty }.to_string()
            })
            .collect()
    };
    Some(CFunc {
        name: name.to_string(),
        ret: ret.join(" "),
        params,
        text: String::new(),
        reads_const: None,
    })
}

/// Domain type and inclusive range of a C integer type.
pub fn c_int_type(ty: &str) -> Option<(DomainParamType, i64, i64)> {
    let t: Vec<&str> = ty
        .split_whitespace()
        .filter(|w| !matches!(*w, "const" | "volatile" | "register"))
        .collect();
    let t = t.join(" ");
    use DomainParamType as D;
    Some(match t.as_str() {
        "uint8_t" | "unsigned char" | "_Bool" | "bool" => (D::U8, 0, 255),
        "int8_t" | "signed char" | "char" => (D::I8, -128, 127),
        "uint16_t" | "unsigned short" | "unsigned short int" => (D::U16, 0, 65535),
        "int16_t" | "short" | "short int" | "signed short" => (D::I16, -32768, 32767),
        "uint32_t" | "unsigned" | "unsigned int" => (D::U32, 0, u32::MAX as i64),
        "int32_t" | "int" | "signed" | "signed int" => (D::I32, i32::MIN as i64, i32::MAX as i64),
        "uint64_t" | "unsigned long" | "unsigned long long" | "size_t" | "uintptr_t" => {
            (D::U64, 0, i64::MAX)
        }
        "int64_t" | "long" | "long long" | "long int" | "long long int" | "intptr_t"
        | "ssize_t" | "ptrdiff_t" => (D::I64, i64::MIN, i64::MAX),
        _ => return None,
    })
}

/// Input domain for every parameter, or `None` when a type is unsupported.
pub fn input_domain(f: &CFunc) -> Option<Vec<InputParamDomain>> {
    c_int_type(&f.ret)?;
    f.params
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let (ty, lo, hi) = c_int_type(p)?;
            let mut bv: Vec<i64> = [lo, -1, 0, 1, 2, 255, 65535, hi]
                .into_iter()
                .filter(|v| (lo..=hi).contains(v))
                .collect();
            bv.dedup();
            Some(InputParamDomain {
                param_index: u8::try_from(i).ok()?,
                param_type: ty,
                min_val: lo,
                max_val: hi,
                allow_null: false,
                boundary_values: bv,
            })
        })
        .collect()
}

/// Mutate every `return E;` into `return (E) ^ 1;`: the result differs on every path.
pub fn mutate_returns(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let mut out = String::new();
    let mut last = 0usize;
    let mut i = 0usize;
    let mut n = 0usize;
    while let Some(k) = text[i..].find("return") {
        let at = i + k;
        let before_ok = at == 0 || !(b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'_');
        let after = at + "return".len();
        let after_ok = b
            .get(after)
            .is_some_and(|c| !(c.is_ascii_alphanumeric() || *c == b'_'));
        if !(before_ok && after_ok) {
            i = after;
            continue;
        }
        let mut d = 0i32;
        let mut j = after;
        while j < b.len() {
            match b[j] {
                b'(' | b'[' | b'{' => d += 1,
                b')' | b']' | b'}' => d -= 1,
                b';' if d == 0 => break,
                _ => {}
            }
            j += 1;
        }
        let expr = text.get(after..j)?.trim();
        if expr.is_empty() {
            return None;
        }
        out.push_str(&text[last..after]);
        let _ = write!(out, " ({expr}) ^ 1");
        last = j;
        i = j;
        n += 1;
    }
    out.push_str(&text[last..]);
    (n > 0).then_some(out)
}

// ---------------------------------------------------------------------------
// Command
// ---------------------------------------------------------------------------

struct Opts {
    manifest: PathBuf,
    corpus_dir: Option<PathBuf>,
    w_native: Option<PathBuf>,
    w_kuna: Option<PathBuf>,
    kuna_bin: Option<PathBuf>,
    w_ghidra: Option<PathBuf>,
    ghidra_headless: Option<PathBuf>,
    ghidra_scripts: Option<PathBuf>,
    w_verify: Option<PathBuf>,
    sleigh: Option<PathBuf>,
    clang: PathBuf,
    verify_src: Option<PathBuf>,
    t2_samples: usize,
    out: Option<PathBuf>,
    keep: bool,
    verbose: bool,
}

pub fn cmd_corpus(args: &mut lexopt::Parser) -> Result<i32> {
    use lexopt::prelude::*;
    let root = repo_root();
    let mut o = Opts {
        manifest: root.join("tests/corpus/manifest.toml"),
        corpus_dir: None,
        w_native: None,
        w_kuna: None,
        kuna_bin: None,
        w_ghidra: None,
        ghidra_headless: None,
        ghidra_scripts: None,
        w_verify: None,
        sleigh: None,
        clang: which("clang").unwrap_or_else(|| PathBuf::from("/usr/bin/clang")),
        verify_src: None,
        t2_samples: 40,
        out: None,
        keep: false,
        verbose: false,
    };
    let v = |p: &mut lexopt::Parser| -> Result<PathBuf> {
        Ok(p.value().map_err(|e| err(e.to_string()))?.into())
    };
    while let Some(a) = args.next().map_err(|e| err(e.to_string()))? {
        match a {
            Long("manifest") => o.manifest = v(args)?,
            Long("corpus-dir") => o.corpus_dir = Some(v(args)?),
            Long("w-native") => o.w_native = Some(v(args)?),
            Long("w-kuna") => o.w_kuna = Some(v(args)?),
            Long("kuna-bin") => o.kuna_bin = Some(v(args)?),
            Long("w-ghidra") => o.w_ghidra = Some(v(args)?),
            Long("ghidra-headless") => o.ghidra_headless = Some(v(args)?),
            Long("ghidra-scripts") => o.ghidra_scripts = Some(v(args)?),
            Long("w-verify") => o.w_verify = Some(v(args)?),
            Long("sleigh-dir") => o.sleigh = Some(v(args)?),
            Long("clang") => o.clang = v(args)?,
            Long("verify-src") => o.verify_src = Some(v(args)?),
            Long("t2-samples") => {
                o.t2_samples = v(args)?
                    .to_string_lossy()
                    .parse()
                    .map_err(|_| err("--t2-samples needs a number"))?;
            }
            Long("out") => o.out = Some(v(args)?),
            Long("keep") => o.keep = true,
            Long("verbose") | Short('v') => o.verbose = true,
            Long("help") | Short('h') => {
                print!("{USAGE}");
                return Ok(0);
            }
            other => return Err(err(format!("{}\n\n{USAGE}", other.unexpected()))),
        }
    }
    run(o)
}

/// Shared state of one run.
struct Ctx {
    o: Opts,
    m: Manifest,
    bin_dir: PathBuf,
    w_native: PathBuf,
    tmp: TempDir,
    native: BTreeMap<String, NativeOut>,
    notes: Vec<String>,
}

impl Ctx {
    fn path(&self, id: &str) -> PathBuf {
        self.bin_dir.join(id)
    }

    fn present(&self, t: &Target) -> bool {
        self.path(&t.id).is_file()
    }

    fn native(&mut self, id: &str) -> Result<&NativeOut> {
        if !self.native.contains_key(id) {
            let p = self.path(id);
            let out = native(&self.w_native, &p)?;
            if self.o.verbose {
                println!(
                    "  w-native {id}: {} slices, {} fns, {:.1} ms{}",
                    out.slices.len(),
                    out.facts.iter().map(|f| f.facts.fns.len()).sum::<usize>(),
                    out.analyze_ms.iter().sum::<f64>(),
                    if out.errors.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", out.errors.join("; "))
                    }
                );
            }
            self.native.insert(id.to_string(), out);
        }
        Ok(&self.native[id])
    }
}

fn run(o: Opts) -> Result<i32> {
    let text = fs::read_to_string(&o.manifest)
        .map_err(|e| err(format!("{}: {e}", o.manifest.display())))?;
    let m = parse_manifest(&text)?;
    let root = repo_root();
    // `[corpus] dir` is `.../bin`; --corpus-dir names its parent.
    let corpus_dir = o.corpus_dir.clone().unwrap_or_else(|| {
        let d = root.join(m.dir.as_deref().unwrap_or("tests/corpus/bin"));
        d.parent().map(Path::to_path_buf).unwrap_or(d)
    });
    let bin_dir = corpus_dir.join("bin");
    let w_native = discover_bin(o.w_native.as_deref(), "LYSE_W_NATIVE", "w-native")
        .ok_or_else(|| err("w-native not found (pass --w-native or set LYSE_W_NATIVE)"))?;
    let mut tmp = TempDir::new("corpus")?;
    if o.keep {
        tmp.keep();
    }
    let present = m
        .targets
        .iter()
        .filter(|t| bin_dir.join(&t.id).is_file())
        .count();
    println!(
        "corpus: {} ({} targets, schema {}), fixtures {} ({present} present)",
        o.manifest.display(),
        m.targets.len(),
        m.schema_version,
        bin_dir.display()
    );
    println!("  w-native  {}", w_native.display());
    if w_native.components().any(|c| c.as_os_str() == "debug") {
        println!("  note: w-native is a debug build; t0-timing measures it as built");
    }
    let mut cx = Ctx {
        o,
        m,
        bin_dir,
        w_native,
        tmp,
        native: BTreeMap::new(),
        notes: Vec::new(),
    };
    let mut gates = vec![gate_manifest(&cx)?];
    gates.push(gate_slice_split(&mut cx)?);
    gates.extend(gates_capability(&mut cx)?);
    gates.extend(gates_recall(&mut cx)?);
    gates.push(gate_t0(&mut cx)?);
    gates.extend(gates_t2(&mut cx)?);
    gates.push(gate_t3(&mut cx)?);
    gates.extend(gates_verify(&mut cx)?);

    // ---- report -----------------------------------------------------------
    let ran: Vec<&GateResult> = gates.iter().filter(|g| g.status != Status::Skip).collect();
    let pass = !ran.is_empty() && ran.iter().all(|g| g.status == Status::Pass);
    let w = gates.iter().map(|g| g.name.len()).max().unwrap_or(4).max(4);
    println!("  {:<w$}  {:<6}  RESULT", "GATE", "STATUS");
    for g in &gates {
        println!("  {:<w$}  {:<6}  {}", g.name, g.status.as_str(), g.summary);
        let show = g.status == Status::Fail || cx.o.verbose;
        for d in g.details.iter().filter(|_| show) {
            println!("  {:<w$}          {d}", "");
        }
    }
    for n in &cx.notes {
        println!("  note: {n}");
    }
    if let Some(out) = &cx.o.out {
        let head = [
            ("manifest", cx.o.manifest.display().to_string()),
            ("corpus_bin", cx.bin_dir.display().to_string()),
            ("w_native", cx.w_native.display().to_string()),
        ];
        fs::write(out, report_json(&head, &gates, &cx.notes, pass))?;
        println!("  report: {}", out.display());
    }
    let failed = ran.iter().filter(|g| g.status == Status::Fail).count();
    println!(
        "corpus: {}  {} gates ran ({failed} failed), {} skipped",
        if pass { "PASS" } else { "FAIL" },
        ran.len(),
        gates.len() - ran.len()
    );
    if ran.is_empty() {
        println!("  no gate ran: build the corpus (`nix build .#corpus`) and pass --corpus-dir");
    }
    Ok(if pass { 0 } else { 1 })
}

fn gate_manifest(cx: &Ctx) -> Result<GateResult> {
    let mut g = GateResult::new("manifest");
    let (mut checked, mut unpinned, mut missing, mut bad) = (0usize, 0usize, 0usize, 0usize);
    for t in &cx.m.targets {
        let p = cx.path(&t.id);
        if !p.is_file() {
            if t.status == "pinned" {
                missing += 1;
            }
            continue;
        }
        if t.status != "pinned" {
            unpinned += 1;
            g.details.push(format!(
                "{}: present but {} (hash not checked)",
                t.id, t.status
            ));
            continue;
        }
        let bytes = fs::read(&p)?;
        checked += 1;
        let sha = Sha256::digest(&bytes).to_hex();
        let mut why = Vec::new();
        if !sha.eq_ignore_ascii_case(&t.sha256) {
            why.push(format!("sha256 {sha}"));
        }
        if bytes.len() as u64 != t.size {
            why.push(format!("size {}", bytes.len()));
        }
        if !why.is_empty() {
            bad += 1;
            g.fail(format!(
                "{}: {}; manifest sha256 {} size {}",
                t.id,
                why.join(", "),
                t.sha256,
                t.size
            ));
        }
    }
    g.metric("checked", checked as f64);
    g.metric("unpinned_present", unpinned as f64);
    g.metric("pinned_missing", missing as f64);
    if checked == 0 {
        let mut s = GateResult::skip(
            "manifest",
            format!(
                "no pinned fixture present ({unpinned} unpinned present, {missing} pinned missing)"
            ),
        );
        s.details = g.details;
        return Ok(s);
    }
    g.summary = format!(
        "{}/{checked} pinned fixtures match sha256 and size ({unpinned} unpinned present, {missing} pinned missing)",
        checked - bad
    );
    Ok(g)
}

fn gate_slice_split(cx: &mut Ctx) -> Result<GateResult> {
    let Some(t) =
        cx.m.targets
            .iter()
            .find(|t| t.has("slice-split") && cx.present(t))
            .cloned()
    else {
        return Ok(GateResult::skip(
            "slice-split",
            "no slice-split fixture present",
        ));
    };
    let mut g = GateResult::new("slice-split");
    let first = cx.native(&t.id)?.clone();
    let second = native(&cx.w_native, &cx.path(&t.id))?;
    for e in &first.errors {
        g.fail(e.clone());
    }
    let ids: Vec<SliceId> = first.slices.iter().map(|s| s.slice_id).collect();
    let ids2: Vec<SliceId> = second.slices.iter().map(|s| s.slice_id).collect();
    let cpus: BTreeSet<u32> = ids
        .iter()
        .filter_map(|s| match s {
            SliceId::MachO { cputype, .. } => Some(*cputype),
            SliceId::Thin => None,
        })
        .collect();
    if ids.len() != 2 || cpus != BTreeSet::from([CPU_TYPE_X86_64, CPU_TYPE_ARM64]) {
        g.fail(format!(
            "slices {:?}: exactly x86_64 and arm64 expected",
            ids.iter().map(ToString::to_string).collect::<Vec<_>>()
        ));
    }
    if ids != ids2 {
        g.fail("slice IDs differ between two scans");
    }
    let shas: Vec<SliceSha256> = first.facts.iter().map(|f| f.slice_sha256).collect();
    let shas2: Vec<SliceSha256> = second.facts.iter().map(|f| f.slice_sha256).collect();
    if shas != shas2 {
        g.fail("slice SHA-256 values differ between two scans");
    }
    if first.facts.len() != ids.len() {
        g.fail(format!(
            "{} of {} slices analyzed",
            first.facts.len(),
            ids.len()
        ));
    }
    for f in &first.facts {
        if f.facts.fns.is_empty() {
            g.fail(format!("slice {} has no functions", f.slice_id));
        }
    }
    // Each slice is byte-identical to its thin twin when that is built.
    for twin in &t.slices {
        let p = cx.path(twin);
        if let Ok(b) = fs::read(&p) {
            let s = SliceSha256::digest(&b);
            g.details.push(format!(
                "twin {twin}: {}",
                if shas.contains(&s) {
                    "matches a slice"
                } else {
                    "differs from every slice"
                }
            ));
        }
    }
    g.summary = format!(
        "{} slices [{}], stable across two scans",
        ids.len(),
        ids.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(g)
}

const MATRIX_ROWS: [&str; 6] = [
    "elf-x86_64",
    "elf-aarch64",
    "macho-x86_64",
    "macho-arm64",
    "macho-arm64e",
    "pe-x86_64",
];

fn gates_capability(cx: &mut Ctx) -> Result<Vec<GateResult>> {
    let mut out = Vec::new();
    for row in MATRIX_ROWS {
        let name = format!("cap:{row}:index+disasm");
        let targets: Vec<Target> =
            cx.m.targets
                .iter()
                .filter(|t| t.matrix_key == row && cx.present(t))
                .filter(|t| t.has("index") || t.has("disasm") || t.variant == "stripped")
                .cloned()
                .collect();
        if targets.is_empty() {
            out.push(GateResult::skip(name, "no fixture of this row present"));
            continue;
        }
        let mut g = GateResult::new(name);
        let (mut fns, mut streams) = (0usize, 0usize);
        for t in &targets {
            let o = cx.native(&t.id)?.clone();
            let n_fns: usize = o.facts.iter().map(|f| f.facts.fns.len()).sum();
            let n_st: usize = o.facts.iter().map(|f| f.facts.asm_streams.len()).sum();
            let n_imp: usize = o.facts.iter().map(|f| f.facts.imps.len()).sum();
            fns += n_fns;
            streams += n_st;
            let bytes = fs::read(cx.path(&t.id))?;
            let probs = check_capability(t, &o, &bytes);
            let fixups = macho_chained_imports(&bytes)
                .map(|n| format!(" (chained-fixup imports {n})"))
                .unwrap_or_default();
            g.details.push(format!(
                "{}: {n_fns} fns, {n_st} asm streams, {n_imp} imports{fixups}{}",
                t.id,
                if probs.is_empty() {
                    ""
                } else {
                    " (problems below)"
                }
            ));
            for p in probs {
                g.fail(format!("{}: {p}", t.id));
            }
        }
        g.metric("targets", targets.len() as f64);
        g.metric("functions", fns as f64);
        g.metric("asm_streams", streams as f64);
        g.summary = format!(
            "{} targets, {fns} functions, {streams} closed asm streams",
            targets.len()
        );
        out.push(g);
    }
    Ok(out)
}

fn gates_recall(cx: &mut Ctx) -> Result<Vec<GateResult>> {
    let pairs: Vec<(Target, Target)> =
        cx.m.targets
            .iter()
            .filter(|t| t.variant == "stripped")
            .filter_map(|s| {
                let d = cx.m.target(s.debug_of.as_deref()?)?;
                Some((s.clone(), d.clone()))
            })
            .collect();
    let mut by_isa: BTreeMap<String, Vec<(String, Recall)>> = BTreeMap::new();
    let mut absent: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (s, d) in &pairs {
        if !cx.present(s) || !cx.present(d) {
            absent.entry(s.isa.clone()).or_default().push(s.id.clone());
            continue;
        }
        let (truth, tool) = match dwarf_truth(&cx.path(&d.id)) {
            Ok(x) => x,
            Err(e) => {
                by_isa.entry(s.isa.clone()).or_default();
                cx.notes.push(e.to_string());
                continue;
            }
        };
        let o = cx.native(&s.id)?.clone();
        let Some(sf) = o.facts.first() else {
            cx.notes
                .push(format!("w-native gave no facts for {}", s.id));
            by_isa.entry(s.isa.clone()).or_default();
            continue;
        };
        let truth = truth_in_code(&truth, &sf.facts);
        let rec: BTreeSet<u64> = sf.facts.fns.iter().map(|f| f.entry_va).collect();
        let r = Recall::compute(&truth, &rec);
        by_isa
            .entry(s.isa.clone())
            .or_default()
            .push((format!("{} vs {} [{tool}]", s.id, d.id), r));
    }
    let mut out: Vec<GateResult> = by_isa
        .iter()
        .map(|(isa, rows)| recall_gate(isa, rows))
        .collect();
    for (isa, ids) in absent {
        if !by_isa.contains_key(&isa) {
            out.push(GateResult::skip(
                format!("boundary-recall:{isa}"),
                format!("pair not present: {}", ids.join(", ")),
            ));
        }
    }
    if out.is_empty() {
        out.push(GateResult::skip(
            "boundary-recall",
            "no stripped/debug pair in the manifest",
        ));
    }
    Ok(out)
}

fn gate_t0(cx: &mut Ctx) -> Result<GateResult> {
    let ids: Vec<String> =
        cx.m.targets
            .iter()
            .filter(|t| t.has("t0-timing") && cx.present(t))
            .map(|t| t.id.clone())
            .collect();
    if ids.is_empty() {
        return Ok(GateResult::skip(
            "t0-timing",
            "no t0-timing fixture present",
        ));
    }
    let mut rows = Vec::new();
    for id in ids {
        let mut runs = cx.native(&id)?.analyze_ms.clone();
        for _ in 0..2 {
            let o = native(&cx.w_native, &cx.path(&id))?;
            runs.extend(o.analyze_ms);
        }
        rows.push((id, runs));
    }
    Ok(t0_gate(&rows))
}

fn gates_t2(cx: &mut Ctx) -> Result<Vec<GateResult>> {
    if let Some(ref p) = cx.o.w_kuna
        && !p.is_file()
    {
        let mut g = GateResult::new("decomp-fast");
        g.fail(format!("--w-kuna path does not exist: {}", p.display()));
        return Ok(vec![g]);
    }
    let Some(w_kuna) = discover_bin(cx.o.w_kuna.as_deref(), "LYSE_W_KUNA", "w-kuna")
        .filter(|_| cx.o.w_kuna.is_some() || std::env::var_os("LYSE_W_KUNA").is_some())
    else {
        return Ok(vec![GateResult::skip("decomp-fast", "--w-kuna not given")]);
    };
    if let Some(ref p) = cx.o.kuna_bin
        && !p.is_file()
    {
        let mut g = GateResult::new("decomp-fast");
        g.fail(format!("--kuna-bin path does not exist: {}", p.display()));
        return Ok(vec![g]);
    }
    let kuna =
        cx.o.kuna_bin
            .clone()
            .or_else(|| std::env::var_os("LYSE_KUNA").map(PathBuf::from))
            .or_else(|| Some(PathBuf::from("/usr/bin/kuna")).filter(|p| p.is_file()))
            .or_else(|| which("kuna"));
    let Some(kuna) = kuna.filter(|p| p.is_file()) else {
        return Ok(vec![GateResult::skip(
            "decomp-fast",
            "kuna CLI not found (pass --kuna-bin)",
        )]);
    };
    let mut by_key: BTreeMap<String, Vec<Target>> = BTreeMap::new();
    for t in &cx.m.targets {
        if t.has("decomp-fast") && cx.present(t) {
            by_key
                .entry(t.matrix_key.clone())
                .or_default()
                .push(t.clone());
        }
    }
    if by_key.is_empty() {
        return Ok(vec![GateResult::skip(
            "decomp-fast",
            "no decomp-fast fixture present",
        )]);
    }

    let mut out = Vec::with_capacity(by_key.len());
    for (matrix_key, targets) in by_key {
        let gate_name = format!("decomp-fast:{matrix_key}");
        let mut lat = Vec::new();
        let mut bad = 0usize;
        let mut requested = 0usize;
        let mut prepare_total_ms = 0.0f64;
        let mut prepare_seen = false;
        let mut g_details = Vec::new();
        let mut target_ids = Vec::new();

        for t in targets {
            target_ids.push(t.id.clone());
            let o = cx.native(&t.id)?.clone();
            let Some(sf) = o.facts.first() else {
                bad += 1;
                requested += 1;
                g_details.push(format!("{}: w-native gave no facts", t.id));
                continue;
            };
            let frame = cx.tmp.path().join(format!("{}.facts", t.id));
            fs::write(
                &frame,
                WorkerResponse::T0T1Result(Box::new(sf.facts.clone()))
                    .encode_frame()
                    .map_err(|e| err(e.to_string()))?,
            )?;
            let vas = sample_functions(&sf.facts.fns, cx.o.t2_samples);
            requested += vas.len();
            let mut session = Session::spawn(
                Command::new(&w_kuna)
                    .arg("--kuna-bin")
                    .arg(&kuna)
                    .args(["--pool-size", "2", "--timeout-ms", "30000"])
                    .arg("--sample")
                    .arg(cx.path(&t.id))
                    .arg("--facts")
                    .arg(&frame),
            )?;
            // One untimed warm-up request fills the pool / store and is reported as t2_prepare_ms.
            if let Some(&va) = vas.first() {
                let prep_start = Instant::now();
                let _ = session.call(
                    &WorkerRequest::DecompileT2 {
                        slice_sha256: sf.slice_sha256,
                        entry_va: va,
                    },
                    Duration::from_secs(60),
                );
                prepare_total_ms += prep_start.elapsed().as_secs_f64() * 1000.0;
                prepare_seen = true;
            }
            let mut target_lat = Vec::new();
            let mut target_bad = 0usize;
            for &va in &vas {
                let req = WorkerRequest::DecompileT2 {
                    slice_sha256: sf.slice_sha256,
                    entry_va: va,
                };
                match session.call(&req, Duration::from_secs(60)) {
                    Ok((
                        WorkerResponse::DecompileResult {
                            entry_va, tokens, ..
                        },
                        d,
                    )) if entry_va == va => match tokens_closed(&tokens) {
                        Ok(()) => {
                            let ms = d.as_secs_f64() * 1000.0;
                            target_lat.push(ms);
                            lat.push(ms);
                        }
                        Err(e) => {
                            bad += 1;
                            target_bad += 1;
                            g_details.push(format!("{} 0x{va:x}: {e}", t.id));
                        }
                    },
                    Ok((WorkerResponse::Error(e), _)) => {
                        bad += 1;
                        target_bad += 1;
                        g_details.push(format!("{} 0x{va:x}: worker error {e}", t.id));
                    }
                    Ok((other, _)) => {
                        bad += 1;
                        target_bad += 1;
                        g_details.push(format!(
                            "{} 0x{va:x}: unexpected response {:?}",
                            t.id,
                            kind_of(&other)
                        ));
                    }
                    Err(e) => {
                        bad += 1;
                        target_bad += 1;
                        g_details.push(format!("{} 0x{va:x}: {e}", t.id));
                        break;
                    }
                }
            }
            session.finish();
            target_lat.sort_by(f64::total_cmp);
            let tp50 = percentile(&target_lat, 0.50);
            g_details.push(format!(
                "{}: p50 {:.1} ms over {}/{} functions ({target_bad} errors)",
                t.id,
                tp50,
                target_lat.len(),
                vas.len()
            ));
        }

        let mut g = t2_gate_for(
            gate_name,
            &lat,
            bad,
            requested,
            prepare_seen.then_some(prepare_total_ms),
        );
        g.summary = format!("{} on {}", g.summary, target_ids.join(", "));
        g.details.extend(g_details.into_iter().take(24));
        out.push(g);
    }
    Ok(out)
}

fn kind_of(r: &WorkerResponse) -> &'static str {
    match r {
        WorkerResponse::SliceTable { .. } => "SliceTable",
        WorkerResponse::T0T1Result(_) => "T0T1Result",
        WorkerResponse::DecompileResult { .. } => "DecompileResult",
        WorkerResponse::MechCheckResult(_) => "MechCheckResult",
        WorkerResponse::TypedVerdict(_) => "TypedVerdict",
        WorkerResponse::Error(_) => "Error",
        WorkerResponse::ZipContainerDetected => "ZipContainerDetected",
        WorkerResponse::MobileContainerResult(_) => "MobileContainerResult",
        WorkerResponse::SliceChunk { .. } => "SliceChunk",
        WorkerResponse::DecompileBatchResult { .. } => "DecompileBatchResult",
        WorkerResponse::SolveTransform(_) => "SolveTransform",
        WorkerResponse::EvalFn(_) => "EvalFn",
    }
}

/// Up to `n` application functions spread evenly over the address range.
pub fn sample_functions(fns: &[FnRecord], n: usize) -> Vec<u64> {
    let mut app: Vec<u64> = fns
        .iter()
        .filter(|f| !f.is_lib && f.size >= 8)
        .map(|f| f.entry_va)
        .collect();
    app.sort_unstable();
    if app.len() <= n {
        return app;
    }
    (0..n).map(|k| app[k * app.len() / n]).collect()
}

fn gate_t3(cx: &mut Ctx) -> Result<GateResult> {
    let Some(w_ghidra) = cx.o.w_ghidra.clone() else {
        return Ok(GateResult::skip("decomp-deep", "--w-ghidra not given"));
    };
    let headless =
        cx.o.ghidra_headless
            .clone()
            .or_else(|| std::env::var_os("GHIDRA_HEADLESS").map(PathBuf::from))
            .or_else(|| which("analyzeHeadless"));
    let Some(headless) = headless.filter(|p| p.is_file()) else {
        return Ok(GateResult::skip(
            "decomp-deep",
            "analyzeHeadless not found (pass --ghidra-headless)",
        ));
    };
    let scripts =
        cx.o.ghidra_scripts
            .clone()
            .unwrap_or_else(|| repo_root().join("guest/crates/w-ghidra/java"));
    let Some(t) =
        cx.m.targets
            .iter()
            .filter(|t| {
                cx.present(t) && t.program == "tiny" && expected_format(&t.matrix_key).is_some()
            })
            .min_by_key(|t| !t.id.starts_with("elf-"))
            .cloned()
    else {
        return Ok(GateResult::skip("decomp-deep", "no tiny fixture present"));
    };
    let o = cx.native(&t.id)?.clone();
    let mut g = GateResult::new("decomp-deep");
    let Some(sf) = o.facts.first() else {
        g.fail(format!("w-native gave no facts for {}", t.id));
        return Ok(g);
    };
    let vas = sample_functions(&sf.facts.fns, 3);
    let scratch = cx.tmp.path().join("ghidra-scratch");
    fs::create_dir_all(&scratch)?;
    let run = crate::workers::run_w_ghidra(
        &w_ghidra,
        &headless,
        &scripts,
        &scratch,
        &cx.path(&t.id),
        sf.slice_sha256,
        &vas,
    )?;
    let mut ok = 0usize;
    for r in &run.responses {
        match r {
            WorkerResponse::DecompileResult {
                entry_va, tokens, ..
            } => match tokens_closed(tokens) {
                Ok(()) => ok += 1,
                Err(e) => g.fail(format!("0x{entry_va:x}: {e}")),
            },
            WorkerResponse::Error(e) => g.details.push(format!("worker error {e}")),
            other => g.fail(format!("unexpected response {}", kind_of(other))),
        }
    }
    if ok == 0 {
        g.fail(format!(
            "no closed T3 output for {} functions (exit {})",
            vas.len(),
            run.captured.code()
        ));
    }
    g.metric("ok", ok as f64);
    g.summary = format!(
        "{ok}/{} functions with closed T3 tokens on {}",
        vas.len(),
        t.id
    );
    Ok(g)
}

// ---------------------------------------------------------------------------
// Step 6: mech-check, check-bytes, check-equiv
// ---------------------------------------------------------------------------

/// Entry-byte `const` claims (true and one-byte mutated) for up to `n` functions.
fn const_claims(sf: &SliceFacts, n: usize) -> Vec<(u64, ConstClaimValue, ConstClaimValue)> {
    let mut out = Vec::new();
    for va in sample_functions(&sf.facts.fns, n) {
        let size = sf
            .facts
            .fns
            .iter()
            .find(|f| f.entry_va == va)
            .map_or(0, |f| f.size);
        let len = size.min(16) as usize;
        let Some(bytes) = read_va(&sf.bytes, &sf.facts, va, len) else {
            continue;
        };
        let mut bad = bytes.clone();
        if let Some(b) = bad.last_mut() {
            *b ^= 0x5a;
        }
        let mk = |b: Vec<u8>| ConstClaimValue {
            va,
            len: len as u32,
            bytes: b,
        };
        out.push((va, mk(bytes), mk(bad)));
    }
    out
}

struct VerifyEnv {
    w_verify: PathBuf,
    sleigh: PathBuf,
    clang: PathBuf,
}

impl VerifyEnv {
    fn check(
        &self,
        scratch: &Path,
        sample: &Path,
        sf: &SliceFacts,
        va: u64,
        mode: CheckMode,
        claim: ClaimValue,
    ) -> Result<Verdict> {
        let hash = sf
            .facts
            .fns
            .iter()
            .find(|f| f.entry_va == va)
            .map(|f| f.fn_content_hash)
            .ok_or_else(|| err(format!("no function at 0x{va:x}")))?;
        let bytes = fs::read(sample)?;
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&random_bytes(32)?);
        let seed = Sha256::digest(format!("lyse-bench-corpus-v1/0x{va:x}").as_bytes()).0;
        let req = WorkerRequest::VerifyCheck {
            nonce,
            seed,
            fn_id: FnId {
                binary_sha256: BinarySha256::digest(&bytes),
                slice_id: SliceId::Thin,
                entry_va: va,
            },
            expected_fn_hash: hash,
            mode,
            claim_value: claim,
            min_block_coverage_bps: 9000,
            max_cases: 1024,
        };
        fs::create_dir_all(scratch)?;
        let frame = req.encode_frame().map_err(|e| err(e.to_string()))?;
        let out: Captured = run_capture(
            Command::new(&self.w_verify)
                .arg("--sample")
                .arg(sample)
                .arg("--sleigh-dir")
                .arg(&self.sleigh)
                .arg("--clang")
                .arg(&self.clang)
                .arg("--scratch")
                .arg(scratch),
            Some(&frame),
            Duration::from_secs(300),
        )?;
        let (resp, _) = decode_responses(&out.stdout);
        match resp.first() {
            Some(WorkerResponse::TypedVerdict(v)) if v.nonce == nonce => Ok(v.verdict),
            Some(WorkerResponse::TypedVerdict(_)) => Err(err("w-verify echoed a wrong nonce")),
            Some(WorkerResponse::Error(e)) => Err(err(format!("w-verify error {e}"))),
            _ => Err(err(format!(
                "w-verify gave no verdict (exit {})",
                out.code()
            ))),
        }
    }
}

/// `verify-sources.json` (`{"functions": {"<name>": {"signature", "source"}}}`).
pub fn parse_verify_sources(text: &str) -> Option<Vec<CFunc>> {
    let doc = parse_json(text)?;
    let Json::Obj(funcs) = doc.get("functions")? else {
        return None;
    };
    let mut out = Vec::new();
    for (name, f) in funcs {
        let (Some(sig), Some(src)) = (
            f.get("signature").and_then(Json::as_str),
            f.get("source").and_then(Json::as_str),
        ) else {
            continue;
        };
        if let Some(h) = c_header(sig).filter(|h| &h.name == name) {
            out.push(CFunc {
                text: src.to_string(),
                reads_const: f
                    .get("reads_const")
                    .and_then(Json::as_str)
                    .map(str::to_string),
                ..h
            });
        }
    }
    Some(out)
}

/// Ground-truth sources of the verify program and where they came from:
/// `<corpus-dir>/verify-sources.json`, then `--verify-src` (a JSON file or a
/// directory), the manifest `[[program]]` source, and `<corpus-dir>/src/verify`.
/// In a directory, `sources.json` wins over parsing `*.c`.
fn verify_sources(cx: &Ctx) -> Option<(Vec<CFunc>, PathBuf)> {
    let corpus = cx.bin_dir.parent().unwrap_or(&cx.bin_dir).to_path_buf();
    let mut cands = vec![corpus.join("verify-sources.json")];
    if let Some(p) = &cx.o.verify_src {
        cands.push(p.clone());
    }
    if let Some(s) = cx.m.programs.get("verify")
        && !s.contains("://")
    {
        cands.push(repo_root().join(s));
    }
    cands.push(corpus.join("src/verify"));
    for c in cands {
        let json = if c.is_dir() {
            c.join("sources.json")
        } else {
            c.clone()
        };
        if let Some(f) = fs::read_to_string(&json)
            .ok()
            .and_then(|t| parse_verify_sources(&t))
            .filter(|f| !f.is_empty())
        {
            return Some((f, json));
        }
        if c.is_dir() {
            let f = load_c_functions(&c);
            if !f.is_empty() {
                return Some((f, c));
            }
        }
    }
    None
}

fn load_c_functions(dir: &Path) -> Vec<CFunc> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "c"))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
        .iter()
        .filter_map(|f| fs::read_to_string(f).ok())
        .flat_map(|s| extract_c_functions(&s))
        .collect()
}

/// Replace `extern const <ty> <sym>[<N>];` with a `static const` initializer populated
/// directly from the target binary's `.rodata` bytes at `sym`'s virtual address so
/// `w-verify` compiles a self-contained candidate object without unresolved externals.
fn inline_const_table(src: &str, sym: &str, bin: &[u8], sf: &SliceFacts) -> String {
    let Some(va) = crate::eval::elf_symbol(bin, sym) else {
        return src.to_string();
    };
    let mut out = String::with_capacity(src.len() + 512);
    let mut replaced = false;
    for line in src.lines() {
        let trimmed = line.trim();
        if !replaced
            && let Some(rest) = trimmed.strip_prefix("extern const ")
            && let Some(semi) = rest.strip_suffix(';')
            && let Some((head, tail)) = semi.split_once('[')
            && let Some(count_str) = tail.strip_suffix(']')
            && let Ok(count) = count_str.trim().parse::<usize>()
            && let Some((ty_part, name_part)) = head.trim().rsplit_once(char::is_whitespace)
            && name_part.trim() == sym
        {
            let ty = ty_part.trim();
            let elem_size = match ty {
                "uint64_t" | "int64_t" => Some(8usize),
                "uint32_t" | "int32_t" => Some(4usize),
                "uint16_t" | "int16_t" => Some(2usize),
                "uint8_t" | "int8_t" => Some(1usize),
                _ => None,
            };
            if let Some(sz) = elem_size
                && let Some(total) = count.checked_mul(sz)
                && let Some(raw) = read_va(&sf.bytes, &sf.facts, va, total)
            {
                let vals: Vec<String> = raw
                    .chunks_exact(sz)
                    .map(|c| {
                        let mut buf = [0u8; 8];
                        buf[..sz].copy_from_slice(c);
                        let v = u64::from_le_bytes(buf);
                        if sz == 8 {
                            format!("0x{v:016x}ULL")
                        } else {
                            format!("0x{v:x}U")
                        }
                    })
                    .collect();
                let _ = writeln!(
                    out,
                    "static const {ty} {sym}[{count}] = {{ {} }};",
                    vals.join(", ")
                );
                replaced = true;
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn verdict_word(v: &Verdict) -> &'static str {
    match v {
        Verdict::Pass => "Verified",
        Verdict::Fail => "Refuted",
        Verdict::Inconclusive(_) => "Inconclusive",
        Verdict::Unsupported => "Unsupported",
    }
}

fn gates_verify(cx: &mut Ctx) -> Result<Vec<GateResult>> {
    let targets: Vec<Target> =
        cx.m.targets
            .iter()
            .filter(|t| t.has("mech-check") || t.has("check-bytes") || t.has("check-equiv"))
            .filter(|t| cx.present(t))
            .cloned()
            .collect();
    if targets.is_empty() {
        return Ok(["mech-check", "check-bytes", "check-equiv"]
            .iter()
            .map(|n| GateResult::skip(*n, "no verify fixture present"))
            .collect());
    }
    // ---- mech-check (w-native) ----------------------------------------------
    let mut mech = GateResult::new("mech-check");
    let mut mech_n = 0usize;
    for t in &targets {
        let o = cx.native(&t.id)?.clone();
        let Some(sf) = o.facts.first() else {
            mech.fail(format!("{}: w-native gave no facts", t.id));
            continue;
        };
        let claims = const_claims(sf, 8);
        let mut reqs = Vec::new();
        for (va, good, bad) in &claims {
            for c in [good, bad] {
                reqs.push(WorkerRequest::MechCheck {
                    slice_sha256: sf.slice_sha256,
                    entry_va: *va,
                    claim_kind: ClaimKind::Const,
                    value: ClaimValue::Const(c.clone()),
                });
            }
        }
        let mut stdin = Vec::new();
        for r in &reqs {
            stdin.extend(r.encode_frame().map_err(|e| err(e.to_string()))?);
        }
        let cap = run_capture(
            Command::new(&cx.w_native)
                .arg("--sample")
                .arg(cx.path(&t.id)),
            Some(&stdin),
            Duration::from_secs(300),
        )?;
        let (resp, derr) = decode_responses(&cap.stdout);
        if let Some(e) = derr {
            mech.fail(format!("{}: {e}", t.id));
        }
        if resp.len() != reqs.len() {
            mech.fail(format!(
                "{}: {} responses to {} MechCheck requests",
                t.id,
                resp.len(),
                reqs.len()
            ));
        }
        for (k, r) in resp.iter().take(reqs.len()).enumerate() {
            let want = k % 2 == 0;
            let va = claims[k / 2].0;
            match r {
                WorkerResponse::MechCheckResult(m) if m.passed == want => mech_n += 1,
                WorkerResponse::MechCheckResult(m) => mech.fail(format!(
                    "{} 0x{va:x}: {} const claim {} (reason {})",
                    t.id,
                    if want { "true" } else { "mutated" },
                    if m.passed { "passed" } else { "failed" },
                    m.reason_code
                )),
                other => mech.fail(format!("{} 0x{va:x}: {}", t.id, kind_of(other))),
            }
        }
    }
    if mech_n == 0 {
        mech.fail("no MechCheck verdict");
    }
    mech.metric("checks", mech_n as f64);
    mech.summary = format!(
        "{mech_n} const MechCheck verdicts as expected (true pass, mutated fail) on {} targets",
        targets.len()
    );
    let mut out = vec![mech];

    // ---- w-verify --------------------------------------------------------------
    let w_verify = match cx.o.w_verify.clone() {
        Some(p) if !p.is_file() => {
            let msg = format!("--w-verify path does not exist: {}", p.display());
            let mut b = GateResult::new("check-bytes");
            b.fail(msg.clone());
            let mut e = GateResult::new("check-equiv");
            e.fail(msg);
            out.push(b);
            out.push(e);
            return Ok(out);
        }
        Some(p) => p,
        None => {
            out.push(GateResult::skip("check-bytes", "--w-verify not given"));
            out.push(GateResult::skip("check-equiv", "--w-verify not given"));
            return Ok(out);
        }
    };
    let sleigh =
        cx.o.sleigh
            .clone()
            .or_else(|| std::env::var_os("LYSE_SLEIGH_DIR").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("/tmp/lyse-sleigh-specs/Ghidra/Processors"));
    if !sleigh.is_dir() {
        let why = format!("SLEIGH specs not found at {}", sleigh.display());
        out.push(GateResult::skip("check-bytes", why.clone()));
        out.push(GateResult::skip("check-equiv", why));
        return Ok(out);
    }
    let env = VerifyEnv {
        w_verify,
        sleigh,
        clang: cx.o.clang.clone(),
    };
    let funcs = verify_sources(cx).map(|(f, from)| {
        cx.notes.push(format!(
            "check-equiv sources: {} functions from {}",
            f.len(),
            from.display()
        ));
        f
    });
    let mut bytes_g = GateResult::new("check-bytes");
    let mut equiv_g = GateResult::new("check-equiv");
    let (mut nb, mut ne) = (0usize, 0usize);
    for t in &targets {
        let o = cx.native(&t.id)?.clone();
        let Some(sf) = o.facts.first() else { continue };
        let sample = cx.path(&t.id);
        let scratch = cx.tmp.path().join("verify").join(&t.id);
        for (va, good, bad) in const_claims(sf, 4) {
            for (c, want) in [(good, Verdict::Pass), (bad, Verdict::Fail)] {
                match env.check(
                    &scratch,
                    &sample,
                    sf,
                    va,
                    CheckMode::Bytes,
                    ClaimValue::Const(c),
                ) {
                    Ok(v) if v == want => nb += 1,
                    Ok(v) => bytes_g.fail(format!(
                        "{} 0x{va:x}: const {} gave {}, {} expected",
                        t.id,
                        if want == Verdict::Pass {
                            "true"
                        } else {
                            "mutated"
                        },
                        verdict_word(&v),
                        verdict_word(&want)
                    )),
                    Err(e) => bytes_g.fail(format!("{} 0x{va:x}: {e}", t.id)),
                }
            }
        }
        if !t.has("check-equiv") {
            continue;
        }
        let Some(funcs) = &funcs else { continue };
        let bin = fs::read(&sample)?;
        for f in funcs {
            let Some(va) = crate::eval::elf_symbol(&bin, &f.name) else {
                equiv_g
                    .details
                    .push(format!("{} {}: no symbol", t.id, f.name));
                continue;
            };
            if !sf.facts.fns.iter().any(|x| x.entry_va == va) {
                equiv_g
                    .details
                    .push(format!("{} {}: not a w-native function", t.id, f.name));
                continue;
            }
            let Some(domain) = input_domain(f) else {
                equiv_g.details.push(format!(
                    "{} {}: non-integer signature skipped",
                    t.id, f.name
                ));
                continue;
            };
            let resolved = match &f.reads_const {
                Some(sym) => inline_const_table(&f.text, sym, &bin, sf),
                None => f.text.clone(),
            };
            let Some(mutant) = mutate_returns(&resolved) else {
                continue;
            };
            let pre = "#include <stdint.h>\n#include <stddef.h>\n";
            for (src, want) in [(&resolved, Verdict::Pass), (&mutant, Verdict::Fail)] {
                let claim = ClaimValue::Impl(ImplClaimValue {
                    source: format!("{pre}{src}\n"),
                    stub_spec: Vec::new(),
                    input_domain: domain.clone(),
                });
                // bytes mode on impl: only the mutated source has a fixed answer.
                if want == Verdict::Fail {
                    match env.check(&scratch, &sample, sf, va, CheckMode::Bytes, claim.clone()) {
                        Ok(Verdict::Fail) => nb += 1,
                        Ok(v) => bytes_g.fail(format!(
                            "{} {}: mutated impl in bytes mode gave {}",
                            t.id,
                            f.name,
                            verdict_word(&v)
                        )),
                        Err(e) => bytes_g.fail(format!("{} {}: {e}", t.id, f.name)),
                    }
                }
                match env.check(&scratch, &sample, sf, va, CheckMode::Equiv, claim) {
                    Ok(v) if v == want => ne += 1,
                    Ok(v) => equiv_g.fail(format!(
                        "{} {}: {} source gave {}, {} expected",
                        t.id,
                        f.name,
                        if want == Verdict::Pass {
                            "known-good"
                        } else {
                            "mutated"
                        },
                        verdict_word(&v),
                        verdict_word(&want)
                    )),
                    Err(e) => equiv_g.fail(format!("{} {}: {e}", t.id, f.name)),
                }
            }
        }
    }
    if nb == 0 && bytes_g.status == Status::Pass {
        bytes_g.fail("no bytes verdict");
    }
    bytes_g.metric("checks", nb as f64);
    bytes_g.summary = format!("{nb} bytes-mode verdicts as expected");
    out.push(bytes_g);
    if funcs.is_none() {
        out.push(GateResult::skip(
            "check-equiv",
            "verify C sources not found (pass --verify-src)",
        ));
    } else {
        if ne == 0 && equiv_g.status == Status::Pass {
            equiv_g.fail("no function of the verify sources was checked");
        }
        equiv_g.metric("checks", ne as f64);
        equiv_g.summary =
            format!("{ne} equiv verdicts as expected (known-good Verified, mutated Refuted)");
        out.push(equiv_g);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// JSON report
// ---------------------------------------------------------------------------

fn num(x: f64) -> String {
    if x.is_finite() {
        format!("{x:.6}")
    } else {
        "null".into()
    }
}

pub fn report_json(
    head: &[(&str, String)],
    gates: &[GateResult],
    notes: &[String],
    pass: bool,
) -> String {
    let mut s = String::from("{\n");
    let _ = writeln!(s, "  \"schema\": \"lyse-bench-corpus-v1\",");
    for (k, v) in head {
        let _ = writeln!(s, "  {}: {},", json_str(k), json_str(v));
    }
    s.push_str("  \"gates\": [\n");
    for (i, g) in gates.iter().enumerate() {
        let metrics = g
            .metrics
            .iter()
            .map(|(k, v)| format!("{}: {}", json_str(k), num(*v)))
            .collect::<Vec<_>>()
            .join(", ");
        let details = g
            .details
            .iter()
            .map(|d| json_str(d))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            s,
            "    {{\"name\": {}, \"status\": {}, \"summary\": {}, \"metrics\": {{{metrics}}}, \"details\": [{details}]}}{}",
            json_str(&g.name),
            json_str(&g.status.as_str().to_ascii_lowercase()),
            json_str(&g.summary),
            if i + 1 < gates.len() { "," } else { "" }
        );
    }
    s.push_str("  ],\n");
    let _ = writeln!(
        s,
        "  \"notes\": [{}],",
        notes
            .iter()
            .map(|n| json_str(n))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let _ = writeln!(s, "  \"pass\": {pass}");
    s.push_str("}\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use lyse_proto::id::FnContentHash;
    use lyse_proto::token::{Layout, Punct};
    use lyse_proto::wire::{SegKind, SegRecord};

    const MINI: &str = r##"
schema_version = 1

[corpus]
dir = "tests/corpus/bin"   # built fixtures
leak_marker_seed = "lyse-leak-v1"

[[program]]
id = "verify"
source = "tests/corpus/src/verify"

[[target]]
id = "elf-x86_64-lua-stripped"
matrix_key = "elf-x86_64"
isa = "x86_64"
variant = "stripped"
debug_of = "elf-x86_64-lua-debug"
flags = "--strip-all"  # with a "#" inside: "a#b"
purposes = ["boundary-recall", "t0-timing"]
status = "pinned"
sha256 = "ab#cd"
size = 1_024

[[target]]
id = "macho-universal-tiny"
matrix_key = "container"
slices = [
  "macho-x86_64-tiny-debug",
  "macho-arm64-tiny-debug",
]
purposes = []
status = "pending-step-3"
sha256 = "pending"
size = 0
"##;

    #[test]
    fn manifest_parses_targets_programs_and_comments() {
        let m = parse_manifest(MINI).unwrap();
        assert_eq!(m.schema_version, 1);
        assert_eq!(m.dir.as_deref(), Some("tests/corpus/bin"));
        assert_eq!(m.leak_marker_seed.as_deref(), Some("lyse-leak-v1"));
        assert_eq!(m.programs["verify"], "tests/corpus/src/verify");
        assert_eq!(m.targets.len(), 2);
        let s = &m.targets[0];
        assert_eq!(s.debug_of.as_deref(), Some("elf-x86_64-lua-debug"));
        assert_eq!(s.sha256, "ab#cd");
        assert_eq!(s.size, 1024);
        assert!(s.has("t0-timing") && !s.has("leak"));
        let u = &m.targets[1];
        assert_eq!(
            u.slices,
            ["macho-x86_64-tiny-debug", "macho-arm64-tiny-debug"]
        );
        assert!(u.purposes.is_empty());
    }

    #[test]
    fn expected_format_covers_every_native_row() {
        for f in TargetFormatIsa::ALL {
            let want = match f {
                TargetFormatIsa::Other | TargetFormatIsa::AndroidApk | TargetFormatIsa::IosIpa => {
                    None
                }
                native => Some(native),
            };
            assert_eq!(expected_format(f.as_str()), want, "{f}");
        }
        assert_eq!(expected_format("container"), None);
    }

    #[test]
    fn repository_manifest_parses() {
        let p = repo_root().join("tests/corpus/manifest.toml");
        let Ok(text) = fs::read_to_string(p) else {
            return;
        };
        let m = parse_manifest(&text).unwrap();
        assert!(m.targets.len() >= 19);
        for t in &m.targets {
            assert!(!t.matrix_key.is_empty(), "{}", t.id);
            if let Some(d) = &t.debug_of {
                assert!(m.target(d).is_some(), "{} -> {d}", t.id);
            }
            assert!(
                t.matrix_key == "container" || expected_format(&t.matrix_key).is_some(),
                "{}",
                t.id
            );
        }
        let u = m.target("macho-universal-tiny").unwrap();
        assert!(u.has("slice-split") && u.slices.len() == 2);
    }

    #[test]
    fn manifest_rejects_bad_values() {
        assert!(parse_manifest("[[target]]\nid = \"a\"\nsize = \"x\"\n").is_err());
        assert!(parse_manifest("[[target]]\nid = \"a\"\n[[target]]\nid = \"a\"\n").is_err());
        assert!(parse_manifest("[[target]]\nid = \"a\"\npurposes = [\"x\"\n").is_err());
        assert!(parse_manifest("[[target]]\nid = 'a'\n").is_err());
    }

    #[test]
    fn toml_values() {
        assert_eq!(
            parse_toml_value(r#""a\"b""#),
            Some(TomlValue::Str("a\"b".into()))
        );
        assert_eq!(parse_toml_value("42"), Some(TomlValue::Int(42)));
        assert_eq!(parse_toml_value("true"), Some(TomlValue::Bool(true)));
        assert_eq!(
            parse_toml_value(r#"["a", "b",]"#),
            Some(TomlValue::Array(vec!["a".into(), "b".into()]))
        );
        assert_eq!(parse_toml_value("[]"), Some(TomlValue::Array(vec![])));
        assert_eq!(parse_toml_value("\"a\" x"), None);
    }

    const DWARF: &str = r#"
0x0000000b: DW_TAG_compile_unit
              DW_AT_producer	("clang version 21.1.8")
              DW_AT_low_pc	(0x0000000000401000)

0x0000002a:   DW_TAG_subprogram
                DW_AT_low_pc	(0x0000000000401000)
                DW_AT_high_pc	(0x0000000000401010)
                DW_AT_name	("main")

0x00000040:     DW_TAG_formal_parameter
                  DW_AT_low_pc	(0x0000000000409999)

0x00000050:   DW_TAG_subprogram
                DW_AT_name	("decl_only")
                DW_AT_declaration	(true)
                DW_AT_low_pc	(0x0000000000402000)

0x00000060:   DW_TAG_subprogram
                DW_AT_name	("abstract")
                DW_AT_inline	(DW_INL_inlined)

0x00000070:   DW_TAG_subprogram
                DW_AT_low_pc [DW_FORM_addrx]	(indexed (00000001) address = 0x0000000000401130 ".text")

0x00000080:   DW_TAG_subprogram
                DW_AT_low_pc	(0x0000000000000000)

0x00000090:   DW_TAG_subprogram
                DW_AT_low_pc	(0xffffffffffffffff)

0x000000a0:   NULL
0x000000a4:   DW_TAG_subprogram
                DW_AT_low_pc	(0x0000000100003f50)
"#;

    #[test]
    fn dwarfdump_subprogram_entries() {
        let a = parse_dwarfdump_subprograms(DWARF);
        assert_eq!(
            a.into_iter().collect::<Vec<_>>(),
            vec![0x401000, 0x401130, 0x1_0000_3f50]
        );
        assert!(parse_dwarfdump_subprograms("").is_empty());
    }

    #[test]
    fn nm_text_symbols() {
        let t = "0000000100003f50 T _main\n0000000100003f80 t _helper\n0000000100008000 D _data\n                 U _printf\n0000000000000000 T zero\n";
        assert_eq!(
            parse_nm_text_symbols(t).into_iter().collect::<Vec<_>>(),
            vec![0x1_0000_3f50, 0x1_0000_3f80]
        );
    }

    #[test]
    fn recall_and_precision_are_exact() {
        let truth: BTreeSet<u64> = [1, 2, 3, 4].into();
        let rec: BTreeSet<u64> = [2, 3, 4, 5, 6].into();
        let r = Recall::compute(&truth, &rec);
        assert_eq!((r.truth, r.recovered, r.hits), (4, 5, 3));
        assert_eq!(r.recall(), 0.75);
        assert_eq!(r.precision(), 0.6);
        assert_eq!(r.missed, vec![1]);
        let mut t = r.clone();
        t.add(&Recall::compute(&[7, 8].into(), &[7, 8].into()));
        assert_eq!((t.truth, t.hits, t.recovered), (6, 5, 7));
        assert_eq!(Recall::default().recall(), 0.0);
    }

    fn rc(truth: usize, hits: usize) -> Recall {
        Recall {
            truth,
            recovered: truth,
            hits,
            missed: Vec::new(),
        }
    }

    #[test]
    fn recall_gate_threshold() {
        let g = recall_gate("x86_64", &[("a".into(), rc(100, 95))]);
        assert_eq!(g.status, Status::Pass);
        let g = recall_gate("x86_64", &[("a".into(), rc(100, 94))]);
        assert_eq!(g.status, Status::Fail);
        // Aggregated per ISA.
        let g = recall_gate(
            "aarch64",
            &[("a".into(), rc(100, 100)), ("b".into(), rc(100, 90))],
        );
        assert_eq!(g.status, Status::Pass);
        assert!(g.details[1].contains("0.9000"));
        let g = recall_gate("arm64", &[("a".into(), rc(100, 80))]);
        assert!(g.details.iter().any(|d| d.contains("kill gate")));
        assert_eq!(recall_gate("x", &[]).status, Status::Fail);
    }

    #[test]
    fn percentiles_and_median() {
        let v: Vec<f64> = (1..=100).map(f64::from).collect();
        assert_eq!(percentile(&v, 0.5), 50.0);
        assert_eq!(percentile(&v, 0.95), 95.0);
        assert_eq!(percentile(&[7.0], 0.95), 7.0);
        assert!(percentile(&[], 0.5).is_nan());
        assert_eq!(median(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(median(&[4.0, 1.0, 2.0, 3.0]), 2.5);
    }

    #[test]
    fn t0_and_t2_gates() {
        assert_eq!(
            t0_gate(&[("a".into(), vec![900.0, 1000.0, 5000.0])]).status,
            Status::Pass
        );
        assert_eq!(
            t0_gate(&[("a".into(), vec![2100.0, 1900.0, 2500.0])]).status,
            Status::Fail
        );
        assert_eq!(t0_gate(&[]).status, Status::Fail);
        let fast: Vec<f64> = vec![20.0; 40];
        assert_eq!(t2_gate(&fast, 0, 40).status, Status::Pass);
        assert_eq!(t2_gate(&fast, 3, 40).status, Status::Pass);
        assert_eq!(t2_gate(&fast, 5, 40).status, Status::Fail);
        let slow = t2_gate(&[150.0; 10], 0, 10);
        assert_eq!(slow.status, Status::Fail);
        assert!(!slow.details[0].contains("KILL"));
        let kill = t2_gate(&[1500.0; 10], 0, 10);
        assert!(kill.details[0].contains("KILL"));
        assert_eq!(t2_gate(&[], 10, 10).status, Status::Fail);
        let named = t2_gate_for(
            "decomp-fast:elf-aarch64",
            &[15.0, 25.0, 35.0],
            0,
            3,
            Some(42.5),
        );
        assert_eq!(named.name, "decomp-fast:elf-aarch64");
        assert_eq!(named.status, Status::Pass);
        assert!(
            named
                .metrics
                .iter()
                .any(|(k, v)| k == "t2_prepare_ms" && (*v - 42.5).abs() < 1e-9)
        );
    }

    #[test]
    fn markers_json_shapes() {
        let a = parse_markers(r#"{"elf-x86_64-leak": "LYSE_MK_abcdefgh"}"#).unwrap();
        assert_eq!(a["elf-x86_64-leak"], "LYSE_MK_abcdefgh");
        let b = parse_markers(
            r#"{"seed": "x", "markers": [{"id": "pe-x86_64-leak", "marker": "LYSE_MK_Abcdefgh"}]}"#,
        )
        .unwrap();
        assert_eq!(b["pe-x86_64-leak"], "LYSE_MK_Abcdefgh");
        let c =
            parse_markers(r#"{"targets": {"macho-arm64-leak": {"marker": "LYSE_MK_12345678"}}}"#)
                .unwrap();
        assert_eq!(c.len(), 1);
        assert!(parse_markers("{}").is_err());
        assert!(parse_markers(r#"{"a": "short"}"#).is_err());
        assert!(parse_markers("{").is_err());
    }

    #[test]
    fn json_reader() {
        let j = parse_json(r#" {"a": [1, -2.5e3, true, false, null, "x\ny"], "b": {}} "#).unwrap();
        let Some(Json::Arr(a)) = j.get("a") else {
            panic!()
        };
        assert_eq!(a[1], Json::Num("-2.5e3".into()));
        assert_eq!(a[5], Json::Str("x\ny".into()));
        assert!(parse_json("[1,]").is_none());
        assert!(parse_json("1 2").is_none());
    }

    fn facts_with(fns: Vec<FnRecord>, tokens: Vec<Token>) -> T0T1Facts {
        T0T1Facts {
            format: TargetFormatIsa::ElfX86_64,
            segs: vec![SegRecord {
                va: 0x1000,
                size: 0x1000,
                file_off: 0,
                file_size: 0x1000,
                perms: 0b101,
                kind: SegKind::Code,
                slice_offset: 0,
            }],
            asm_streams: fns
                .iter()
                .map(|f| lyse_proto::wire::FnTokenStream {
                    entry_va: f.entry_va,
                    tokens: tokens.clone(),
                })
                .collect(),
            fns,
            calls: Vec::new(),
            xrefs: Vec::new(),
            strs: Vec::new(),
            imps: Vec::new(),
            syms: Vec::new(),
            fn_imms: Vec::new(),
            fn_algos: Vec::new(),
            fn_profiles: Vec::new(),
            fn_bounds: Vec::new(),
        }
    }

    fn fnrec(va: u64, alg: FnHashAlg, h: u8) -> FnRecord {
        FnRecord {
            entry_va: va,
            size: 16,
            is_lib: false,
            lib_safe_token: None,
            fn_content_hash: FnContentHash {
                alg,
                hash: Sha256([h; 32]),
            },
            block_count: 1,
            sym: None,
            sym_safe_token: None,
            flags: 0,
        }
    }

    fn out_of(facts: T0T1Facts) -> NativeOut {
        NativeOut {
            scan_format: Some(facts.format),
            slices: vec![SliceRecord {
                slice_id: SliceId::Thin,
                offset: 0,
                length: 0x1000,
            }],
            facts: vec![SliceFacts {
                slice_id: SliceId::Thin,
                slice_sha256: SliceSha256::digest(b"x"),
                bytes: vec![0; 0x1000],
                facts,
                engine: "w-native",
            }],
            errors: Vec::new(),
            analyze_ms: vec![1.0],
        }
    }

    #[test]
    fn capability_checks() {
        let t = Target {
            id: "t".into(),
            matrix_key: "elf-x86_64".into(),
            ..Target::default()
        };
        let good = vec![Token::Layout(Layout::Indent), Token::Punct(Punct::Semi)];
        let ok = out_of(facts_with(
            vec![fnrec(0x1000, FnHashAlg::LyseFnHashV1, 1)],
            good.clone(),
        ));
        assert!(check_capability(&t, &ok, &[]).is_empty());
        let wrong_hash = out_of(facts_with(
            vec![fnrec(0x1000, FnHashAlg::RangeV1, 1)],
            good.clone(),
        ));
        assert_eq!(check_capability(&t, &wrong_hash, &[]).len(), 1);
        let zero = out_of(facts_with(
            vec![fnrec(0x1000, FnHashAlg::LyseFnHashV1, 0)],
            good.clone(),
        ));
        assert_eq!(check_capability(&t, &zero, &[]).len(), 1);
        let outside = out_of(facts_with(
            vec![fnrec(0x9000, FnHashAlg::LyseFnHashV1, 1)],
            good,
        ));
        assert_eq!(check_capability(&t, &outside, &[]).len(), 1);
        let bad_tok = out_of(facts_with(
            vec![fnrec(0x1000, FnHashAlg::LyseFnHashV1, 1)],
            vec![Token::Mnemonic(u16::MAX)],
        ));
        assert_eq!(check_capability(&t, &bad_tok, &[]).len(), 1);
        let empty = out_of(facts_with(Vec::new(), Vec::new()));
        assert_eq!(check_capability(&t, &empty, &[]).len(), 2);
        let mut cf = t.clone();
        cf.purposes = vec!["chained-fixups".into()];
        // No LC_DYLD_CHAINED_FIXUPS at all.
        assert!(
            check_capability(&cf, &ok, &[])
                .iter()
                .any(|p| p.contains("LC_DYLD_CHAINED_FIXUPS"))
        );
        // Two imports declared, none resolved; zero imports declared is fine.
        let macho = |imports: u32| {
            let mut b = vec![0u8; 0x200];
            b[0..4].copy_from_slice(&0xfeed_facf_u32.to_le_bytes());
            b[16..20].copy_from_slice(&1u32.to_le_bytes());
            b[32..36].copy_from_slice(&0x8000_0034_u32.to_le_bytes());
            b[36..40].copy_from_slice(&16u32.to_le_bytes());
            b[40..44].copy_from_slice(&0x100u32.to_le_bytes());
            b[0x110..0x114].copy_from_slice(&imports.to_le_bytes());
            b
        };
        assert_eq!(macho_chained_imports(&macho(2)), Some(2));
        assert_eq!(macho_chained_imports(b"\x7fELF"), None);
        assert_eq!(check_capability(&cf, &ok, &macho(2)).len(), 1);
        assert!(check_capability(&cf, &ok, &macho(0)).is_empty());
        let mut wrong_row = t.clone();
        wrong_row.matrix_key = "pe-x86_64".into();
        assert_eq!(check_capability(&wrong_row, &ok, &[]).len(), 1);
    }

    #[test]
    fn truth_is_restricted_to_code() {
        let f = facts_with(Vec::new(), Vec::new());
        let t: BTreeSet<u64> = [0x10, 0x1000, 0x1fff, 0x2000].into();
        assert_eq!(
            truth_in_code(&t, &f).into_iter().collect::<Vec<_>>(),
            vec![0x1000, 0x1fff]
        );
    }

    const C_SRC: &str = r#"
#include <stdint.h>
// helper comment with braces { }
static const int table[2] = { 1, 2 };
struct s { int a; };

uint64_t add_xor(uint64_t a, uint64_t b) {
  return (a + b) ^ 0x33ULL; /* } */
}

static inline int32_t clamp(int32_t v)
{
  if (v < 0) { return 0; }
  return v > 9 ? 9 : v;
}

void sink(char *p) { (void)p; }
uint32_t none(void) { return 7; }
"#;

    #[test]
    fn c_functions_are_extracted() {
        let f = extract_c_functions(C_SRC);
        let names: Vec<&str> = f.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, ["add_xor", "clamp", "sink", "none"]);
        assert_eq!(f[0].ret, "uint64_t");
        assert_eq!(f[0].params, ["uint64_t", "uint64_t"]);
        assert!(f[0].text.starts_with("uint64_t add_xor("));
        assert!(f[0].text.trim_end().ends_with('}'));
        assert_eq!(f[1].ret, "int32_t");
        assert!(f[3].params.is_empty());
        assert!(input_domain(&f[0]).is_some());
        let d = input_domain(&f[1]).unwrap();
        assert_eq!(d[0].param_type, DomainParamType::I32);
        assert!(d[0].boundary_values.contains(&-1));
        assert!(input_domain(&f[2]).is_none());
        assert_eq!(input_domain(&f[3]).unwrap().len(), 0);
    }

    #[test]
    fn attributes_and_sources_json() {
        let f = extract_c_functions(
            "typedef __UINT64_TYPE__ uint64_t;\n__attribute__((noinline, used))\nuint64_t g(uint64_t a) {\n  return a + 1;\n}\n__attribute__((used)) const uint64_t t[2] = {1, 2};\n",
        );
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].name.as_str(), f[0].ret.as_str()), ("g", "uint64_t"));
        let j = r#"{"schema_version": 1, "functions": {
            "add_xor": {"arity": 2, "signature": "uint64_t add_xor(uint64_t a, uint64_t b)",
                        "source": "uint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33ULL; }"},
            "wrong": {"signature": "uint64_t other(uint64_t a)", "source": "x"}}}"#;
        let v = parse_verify_sources(j).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].params, ["uint64_t", "uint64_t"]);
        assert!(input_domain(&v[0]).is_some());
        assert!(mutate_returns(&v[0].text).is_some());
        let repo = repo_root().join("tests/corpus/src/verify/sources.json");
        if let Ok(t) = fs::read_to_string(repo) {
            let v = parse_verify_sources(&t).unwrap();
            assert!(!v.is_empty());
            assert!(v.iter().all(|f| input_domain(f).is_some()));
        }
    }

    #[test]
    fn returns_are_mutated() {
        let f = extract_c_functions(C_SRC);
        let m = mutate_returns(&f[1].text).unwrap();
        assert!(m.contains("return (0) ^ 1;"));
        assert!(m.contains("return (v > 9 ? 9 : v) ^ 1;"));
        assert_eq!(mutate_returns("void f(void) { return; }"), None);
        assert_eq!(mutate_returns("int f(void) { int returned = 1; }"), None);
    }

    #[test]
    fn function_sample_is_spread() {
        let fns: Vec<FnRecord> = (0..100)
            .map(|i| fnrec(0x1000 + i * 16, FnHashAlg::LyseFnHashV1, 1))
            .collect();
        let s = sample_functions(&fns, 10);
        assert_eq!(s.len(), 10);
        assert_eq!(s[0], 0x1000);
        assert_eq!(s[1], 0x1000 + 10 * 16);
        assert_eq!(sample_functions(&fns[..3], 10).len(), 3);
    }

    #[test]
    fn report_is_valid_json() {
        let g = [
            recall_gate("x86_64", &[("a \"q\"".into(), rc(10, 10))]),
            t2_gate(&[], 1, 1),
            GateResult::skip("decomp-deep", "no w-ghidra"),
        ];
        let j = report_json(
            &[("manifest", "m.toml".into())],
            &g,
            &["n \"q\"".into()],
            false,
        );
        let doc = parse_json(&j).expect("report parses as JSON");
        let Some(Json::Arr(gates)) = doc.get("gates") else {
            panic!("no gates array")
        };
        assert_eq!(gates.len(), 3);
        assert_eq!(gates[0].get("status").and_then(Json::as_str), Some("pass"));
        assert_eq!(gates[1].get("status").and_then(Json::as_str), Some("fail"));
        assert_eq!(gates[2].get("status").and_then(Json::as_str), Some("skip"));
        assert_eq!(doc.get("pass"), Some(&Json::Bool(false)));
        // p50 of no samples is NaN and must serialize as null.
        assert_eq!(
            gates[1].get("metrics").and_then(|m| m.get("p50_ms")),
            Some(&Json::Null)
        );
    }
}
