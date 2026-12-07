#![forbid(unsafe_code)]

//! Workspace `MANIFEST` parser/serializer and `fn/<addr>.{c,asm}` header helper (§3.5, §3.7).

use core::fmt;
use core::str::FromStr;
use std::collections::BTreeMap;

use crate::attest::IsolationTier;
use crate::id::{Sha256, SliceSha256};

/// Current `MANIFEST` schema version.
pub const MANIFEST_VERSION: u32 = 1;

/// Maximum number of `idx/` entries permitted in a `MANIFEST`.
pub const MAX_IDX_ENTRIES: usize = 64;

/// Errors when parsing or validating a `MANIFEST` or rendered function header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    MalformedLine(usize),
    UnknownKey(String),
    DuplicateKey(String),
    MissingRequiredKey(&'static str),
    UnsupportedVersion(u32),
    InvalidValue { key: String },
    InvalidIdxName(String),
    TooManyIdxEntries,
    InvalidFnHeader,
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedLine(line) => write!(f, "malformed MANIFEST line {line}"),
            Self::UnknownKey(k) => write!(f, "unknown MANIFEST key: {k}"),
            Self::DuplicateKey(k) => write!(f, "duplicate MANIFEST key: {k}"),
            Self::MissingRequiredKey(k) => write!(f, "missing required MANIFEST key: {k}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported manifest_version: {v}"),
            Self::InvalidValue { key } => write!(f, "invalid value for MANIFEST key: {key}"),
            Self::InvalidIdxName(n) => write!(f, "invalid idx entry name: {n}"),
            Self::TooManyIdxEntries => f.write_str("MANIFEST exceeds maximum idx entry count"),
            Self::InvalidFnHeader => f.write_str("invalid fn file header line"),
        }
    }
}

impl std::error::Error for ManifestError {}

/// Metadata for one `idx/<name>` file recorded in `MANIFEST` (§3.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdxEntry {
    pub name: String,
    pub generation: u64,
    pub rows: u64,
    pub sha256: Sha256,
}

/// Workspace `MANIFEST` (§3.5, INV-GEN-1, INV-OUT-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub manifest_version: u32,
    pub slice_sha256: SliceSha256,
    pub generation: u64,
    pub claims_seq: u64,
    pub tier: IsolationTier,
    pub app_fns: u64,
    pub lib_fns: u64,
    pub pseudocode_fns: u64,
    pub asm_fns: u64,
    pub idx_files: BTreeMap<String, IdxEntry>,
}

fn validate_idx_name(name: &str) -> Result<(), ManifestError> {
    if name.is_empty()
        || name.len() > 32
        || name.contains("..")
        || name.starts_with('.')
        || !name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.')
        })
    {
        return Err(ManifestError::InvalidIdxName(name.to_string()));
    }
    Ok(())
}

impl Manifest {
    /// Validate internal invariants.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.manifest_version != MANIFEST_VERSION {
            return Err(ManifestError::UnsupportedVersion(self.manifest_version));
        }
        if self.idx_files.len() > MAX_IDX_ENTRIES {
            return Err(ManifestError::TooManyIdxEntries);
        }
        for (k, entry) in &self.idx_files {
            validate_idx_name(k)?;
            if k != &entry.name {
                return Err(ManifestError::InvalidIdxName(entry.name.clone()));
            }
        }
        Ok(())
    }

    /// Serialize to canonical `key=value` text (§3.5).
    pub fn to_kv_string(&self) -> Result<String, ManifestError> {
        self.validate()?;
        use core::fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(out, "manifest_version={}", self.manifest_version);
        let _ = writeln!(out, "slice_sha256={}", self.slice_sha256);
        let _ = writeln!(out, "gen={}", self.generation);
        let _ = writeln!(out, "claims_seq={}", self.claims_seq);
        let _ = writeln!(out, "tier={}", self.tier);
        let _ = writeln!(out, "app_fns={}", self.app_fns);
        let _ = writeln!(out, "lib_fns={}", self.lib_fns);
        let _ = writeln!(out, "pseudocode_fns={}", self.pseudocode_fns);
        let _ = writeln!(out, "asm_fns={}", self.asm_fns);
        for entry in self.idx_files.values() {
            let _ = writeln!(
                out,
                "idx.{}={}:{}:{}",
                entry.name, entry.generation, entry.rows, entry.sha256
            );
        }
        Ok(out)
    }

    /// Parse `MANIFEST` strictly, rejecting unknown keys, duplicate keys, missing fields,
    /// or malformed values.
    pub fn parse(input: &str) -> Result<Self, ManifestError> {
        let mut manifest_version: Option<u32> = None;
        let mut slice_sha256: Option<SliceSha256> = None;
        let mut generation: Option<u64> = None;
        let mut claims_seq: Option<u64> = None;
        let mut tier: Option<IsolationTier> = None;
        let mut app_fns: Option<u64> = None;
        let mut lib_fns: Option<u64> = None;
        let mut pseudocode_fns: Option<u64> = None;
        let mut asm_fns: Option<u64> = None;
        let mut idx_files: BTreeMap<String, IdxEntry> = BTreeMap::new();

        for (idx, raw_line) in input.lines().enumerate() {
            let line_no = idx + 1;
            if raw_line.is_empty() {
                continue;
            }
            let (key, val) = raw_line
                .split_once('=')
                .ok_or(ManifestError::MalformedLine(line_no))?;
            if key.is_empty() || val.is_empty() {
                return Err(ManifestError::MalformedLine(line_no));
            }

            if let Some(name) = key.strip_prefix("idx.") {
                validate_idx_name(name)?;
                if idx_files.contains_key(name) {
                    return Err(ManifestError::DuplicateKey(key.to_string()));
                }
                if idx_files.len() >= MAX_IDX_ENTRIES {
                    return Err(ManifestError::TooManyIdxEntries);
                }
                let mut parts = val.split(':');
                let g_s = parts.next().ok_or_else(|| ManifestError::InvalidValue {
                    key: key.to_string(),
                })?;
                let r_s = parts.next().ok_or_else(|| ManifestError::InvalidValue {
                    key: key.to_string(),
                })?;
                let h_s = parts.next().ok_or_else(|| ManifestError::InvalidValue {
                    key: key.to_string(),
                })?;
                if parts.next().is_some() {
                    return Err(ManifestError::InvalidValue {
                        key: key.to_string(),
                    });
                }
                let entry_gen = g_s
                    .parse::<u64>()
                    .map_err(|_| ManifestError::InvalidValue {
                        key: key.to_string(),
                    })?;
                let rows = r_s
                    .parse::<u64>()
                    .map_err(|_| ManifestError::InvalidValue {
                        key: key.to_string(),
                    })?;
                let sha256 = h_s
                    .parse::<Sha256>()
                    .map_err(|_| ManifestError::InvalidValue {
                        key: key.to_string(),
                    })?;
                idx_files.insert(
                    name.to_string(),
                    IdxEntry {
                        name: name.to_string(),
                        generation: entry_gen,
                        rows,
                        sha256,
                    },
                );
                continue;
            }

            match key {
                "manifest_version" => {
                    if manifest_version.is_some() {
                        return Err(ManifestError::DuplicateKey(key.to_string()));
                    }
                    let v = val
                        .parse::<u32>()
                        .map_err(|_| ManifestError::InvalidValue {
                            key: key.to_string(),
                        })?;
                    if v != MANIFEST_VERSION {
                        return Err(ManifestError::UnsupportedVersion(v));
                    }
                    manifest_version = Some(v);
                }
                "slice_sha256" => {
                    if slice_sha256.is_some() {
                        return Err(ManifestError::DuplicateKey(key.to_string()));
                    }
                    slice_sha256 = Some(val.parse::<SliceSha256>().map_err(|_| {
                        ManifestError::InvalidValue {
                            key: key.to_string(),
                        }
                    })?);
                }
                "gen" => {
                    if generation.is_some() {
                        return Err(ManifestError::DuplicateKey(key.to_string()));
                    }
                    generation =
                        Some(
                            val.parse::<u64>()
                                .map_err(|_| ManifestError::InvalidValue {
                                    key: key.to_string(),
                                })?,
                        );
                }
                "claims_seq" => {
                    if claims_seq.is_some() {
                        return Err(ManifestError::DuplicateKey(key.to_string()));
                    }
                    claims_seq =
                        Some(
                            val.parse::<u64>()
                                .map_err(|_| ManifestError::InvalidValue {
                                    key: key.to_string(),
                                })?,
                        );
                }
                "tier" => {
                    if tier.is_some() {
                        return Err(ManifestError::DuplicateKey(key.to_string()));
                    }
                    tier = Some(val.parse::<IsolationTier>().map_err(|_| {
                        ManifestError::InvalidValue {
                            key: key.to_string(),
                        }
                    })?);
                }
                "app_fns" => {
                    if app_fns.is_some() {
                        return Err(ManifestError::DuplicateKey(key.to_string()));
                    }
                    app_fns =
                        Some(
                            val.parse::<u64>()
                                .map_err(|_| ManifestError::InvalidValue {
                                    key: key.to_string(),
                                })?,
                        );
                }
                "lib_fns" => {
                    if lib_fns.is_some() {
                        return Err(ManifestError::DuplicateKey(key.to_string()));
                    }
                    lib_fns =
                        Some(
                            val.parse::<u64>()
                                .map_err(|_| ManifestError::InvalidValue {
                                    key: key.to_string(),
                                })?,
                        );
                }
                "pseudocode_fns" => {
                    if pseudocode_fns.is_some() {
                        return Err(ManifestError::DuplicateKey(key.to_string()));
                    }
                    pseudocode_fns =
                        Some(
                            val.parse::<u64>()
                                .map_err(|_| ManifestError::InvalidValue {
                                    key: key.to_string(),
                                })?,
                        );
                }
                "asm_fns" => {
                    if asm_fns.is_some() {
                        return Err(ManifestError::DuplicateKey(key.to_string()));
                    }
                    asm_fns =
                        Some(
                            val.parse::<u64>()
                                .map_err(|_| ManifestError::InvalidValue {
                                    key: key.to_string(),
                                })?,
                        );
                }
                _ => return Err(ManifestError::UnknownKey(key.to_string())),
            }
        }

        let m = Self {
            manifest_version: manifest_version
                .ok_or(ManifestError::MissingRequiredKey("manifest_version"))?,
            slice_sha256: slice_sha256.ok_or(ManifestError::MissingRequiredKey("slice_sha256"))?,
            generation: generation.ok_or(ManifestError::MissingRequiredKey("gen"))?,
            claims_seq: claims_seq.ok_or(ManifestError::MissingRequiredKey("claims_seq"))?,
            tier: tier.ok_or(ManifestError::MissingRequiredKey("tier"))?,
            app_fns: app_fns.ok_or(ManifestError::MissingRequiredKey("app_fns"))?,
            lib_fns: lib_fns.ok_or(ManifestError::MissingRequiredKey("lib_fns"))?,
            pseudocode_fns: pseudocode_fns
                .ok_or(ManifestError::MissingRequiredKey("pseudocode_fns"))?,
            asm_fns: asm_fns.ok_or(ManifestError::MissingRequiredKey("asm_fns"))?,
            idx_files,
        };
        m.validate()?;
        Ok(m)
    }

    /// Format the exact INV-OUT-2 coverage footer line (§3.7).
    pub fn format_footer(&self) -> String {
        format!(
            "# lyse gen={} tier={} coverage: pseudocode {}/{} app functions; {} library filtered; asm {}/{}",
            self.generation,
            self.tier,
            self.pseudocode_fns,
            self.app_fns,
            self.lib_fns,
            self.asm_fns,
            self.app_fns
        )
    }
}

/// Rendered function file kind (`fn/<addr>.c` or `fn/<addr>.asm`, §3.5).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FnRenderKind {
    C = 1,
    Asm = 2,
}

impl FnRenderKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::C),
            2 => Some(Self::Asm),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::C => "c",
            Self::Asm => "asm",
        }
    }
}

impl FromStr for FnRenderKind {
    type Err = ManifestError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "c" => Ok(Self::C),
            "asm" => Ok(Self::Asm),
            _ => Err(ManifestError::InvalidFnHeader),
        }
    }
}

/// Engine enum recorded in rendered function file headers (§3.5, §8.2).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RenderEngine {
    LyseDisasm = 1,
    Kuna = 2,
    Ghidra = 3,
}

impl RenderEngine {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::LyseDisasm),
            2 => Some(Self::Kuna),
            3 => Some(Self::Ghidra),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LyseDisasm => "lyse-disasm",
            Self::Kuna => "kuna",
            Self::Ghidra => "ghidra",
        }
    }
}

impl FromStr for RenderEngine {
    type Err = ManifestError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "lyse-disasm" => Ok(Self::LyseDisasm),
            "kuna" => Ok(Self::Kuna),
            "ghidra" => Ok(Self::Ghidra),
            _ => Err(ManifestError::InvalidFnHeader),
        }
    }
}

/// First header line of every `fn/<addr>.c` and `fn/<addr>.asm` (§3.5):
/// `// lyse gen=<g> fn=0x<entry_va> kind=<c|asm> engine=<enum>`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FnFileHeader {
    pub generation: u64,
    pub entry_va: u64,
    pub kind: FnRenderKind,
    pub engine: RenderEngine,
}

impl FnFileHeader {
    pub fn format_line(&self) -> String {
        format!(
            "// lyse gen={} fn=0x{:x} kind={} engine={}",
            self.generation,
            self.entry_va,
            self.kind.as_str(),
            self.engine.as_str()
        )
    }

    pub fn parse_line(line: &str) -> Result<Self, ManifestError> {
        let rest = line
            .strip_prefix("// lyse ")
            .ok_or(ManifestError::InvalidFnHeader)?;
        let mut parts = rest.split(' ');
        let gen_s = parts
            .next()
            .and_then(|s| s.strip_prefix("gen="))
            .ok_or(ManifestError::InvalidFnHeader)?;
        let fn_s = parts
            .next()
            .and_then(|s| s.strip_prefix("fn=0x"))
            .ok_or(ManifestError::InvalidFnHeader)?;
        let kind_s = parts
            .next()
            .and_then(|s| s.strip_prefix("kind="))
            .ok_or(ManifestError::InvalidFnHeader)?;
        let eng_s = parts
            .next()
            .and_then(|s| s.strip_prefix("engine="))
            .ok_or(ManifestError::InvalidFnHeader)?;
        if parts.next().is_some() {
            return Err(ManifestError::InvalidFnHeader);
        }

        let generation = gen_s
            .parse::<u64>()
            .map_err(|_| ManifestError::InvalidFnHeader)?;
        let entry_va = u64::from_str_radix(fn_s, 16).map_err(|_| ManifestError::InvalidFnHeader)?;
        let kind = kind_s.parse::<FnRenderKind>()?;
        let engine = eng_s.parse::<RenderEngine>()?;

        Ok(Self {
            generation,
            entry_va,
            kind,
            engine,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest() -> Manifest {
        let mut idx_files = BTreeMap::new();
        idx_files.insert(
            "fn.tsv".to_string(),
            IdxEntry {
                name: "fn.tsv".to_string(),
                generation: 42,
                rows: 1893,
                sha256: Sha256::digest(b"fn-idx"),
            },
        );
        idx_files.insert(
            "str.tsv".to_string(),
            IdxEntry {
                name: "str.tsv".to_string(),
                generation: 41,
                rows: 512,
                sha256: Sha256::digest(b"str-idx"),
            },
        );
        Manifest {
            manifest_version: MANIFEST_VERSION,
            slice_sha256: SliceSha256::digest(b"slice"),
            generation: 42,
            claims_seq: 7,
            tier: IsolationTier::MicrovmStrict,
            app_fns: 1893,
            lib_fns: 2210,
            pseudocode_fns: 412,
            asm_fns: 1893,
            idx_files,
        }
    }

    #[test]
    fn manifest_roundtrip_and_footer() {
        let m = sample_manifest();
        let text = m.to_kv_string().unwrap();
        let parsed = Manifest::parse(&text).unwrap();
        assert_eq!(parsed, m);
        assert_eq!(
            m.format_footer(),
            "# lyse gen=42 tier=microvm-strict coverage: pseudocode 412/1893 app functions; 2210 library filtered; asm 1893/1893"
        );
    }

    #[test]
    fn manifest_rejects_unknown_duplicate_missing_and_traversal() {
        let m = sample_manifest();
        let base = m.to_kv_string().unwrap();

        let with_unknown = format!("{base}extra_key=123\n");
        assert_eq!(
            Manifest::parse(&with_unknown),
            Err(ManifestError::UnknownKey("extra_key".to_string()))
        );

        let with_dup = format!("{base}gen=43\n");
        assert_eq!(
            Manifest::parse(&with_dup),
            Err(ManifestError::DuplicateKey("gen".to_string()))
        );

        let with_traversal = format!("{base}idx.../etc=1:1:{}\n", Sha256::digest(b"x"));
        assert!(Manifest::parse(&with_traversal).is_err());

        let missing_tier = base
            .lines()
            .filter(|l| !l.starts_with("tier="))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            Manifest::parse(&missing_tier),
            Err(ManifestError::MissingRequiredKey("tier"))
        );
    }

    #[test]
    fn fn_file_header_roundtrip() {
        let h = FnFileHeader {
            generation: 42,
            entry_va: 0x401230,
            kind: FnRenderKind::C,
            engine: RenderEngine::Kuna,
        };
        let line = h.format_line();
        assert_eq!(line, "// lyse gen=42 fn=0x401230 kind=c engine=kuna");
        assert_eq!(FnFileHeader::parse_line(&line).unwrap(), h);
        assert!(
            FnFileHeader::parse_line("// lyse gen=42 fn=0x401230 kind=c engine=kuna extra")
                .is_err()
        );
    }
}
