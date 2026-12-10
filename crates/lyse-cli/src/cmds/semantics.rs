#![forbid(unsafe_code)]

//! Deterministic crypto / hash / algorithm and defensive memory-safety indexer.
//!
//! Scans cached function `asm`/`c` streams, `.rodata` references, import call edges,
//! and (on small/medium workspaces without cached renders) raw code bytes using pure
//! immediate-constant and instruction-pattern matching.
//!
//! Emits ONLY closed enum tags (`AlgoTag`, `AuditTag`), allowlisted safe import tokens,
//! and hex virtual addresses; zero raw target text ever reaches the output (INV-RED-6/7).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::path::Path;
use std::sync::OnceLock;

use lyse_proto::manifest::FnRenderKind;

use crate::cmds::rodata;
use crate::cmds::view::{read_exact_at, read_fresh_fn_file};
use crate::db::{FactsSchema, WorkspaceSnapshot, has, pick, sql_flags, sql_u64};
use crate::env::LyseEnv;
use crate::graph::SegInfo;

/// Closed set of recognized crypto, hash, checksum, PRNG, and structural patterns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AlgoTag {
    Xxhash64,
    Xxhash32,
    Murmur3,
    Siphash,
    Fnv1a,
    Splitmix64,
    Crc32,
    Crc32c,
    Adler32,
    Sha256,
    Sha1,
    Sha512,
    Md5,
    Chacha20,
    Blake2,
    AesSbox,
    AesNi,
    Tea,
    Xtea,
    Lcg,
    Rc4,
    SimdVector,
    JumpTable,
}

impl AlgoTag {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xxhash64 => "xxhash64",
            Self::Xxhash32 => "xxhash32",
            Self::Murmur3 => "murmur3",
            Self::Siphash => "siphash",
            Self::Fnv1a => "fnv1a",
            Self::Splitmix64 => "splitmix64",
            Self::Crc32 => "crc32",
            Self::Crc32c => "crc32c",
            Self::Adler32 => "adler32",
            Self::Sha256 => "sha256",
            Self::Sha1 => "sha1",
            Self::Sha512 => "sha512",
            Self::Md5 => "md5",
            Self::Chacha20 => "chacha20",
            Self::Blake2 => "blake2",
            Self::AesSbox => "aes-sbox",
            Self::AesNi => "aes-ni",
            Self::Tea => "tea",
            Self::Xtea => "xtea",
            Self::Lcg => "lcg",
            Self::Rc4 => "rc4",
            Self::SimdVector => "simd-vector",
            Self::JumpTable => "jump-table",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "xxhash64" => Some(Self::Xxhash64),
            "xxhash32" => Some(Self::Xxhash32),
            "murmur3" => Some(Self::Murmur3),
            "siphash" => Some(Self::Siphash),
            "fnv1a" => Some(Self::Fnv1a),
            "splitmix64" => Some(Self::Splitmix64),
            "crc32" => Some(Self::Crc32),
            "crc32c" => Some(Self::Crc32c),
            "adler32" => Some(Self::Adler32),
            "sha256" => Some(Self::Sha256),
            "sha1" => Some(Self::Sha1),
            "sha512" => Some(Self::Sha512),
            "md5" => Some(Self::Md5),
            "chacha20" => Some(Self::Chacha20),
            "blake2" => Some(Self::Blake2),
            "aes-sbox" => Some(Self::AesSbox),
            "aes-ni" => Some(Self::AesNi),
            "tea" => Some(Self::Tea),
            "xtea" => Some(Self::Xtea),
            "lcg" => Some(Self::Lcg),
            "rc4" => Some(Self::Rc4),
            "simd-vector" => Some(Self::SimdVector),
            "jump-table" => Some(Self::JumpTable),
            _ => None,
        }
    }

    /// Priority weight for ranking top algorithm hits (specific crypto/hash > generic).
    pub const fn weight(self) -> u32 {
        match self {
            Self::SimdVector | Self::JumpTable => 2,
            Self::Lcg | Self::Adler32 => 4,
            _ => 8,
        }
    }

    /// Structural tags that name no specific algorithm.
    pub const fn is_generic(self) -> bool {
        matches!(self, Self::SimdVector | Self::JumpTable)
    }
}

/// Closed set of defensive memory-safety and process-boundary audit tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuditTag {
    UnboundedCopy,
    CopySink,
    AllocMul,
    SignedCmpGuard,
    ProcessApi,
}

impl AuditTag {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnboundedCopy => "unbounded-copy",
            Self::CopySink => "copy-sink",
            Self::AllocMul => "alloc-mul",
            Self::SignedCmpGuard => "signed-cmp-guard",
            Self::ProcessApi => "process-api",
        }
    }

    /// Severity weight for ranking top audit hits.
    pub const fn weight(self) -> u32 {
        match self {
            Self::UnboundedCopy | Self::ProcessApi => 8,
            Self::AllocMul => 6,
            Self::SignedCmpGuard => 4,
            Self::CopySink => 2,
        }
    }
}

/// Semantic tags detected for a single function.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FnSemantics {
    pub va: u64,
    pub algos: Vec<AlgoTag>,
    pub audits: Vec<AuditTag>,
    /// Normalized closed API names called by this function (allowlisted libc/POSIX names only).
    pub apis: Vec<String>,
    /// Number of conditional guard / branch instructions seen in cached renders.
    pub guard_count: usize,
}

impl FnSemantics {
    pub fn is_empty(&self) -> bool {
        self.algos.is_empty() && self.audits.is_empty()
    }

    pub fn algo_score(&self) -> u32 {
        self.algos.iter().map(|t| t.weight()).sum()
    }

    /// Ranking key for algorithm hits, best first: the most specific tag, then the sum of
    /// specific tags, then generic (`simd-vector`/`jump-table`) tags, then VA. A function
    /// with any specific crypto/hash tag always outranks one with only generic tags.
    fn algo_rank(&self) -> (std::cmp::Reverse<(u32, u32, u32)>, u64) {
        let (mut best, mut specific, mut generic) = (0u32, 0u32, 0u32);
        for t in &self.algos {
            if t.is_generic() {
                generic += t.weight();
            } else {
                best = best.max(t.weight());
                specific += t.weight();
            }
        }
        (std::cmp::Reverse((best, specific, generic)), self.va)
    }

    pub fn audit_score(&self) -> u32 {
        self.audits.iter().map(|t| t.weight()).sum()
    }

    pub fn algo_csv(&self) -> String {
        self.algos
            .iter()
            .map(|t| t.as_str())
            .collect::<Vec<_>>()
            .join(",")
    }

    pub fn audit_csv(&self) -> String {
        self.audits
            .iter()
            .map(|t| t.as_str())
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// Workspace-wide semantic index keyed by function entry VA.
#[derive(Debug, Clone, Default)]
pub struct WorkspaceSemantics {
    pub by_fn: BTreeMap<u64, FnSemantics>,
}

impl WorkspaceSemantics {
    pub fn get(&self, va: u64) -> Option<&FnSemantics> {
        self.by_fn.get(&va)
    }

    /// Union the algorithm tags of `other` into this index per function VA, keeping each
    /// function's audit tags, API names, and guard count.
    pub fn merge_algos(&mut self, other: WorkspaceSemantics) {
        for (va, o) in other.by_fn {
            if o.algos.is_empty() {
                continue;
            }
            let e = self.by_fn.entry(va).or_insert_with(|| FnSemantics {
                va,
                ..FnSemantics::default()
            });
            e.algos.extend(o.algos);
            e.algos.sort_unstable();
            e.algos.dedup();
        }
    }

    /// Top `limit` functions with algorithm hits, highest specificity first.
    pub fn top_algo_fns(&self, limit: usize) -> Vec<&FnSemantics> {
        let mut hits: Vec<&FnSemantics> = self
            .by_fn
            .values()
            .filter(|s| !s.algos.is_empty())
            .collect();
        hits.sort_by_key(|s| s.algo_rank());
        hits.truncate(limit);
        hits
    }

    /// Top `limit` functions with audit hints, highest severity first.
    pub fn top_audit_fns(&self, limit: usize) -> Vec<&FnSemantics> {
        let mut hits: Vec<&FnSemantics> = self
            .by_fn
            .values()
            .filter(|s| !s.audits.is_empty())
            .collect();
        hits.sort_by_key(|s| (std::cmp::Reverse(s.audit_score()), s.va));
        hits.truncate(limit);
        hits
    }

    /// One-line `algo:` summary for `lyse status`, or `None` if empty.
    pub fn format_status_algo(&self, limit: usize) -> Option<String> {
        let top = self.top_algo_fns(limit);
        if top.is_empty() {
            return None;
        }
        let items: Vec<String> = top
            .iter()
            .map(|s| format!("0x{:x}[{}]", s.va, s.algo_csv()))
            .collect();
        Some(format!("algo: {}", items.join(" ")))
    }

    /// One-line `audit_hints:` summary for `lyse status`, or `None` if empty.
    pub fn format_status_audit(&self, limit: usize) -> Option<String> {
        let top = self.top_audit_fns(limit);
        if top.is_empty() {
            return None;
        }
        let items: Vec<String> = top
            .iter()
            .map(|s| format!("0x{:x}[{}]", s.va, s.audit_csv()))
            .collect();
        Some(format!("audit_hints: {}", items.join(" ")))
    }
}

/// Identify a well-known algorithm constant directly (used by `query consts 0xIMM`).
pub fn algo_for_imm(v: u64) -> Option<AlgoTag> {
    match v {
        0x9e37_79b1_85eb_ca87
        | 0xc2b2_ae3d_27d4_eb4f
        | 0x1656_67b1_9e37_79f9
        | 0x85eb_ca77_c2b2_ae63
        | 0x27d4_eb2f_1656_67c5 => Some(AlgoTag::Xxhash64),
        0x9e37_79b1 | 0x85eb_ca77 | 0xc2b2_ae3d => Some(AlgoTag::Xxhash32),
        0xcc9e_2d51
        | 0x1b87_3593
        | 0x85eb_ca6b
        | 0xc2b2_ae35
        | 0xff51_afd7_ed55_8ccd
        | 0xc4ce_b9fe_1a85_ec53
        | 0x87c3_7b91_1142_53d5
        | 0x4cf5_ad43_2745_937f => Some(AlgoTag::Murmur3),
        0x736f_6d65_7073_6575
        | 0x646f_7261_6e64_6f6d
        | 0x6c79_6765_6e65_7261
        | 0x7465_6462_7974_6573 => Some(AlgoTag::Siphash),
        0x811c_9dc5 | 0x0100_0193 | 0xcbf2_9ce4_8422_2325 | 0x0000_0100_0000_01b3 => {
            Some(AlgoTag::Fnv1a)
        }
        0x9e37_79b9_7f4a_7c15 | 0xbf58_476d_1ce4_e5b9 | 0x94d0_49bb_1331_11eb => {
            Some(AlgoTag::Splitmix64)
        }
        0xedb8_8320 | 0x04c1_1db7 => Some(AlgoTag::Crc32),
        0x82f6_3b78 | 0x1edc_6f41 => Some(AlgoTag::Crc32c),
        0xfff1 => Some(AlgoTag::Adler32),
        0x6a09_e667 | 0x428a_2f98 => Some(AlgoTag::Sha256),
        0x6745_2301 | 0x5a82_7999 => Some(AlgoTag::Sha1),
        0x6a09_e667_f3bc_c908 | 0x428a_2f98_d728_ae22 => Some(AlgoTag::Sha512),
        BLAKE2B_512_H0 | BLAKE2B_256_H0 | 0x6b08_e647 => Some(AlgoTag::Blake2),
        0xd76a_a478 | 0xe8c7_b756 => Some(AlgoTag::Md5),
        0x6170_7865 | 0x3320_646e => Some(AlgoTag::Chacha20),
        0x9e37_79b9 => Some(AlgoTag::Tea),
        0x0019_660d
        | 0x3c6e_f35f
        | 0x0000_0005_deec_e66d
        | 0x5851_f42d_4c95_7f2d
        | 0x1405_7b7e_f767_814f
        | 0x2545_f491_4f6c_dd1d
        | 0x2545_f491
        | 0x41c6_4e6d => Some(AlgoTag::Lcg),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Pure function-level semantic analyzer
// ---------------------------------------------------------------------------

const UNBOUNDED_COPY_APIS: &[&str] = &["strcpy", "strcat", "sprintf", "gets", "vsprintf"];
const COPY_SINK_APIS: &[&str] = &[
    "memcpy", "memmove", "strncpy", "read", "recv", "recvfrom", "pread",
];
const ALLOC_APIS: &[&str] = &["malloc", "calloc", "realloc"];
const PROCESS_APIS: &[&str] = &[
    "system",
    "popen",
    "execve",
    "execvp",
    "execv",
    "execvpe",
    "execl",
    "execlp",
    "execle",
    "posix_spawn",
    "posix_spawnp",
];

/// Normalize an import / libc token name to a closed lowercase base name, returning it
/// ONLY when it belongs to one of the audited defensive API families.
fn normalize_audit_api(raw: &str) -> Option<&'static str> {
    let mut n = raw.trim_start_matches('_').to_ascii_lowercase();
    if let Some(rest) = n.strip_prefix("isoc99_") {
        n = rest.to_string();
    }
    if let Some(rest) = n.strip_suffix("_chk") {
        n = rest.to_string();
    }
    for group in [
        UNBOUNDED_COPY_APIS,
        COPY_SINK_APIS,
        ALLOC_APIS,
        PROCESS_APIS,
    ] {
        if let Some(&exact) = group.iter().find(|&&name| name == n) {
            return Some(exact);
        }
    }
    None
}

/// Inputs to the pure function-level semantic analyzer.
#[derive(Debug, Default)]
pub struct FnEvidence<'a> {
    pub asm: Option<&'a str>,
    pub c: Option<&'a str>,
    pub flags: u32,
    pub imports: &'a [String],
    pub rodata_tags: &'a [&'a str],
    pub extra_imms64: &'a [u64],
    pub extra_imms32: &'a [u32],
}

/// Analyze a single function from its cached `asm`/`c` streams, `fn.flags`, imported
/// API safe tokens, `.rodata` tags, and optional raw byte constants.
pub fn analyze_function(va: u64, ev: &FnEvidence<'_>) -> FnSemantics {
    let mut imms64: HashSet<u64> = ev.extra_imms64.iter().copied().collect();
    let mut imms32: HashSet<u32> = ev.extra_imms32.iter().copied().collect();
    for &v in ev.extra_imms64 {
        if let Ok(w) = u32::try_from(v) {
            imms32.insert(w);
        }
    }
    for &w in ev.extra_imms32 {
        imms64.insert(u64::from(w));
    }

    let mut apis: BTreeSet<&'static str> = BTreeSet::new();
    for imp in ev.imports {
        if let Some(norm) = normalize_audit_api(imp) {
            apis.insert(norm);
        }
    }

    let mut simd_count = 0usize;
    let mut has_aes_ni = false;
    let mut has_sha256_ni = false;
    let mut has_sha1_ni = false;
    let mut has_crc32_insn = false;
    let mut has_indirect_jmp = false;
    let mut has_loop = (ev.flags & lyse_proto::FN_FLAG_LOOP) != 0;
    let mut has_mul_before_call = false;
    let mut saw_mul = false;
    let mut has_signed_jmp = false;
    let mut guard_count = 0usize;
    let mut has_shift_4 = false;
    let mut has_shift_5 = false;
    let mut has_shift_11 = false;
    let mut has_byte_swap_ops = 0usize;

    if let Some(asm_text) = ev.asm {
        let mut seen_labels: HashSet<&str> = HashSet::new();
        for (idx, raw_line) in asm_text.lines().enumerate() {
            let trimmed = raw_line.trim();
            if (idx == 0 && trimmed.starts_with("// lyse gen="))
                || trimmed.is_empty()
                || trimmed.starts_with("//")
                || trimmed.starts_with(';')
            {
                continue;
            }
            if let Some(lbl) = trimmed.strip_suffix(':')
                && !lbl.contains(' ')
            {
                seen_labels.insert(lbl);
                continue;
            }
            let body = strip_asm_addr_prefix(trimmed);
            extract_immediates_from_line(body, &mut imms64, &mut imms32);

            let lower = body.to_ascii_lowercase();
            let mut parts = lower.split_whitespace();
            let Some(mnem) = parts.next() else {
                continue;
            };
            let ops = lower[mnem.len()..].trim();

            if is_simd_mnemonic(mnem, ops) {
                simd_count += 1;
            }
            if matches!(
                mnem,
                "aesenc"
                    | "aesenclast"
                    | "aesdec"
                    | "aesdeclast"
                    | "aesimc"
                    | "aeskeygenassist"
                    | "vaesenc"
                    | "vaesenclast"
                    | "vaesdec"
                    | "vaesdeclast"
                    | "aese"
                    | "aesd"
                    | "aesmc"
            ) {
                has_aes_ni = true;
            }
            if matches!(
                mnem,
                "sha256rnds2" | "sha256msg1" | "sha256msg2" | "sha256h" | "sha256h2"
            ) {
                has_sha256_ni = true;
            }
            if matches!(
                mnem,
                "sha1rnds4" | "sha1msg1" | "sha1msg2" | "sha1nexte" | "sha1c" | "sha1p" | "sha1m"
            ) {
                has_sha1_ni = true;
            }
            if matches!(
                mnem,
                "crc32"
                    | "crc32b"
                    | "crc32h"
                    | "crc32w"
                    | "crc32x"
                    | "crc32cb"
                    | "crc32ch"
                    | "crc32cw"
                    | "crc32cx"
            ) {
                has_crc32_insn = true;
            }
            if is_indirect_jump(mnem, ops) {
                has_indirect_jmp = true;
            }
            if matches!(mnem, "imul" | "mul" | "smull" | "umull" | "madd") {
                saw_mul = true;
            }
            if matches!(mnem, "call" | "bl" | "blr") {
                if saw_mul {
                    has_mul_before_call = true;
                }
                // Detect calls to allowlisted audited APIs mentioned directly in asm.
                for tok in ops.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_')) {
                    if let Some(norm) = normalize_audit_api(tok) {
                        apis.insert(norm);
                    }
                }
            }
            if is_cond_branch_mnemonic(mnem) {
                guard_count += 1;
                if is_signed_branch_mnemonic(mnem) {
                    has_signed_jmp = true;
                }
                if seen_labels
                    .iter()
                    .any(|l| ops.contains(&l.to_ascii_lowercase()))
                {
                    has_loop = true;
                }
                // Backward branch heuristic: compare line address to branch target if hex.
                if let (Some(cur_va), Some(tgt_va)) =
                    (parse_line_addr(trimmed), parse_first_hex(ops))
                    && tgt_va < cur_va
                {
                    has_loop = true;
                }
            }
            if matches!(mnem, "jmp" | "b")
                && let (Some(cur_va), Some(tgt_va)) =
                    (parse_line_addr(trimmed), parse_first_hex(ops))
                && tgt_va < cur_va
            {
                has_loop = true;
            }
            if matches!(mnem, "shl" | "sal" | "lsl") && ends_with_shift(ops, 4) {
                has_shift_4 = true;
            }
            if matches!(mnem, "shr" | "sar" | "lsr") && ends_with_shift(ops, 5) {
                has_shift_5 = true;
            }
            if matches!(mnem, "shr" | "sar" | "lsr") && ends_with_shift(ops, 11) {
                has_shift_11 = true;
            }
            if matches!(mnem, "movzx" | "ldrb" | "strb" | "xchg") {
                has_byte_swap_ops += 1;
            }
        }
    }

    let mut has_c_mul = false;
    let mut has_c_signed_guard = false;
    let mut has_c_switch = false;
    if let Some(c_text) = ev.c {
        let mut saw_signed_type = false;
        for (idx, raw_line) in c_text.lines().enumerate() {
            let trimmed = raw_line.trim();
            if (idx == 0 && trimmed.starts_with("// lyse gen="))
                || trimmed.is_empty()
                || trimmed.starts_with("//")
            {
                continue;
            }
            extract_immediates_from_line(trimmed, &mut imms64, &mut imms32);

            if trimmed.contains("for (")
                || trimmed.contains("for(")
                || trimmed.contains("while (")
                || trimmed.contains("while(")
                || trimmed.starts_with("do ")
                || trimmed == "do {"
            {
                has_loop = true;
            }
            if trimmed.contains("switch (") || trimmed.contains("switch(") {
                has_c_switch = true;
            }
            if trimmed.contains("<< 4") || trimmed.contains("<<4") {
                has_shift_4 = true;
            }
            if trimmed.contains(">> 5") || trimmed.contains(">>5") {
                has_shift_5 = true;
            }
            if trimmed.contains(">> 11") || trimmed.contains(">>11") || trimmed.contains(">> 0xb") {
                has_shift_11 = true;
            }
            if trimmed.contains("[")
                && (trimmed.contains("& 0xff")
                    || trimmed.contains("& 255")
                    || trimmed.contains("uint8_t")
                    || trimmed.contains("byte"))
            {
                has_byte_swap_ops += 1;
            }
            if has_signed_c_type(trimmed) {
                saw_signed_type = true;
            }
            if is_c_cond_line(trimmed) {
                guard_count += 1;
                if trimmed.contains("< 0")
                    || trimmed.contains("<= 0")
                    || trimmed.contains("<0")
                    || trimmed.contains("<=0")
                    || (saw_signed_type && (trimmed.contains('<') || trimmed.contains('>')))
                {
                    has_c_signed_guard = true;
                }
            }
            // Detect direct calls to audited libc APIs in C text (closed allowlist only).
            for call_name in extract_c_call_names(trimmed) {
                if let Some(norm) = normalize_audit_api(call_name) {
                    apis.insert(norm);
                    if ALLOC_APIS.contains(&norm) && (has_c_mul || line_has_arith_mul(trimmed)) {
                        has_mul_before_call = true;
                    }
                }
            }
            if line_has_arith_mul(trimmed) {
                has_c_mul = true;
            }
        }
    }

    // Also inspect rodata tags supplied from `rodata::crypto_tags`.
    let has_ro = |label: &str| ev.rodata_tags.contains(&label);
    let has64 = |v: u64| imms64.contains(&v);
    let has32 = |v: u32| imms32.contains(&v);

    let mut algos: BTreeSet<AlgoTag> = BTreeSet::new();

    // Hashes & crypto primitives.
    let is_xxhash64 = has64(0x9e37_79b1_85eb_ca87)
        || has64(0xc2b2_ae3d_27d4_eb4f)
        || has64(0x1656_67b1_9e37_79f9)
        || has64(0x85eb_ca77_c2b2_ae63)
        || has64(0x27d4_eb2f_1656_67c5);
    if is_xxhash64 {
        algos.insert(AlgoTag::Xxhash64);
    } else if has32(0x9e37_79b1) || has32(0x85eb_ca77) || has32(0xc2b2_ae3d) {
        algos.insert(AlgoTag::Xxhash32);
    }

    if has32(0xcc9e_2d51)
        || has32(0x1b87_3593)
        || has32(0x85eb_ca6b)
        || has32(0xc2b2_ae35)
        || has64(0xff51_afd7_ed55_8ccd)
        || has64(0xc4ce_b9fe_1a85_ec53)
        || has64(0x87c3_7b91_1142_53d5)
        || has64(0x4cf5_ad43_2745_937f)
    {
        algos.insert(AlgoTag::Murmur3);
    }

    if has64(0x736f_6d65_7073_6575)
        || has64(0x646f_7261_6e64_6f6d)
        || has64(0x6c79_6765_6e65_7261)
        || has64(0x7465_6462_7974_6573)
        || has_ro("siphash-iv")
    {
        algos.insert(AlgoTag::Siphash);
    }

    if has32(0x811c_9dc5)
        || has32(0x0100_0193)
        || has64(0xcbf2_9ce4_8422_2325)
        || has64(0x0000_0100_0000_01b3)
    {
        algos.insert(AlgoTag::Fnv1a);
    }

    let is_splitmix64 = has64(0x9e37_79b9_7f4a_7c15)
        || has64(0xbf58_476d_1ce4_e5b9)
        || has64(0x94d0_49bb_1331_11eb);
    if is_splitmix64 {
        algos.insert(AlgoTag::Splitmix64);
    }

    if has32(0xedb8_8320) || has32(0x04c1_1db7) || has_ro("crc32-table") || has_ro("crc32-poly") {
        algos.insert(AlgoTag::Crc32);
    }

    if has32(0x82f6_3b78) || has32(0x1edc_6f41) || has_ro("crc32c-table") || has_crc32_insn {
        algos.insert(AlgoTag::Crc32c);
    }

    if has32(0xfff1) && has_loop {
        algos.insert(AlgoTag::Adler32);
    }

    let is_blake2 = has_ro("blake2-sigma")
        || has64(BLAKE2B_512_H0)
        || has64(BLAKE2B_256_H0)
        || has32(BLAKE2S_256_H0)
        || (has64(0x6a09_e667_f3bc_c908)
            && (has32(0x0101_0000) || has32(0x0101_0020) || has32(0x0101_0040)))
        || (has32(0x6a09_e667)
            && has32(0xbb67_ae85)
            && has32(0x3c6e_f372)
            && (has32(0x0101_0000) || has32(0x0101_0020)));
    if is_blake2 {
        algos.insert(AlgoTag::Blake2);
    }

    if has32(0x428a_2f98)
        || has_ro("sha256-k")
        || has_ro("sha256-iv")
        || has_sha256_ni
        || (has32(0x6a09_e667) && !is_blake2)
    {
        algos.insert(AlgoTag::Sha256);
    }

    if has32(0x5a82_7999)
        || has_sha1_ni
        || (has32(0x6745_2301)
            && (has32(0x6ed9_eba1)
                || has32(0x8f1b_bcdc)
                || has32(0xca62_c1d6)
                || has32(0xc3d2_e1f0)))
    {
        algos.insert(AlgoTag::Sha1);
    }

    if has64(0x428a_2f98_d728_ae22)
        || has_ro("sha512-k")
        || (has64(0x6a09_e667_f3bc_c908) && !is_blake2)
    {
        algos.insert(AlgoTag::Sha512);
    }

    if has32(0xd76a_a478)
        || has32(0xe8c7_b756)
        || has_ro("md5-t")
        || (has32(0x6745_2301)
            && has32(0xefcd_ab89)
            && has32(0x98ba_dcfe)
            && has32(0x1032_5476)
            && !algos.contains(&AlgoTag::Sha1))
    {
        algos.insert(AlgoTag::Md5);
    }

    if has32(0x6170_7865) || has32(0x3320_646e) || has_ro("chacha-sigma") || has_ro("chacha-tau") {
        algos.insert(AlgoTag::Chacha20);
    }

    if has_ro("aes-sbox") || has_ro("aes-inv-sbox") {
        algos.insert(AlgoTag::AesSbox);
    }
    if has_aes_ni {
        algos.insert(AlgoTag::AesNi);
    }

    // TEA / XTEA: exact 32-bit golden ratio delta `0x9e3779b9` + shifts (4 and 5),
    // explicitly distinct from `xxhash64` (`0x9e3779b185ebca87`), `xxhash32` (`0x9e3779b1`),
    // and `splitmix64` (`0x9e3779b97f4a7c15`).
    if has32(0x9e37_79b9) && !is_splitmix64 && (has_shift_4 && has_shift_5) {
        if has_shift_11 {
            algos.insert(AlgoTag::Xtea);
        } else {
            algos.insert(AlgoTag::Tea);
        }
    }

    if has32(0x0019_660d)
        || has32(0x3c6e_f35f)
        || has64(0x0000_0005_deec_e66d)
        || has64(0x5851_f42d_4c95_7f2d)
        || has64(0x1405_7b7e_f767_814f)
        || has64(0x2545_f491_4f6c_dd1d)
        || has32(0x2545_f491)
        || has32(0x41c6_4e6d)
        || (has32(0x0003_43fd) && has32(0x0026_9ec3))
    {
        algos.insert(AlgoTag::Lcg);
    }

    if has_loop && has32(0x100) && has32(0xff) && has_byte_swap_ops >= 2 {
        algos.insert(AlgoTag::Rc4);
    }

    if simd_count >= 8 {
        algos.insert(AlgoTag::SimdVector);
    }

    if (ev.flags & lyse_proto::FN_FLAG_SWITCH) != 0 || has_indirect_jmp || has_c_switch {
        algos.insert(AlgoTag::JumpTable);
    }

    // Defensive memory-safety & process-boundary audit patterns.
    let mut audits: BTreeSet<AuditTag> = BTreeSet::new();
    let has_unbounded = apis.iter().any(|a| UNBOUNDED_COPY_APIS.contains(a));
    let has_copy = apis.iter().any(|a| COPY_SINK_APIS.contains(a));
    let has_alloc = apis.iter().any(|a| ALLOC_APIS.contains(a));
    let has_process = apis.iter().any(|a| PROCESS_APIS.contains(a));

    if has_unbounded {
        audits.insert(AuditTag::UnboundedCopy);
    }
    if has_copy {
        audits.insert(AuditTag::CopySink);
    }
    if has_alloc && has_mul_before_call {
        audits.insert(AuditTag::AllocMul);
    }
    if (has_unbounded || has_copy || has_alloc) && (has_signed_jmp || has_c_signed_guard) {
        audits.insert(AuditTag::SignedCmpGuard);
    }
    if has_process {
        audits.insert(AuditTag::ProcessApi);
    }

    FnSemantics {
        va,
        algos: algos.into_iter().collect(),
        audits: audits.into_iter().collect(),
        apis: apis.into_iter().map(str::to_string).collect(),
        guard_count,
    }
}

// ---------------------------------------------------------------------------
// Workspace-wide & single-function scanners
// ---------------------------------------------------------------------------

/// Cap full-workspace scan on huge snapshots so `lyse status` stays within G-READ latency.
const MAX_FULL_SCAN_FNS: u64 = 2_000;
/// Cap raw code-byte scanning to small/medium binaries without cached renders.
const MAX_CODE_SCAN_FNS: usize = 512;
const MAX_CODE_SCAN_FN_BYTES: u64 = 65_536;
/// Cap cached `fn/` files read during one workspace scan.
const MAX_CACHED_FN_FILES: usize = 512;
/// Cap unique `.rodata` data_refs read during one workspace scan.
const MAX_RODATA_SCAN_REFS: usize = 256;

/// Strong 64-bit / 32-bit constants safe to scan in raw code or `.rodata` bytes (LE/BE).
const RAW_CONSTS_64: &[u64] = &[
    0x9e37_79b1_85eb_ca87,
    0xc2b2_ae3d_27d4_eb4f,
    0x1656_67b1_9e37_79f9,
    0x85eb_ca77_c2b2_ae63,
    0x27d4_eb2f_1656_67c5,
    0xff51_afd7_ed55_8ccd,
    0xc4ce_b9fe_1a85_ec53,
    0x736f_6d65_7073_6575,
    0x646f_7261_6e64_6f6d,
    0xcbf2_9ce4_8422_2325,
    0x0000_0100_0000_01b3,
    0x9e37_79b9_7f4a_7c15,
    0xbf58_476d_1ce4_e5b9,
    0x94d0_49bb_1331_11eb,
    0x6a09_e667_f3bc_c908,
    0x428a_2f98_d728_ae22,
    0x5851_f42d_4c95_7f2d,
    0x2545_f491_4f6c_dd1d,
    0x0000_0005_deec_e66d,
    0x87c3_7b91_1142_53d5,
    0x4cf5_ad43_2745_937f,
    0x6c79_6765_6e65_7261,
    0x7465_6462_7974_6573,
    BLAKE2B_512_H0,
    BLAKE2B_256_H0,
];

/// BLAKE2b-512 / BLAKE2b-256 unkeyed `h[0]` (`IV[0] ^ 0x0101_00{40,20}`) as compilers fold it.
const BLAKE2B_512_H0: u64 = 0x6a09_e667_f2bd_c948;
const BLAKE2B_256_H0: u64 = 0x6a09_e667_f2bd_c928;
/// BLAKE2s-256 unkeyed `h[0]` (`IV[0] ^ 0x0101_0020`).
const BLAKE2S_256_H0: u32 = 0x6b08_e647;

const RAW_CONSTS_32: &[u32] = &[
    0x9e37_79b1,
    0x85eb_ca77,
    0xc2b2_ae3d,
    0xcc9e_2d51,
    0x1b87_3593,
    0x85eb_ca6b,
    0xc2b2_ae35,
    0x811c_9dc5,
    0x0100_0193,
    0xedb8_8320,
    0x04c1_1db7,
    0x82f6_3b78,
    0x1edc_6f41,
    0x6a09_e667,
    0x428a_2f98,
    0x5a82_7999,
    0xd76a_a478,
    0x6170_7865,
    0x3320_646e,
    0x0019_660d,
    0x3c6e_f35f,
    0x2545_f491,
    0x41c6_4e6d,
    0xe8c7_b756,
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
    0x6ed9_eba1,
    0x8f1b_bcdc,
    0xca62_c1d6,
    0xbb67_ae85,
    0x3c6e_f372,
    BLAKE2S_256_H0,
];

// ---------------------------------------------------------------------------
// AArch64 split-immediate (`movz`/`movn` + `movk`) constant decoder
// ---------------------------------------------------------------------------

/// Target formats whose code is AArch64.
const AARCH64_FORMATS: &[&str] = &["elf-aarch64", "macho-arm64", "macho-arm64e"];

/// `true` for `meta.format` values of AArch64 targets.
pub(crate) fn is_aarch64_format(format: Option<&str>) -> bool {
    format.is_some_and(|f| AARCH64_FORMATS.contains(&f))
}

/// `meta.format` of the workspace, when recorded.
pub(crate) fn workspace_format(snap: &WorkspaceSnapshot) -> Option<String> {
    snap.facts
        .query_row("SELECT value FROM meta WHERE key = 'format'", [], |r| {
            r.get(0)
        })
        .ok()
}

/// A `movk` continues a register's sequence only within this many instructions of the
/// previous `movz`/`movn`/`movk` on that register...
const MOV_LINK_MAX: u32 = 16;
/// ...and within this many instructions of the sequence's `movz`/`movn`, so the value a
/// `movk` completes depends only on the `MOV_SPAN_MAX` words before it. That bound lets
/// [`scan_aarch64_mov_imms_chunk`] skip whole blocks and still decode exactly.
const MOV_SPAN_MAX: u32 = 64;
/// Words per prefilter block; one block of lookback primes the register state.
const MOV_BLOCK_WORDS: usize = MOV_SPAN_MAX as usize;

/// One constant built by a `movz`/`movn` (+ `movk`) sequence in AArch64 code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MovImm {
    /// VA of the sequence's first instruction (its `movz`/`movn`).
    pub va: u64,
    /// Register value after the latest instruction of the sequence.
    pub val: u64,
    /// `x` register (64-bit) rather than `w` (32-bit).
    pub is64: bool,
    /// Bit `i` set when halfword `i` was written by the sequence.
    pub lanes: u8,
}

/// Per-register state of the linear `movz`/`movn`/`movk` decoder (`x0..x30`).
struct MovDecoder {
    val: [u64; 31],
    start: [u32; 31],
    last: [u32; 31],
    lanes: [u8; 31],
    /// Bit `rd` set while register `rd` holds a known sequence value.
    active: u32,
}

impl MovDecoder {
    const fn new() -> Self {
        Self {
            val: [0; 31],
            start: [0; 31],
            last: [0; 31],
            lanes: [0; 31],
            active: 0,
        }
    }

    /// Feed instruction word `w` at word index `idx`. Returns `(start index, value,
    /// is64, lanes)` when a `movk` extends a sequence, or for a lone `movz`/`movn` when
    /// `singles` is set. Unconditional branches (`b`, `bl`, `br`, `blr`, `ret`, and
    /// their pointer-authenticated forms) end every sequence, so constants never bleed
    /// across function boundaries.
    #[inline(always)]
    fn step(&mut self, idx: u32, w: u32, singles: bool) -> Option<(u32, u64, bool, u8)> {
        if (w & 0x1f80_0000) == 0x1280_0000 {
            let is64 = w >> 31 != 0;
            let opc = (w >> 29) & 3;
            let hw = (w >> 21) & 3;
            let rd = (w & 31) as usize;
            // `xzr`/`wzr`, the unallocated `opc=01`, and 32-bit `hw >= 2` decode to nothing.
            if rd == 31 || opc == 1 || (!is64 && hw > 1) {
                return None;
            }
            let shift = hw * 16;
            let imm = u64::from((w >> 5) & 0xffff) << shift;
            let width = if is64 { u64::MAX } else { 0xffff_ffff };
            let bit = 1u32 << rd;
            let lane = 1u8 << hw;
            if opc != 3 {
                // MOVN (`opc=00`) or MOVZ (`opc=10`) starts a sequence.
                let v = if opc == 0 { !imm & width } else { imm };
                self.val[rd] = v;
                self.start[rd] = idx;
                self.last[rd] = idx;
                self.lanes[rd] = lane;
                self.active |= bit;
                return singles.then_some((idx, v, is64, lane));
            }
            // MOVK keeps the other halfwords; a `w` destination zeroes bits 32..64.
            if self.active & bit == 0
                || idx - self.last[rd] > MOV_LINK_MAX
                || idx - self.start[rd] >= MOV_SPAN_MAX
            {
                self.active &= !bit;
                return None;
            }
            let mut v = (self.val[rd] & !(0xffffu64 << shift)) | imm;
            let mut lanes = self.lanes[rd] | lane;
            if !is64 {
                v &= 0xffff_ffff;
                lanes &= 0b11;
            }
            self.val[rd] = v;
            self.last[rd] = idx;
            self.lanes[rd] = lanes;
            return Some((self.start[rd], v, is64, lanes));
        }
        if (w & 0x7c00_0000) == 0x1400_0000 || (w & 0xfe00_0000) == 0xd600_0000 {
            self.active = 0;
        }
        None
    }
}

/// Every constant built by `movz`/`movn` (+ `movk`) sequences in little-endian AArch64
/// `code` mapped at `base_va` (4-byte aligned). See [`scan_aarch64_mov_imms_chunk`].
pub(crate) fn scan_aarch64_mov_imms(
    code: &[u8],
    base_va: u64,
    singles: bool,
    emit: impl FnMut(MovImm),
) {
    scan_aarch64_mov_imms_chunk(code, base_va, 0, singles, emit);
}

/// Linear `movz`/`movn`/`movk` decoder over the instruction words of `code` (mapped at
/// `base_va`), calling `emit` for each `movk` that extends a live sequence (the value
/// then spans two or more halfwords) and, when `singles` is set, for each lone
/// `movz`/`movn` too. Words before word index `emit_from` only prime register state, so
/// a caller reading code in chunks overlaps them by [`MOV_BLOCK_WORDS`] words and gets
/// exactly the hits of one pass over the whole range.
///
/// A vectorized prefilter skips every [`MOV_BLOCK_WORDS`]-word block without a `movk`
/// (or any move-wide when `singles`); a hit block is decoded with one block of lookback,
/// which is exact because a sequence spans fewer than [`MOV_SPAN_MAX`] words. The loop
/// allocates nothing.
pub(crate) fn scan_aarch64_mov_imms_chunk(
    code: &[u8],
    base_va: u64,
    emit_from: usize,
    singles: bool,
    mut emit: impl FnMut(MovImm),
) {
    let (words, _) = code.as_chunks::<4>();
    // MOVK of either width, or any move-wide instruction.
    let (mask, want) = if singles {
        (0x1f80_0000u32, 0x1280_0000u32)
    } else {
        (0x7f80_0000u32, 0x7280_0000u32)
    };
    let mut dec = MovDecoder::new();
    let mut decoded_to = 0usize;
    let mut b0 = emit_from / MOV_BLOCK_WORDS * MOV_BLOCK_WORDS;
    while b0 < words.len() {
        let b1 = (b0 + MOV_BLOCK_WORDS).min(words.len());
        let mut any = 0u32;
        for w in &words[b0..b1] {
            any |= u32::from((u32::from_le_bytes(*w) & mask) == want);
        }
        if any != 0 {
            let from = b0.saturating_sub(MOV_BLOCK_WORDS);
            if from > decoded_to {
                dec.active = 0;
                decoded_to = from;
            }
            for (i, w) in words.iter().enumerate().take(b1).skip(decoded_to) {
                let Some((start, val, is64, lanes)) =
                    dec.step(i as u32, u32::from_le_bytes(*w), singles)
                else {
                    continue;
                };
                if i >= emit_from {
                    emit(MovImm {
                        va: base_va.wrapping_add(u64::from(start) * 4),
                        val,
                        is64,
                        lanes,
                    });
                }
            }
            decoded_to = b1;
        }
        b0 = b1;
    }
}

/// `RAW_CONSTS_64` and `RAW_CONSTS_32` as hash sets, built once per process.
fn raw_const_sets() -> &'static (HashSet<u64>, HashSet<u32>) {
    static SETS: OnceLock<(HashSet<u64>, HashSet<u32>)> = OnceLock::new();
    SETS.get_or_init(|| {
        (
            RAW_CONSTS_64.iter().copied().collect(),
            RAW_CONSTS_32.iter().copied().collect(),
        )
    })
}

/// Map a decoded multi-halfword `mov` constant onto the raw-constant sets; returns the
/// matching evidence. Lone `movz`/`movn` values (one halfword) never match.
fn mov_imm_evidence(m: &MovImm) -> Option<LargeEvidence> {
    if m.lanes.count_ones() < 2 {
        return None;
    }
    let (set64, set32) = raw_const_sets();
    if m.is64 && set64.contains(&m.val) {
        return Some(LargeEvidence::Imm64(m.val));
    }
    u32::try_from(m.val)
        .ok()
        .filter(|w| set32.contains(w))
        .map(LargeEvidence::Imm32)
}

/// Every raw constant that AArch64 `movz`/`movn` + `movk` sequences in `code` build.
fn scan_mov_imm_constants(code: &[u8], base_va: u64, out64: &mut Vec<u64>, out32: &mut Vec<u32>) {
    scan_aarch64_mov_imms(code, base_va, false, |m| match mov_imm_evidence(&m) {
        Some(LargeEvidence::Imm64(c)) => out64.push(c),
        Some(LargeEvidence::Imm32(c)) => out32.push(c),
        _ => {}
    });
}

/// Scan a single function thoroughly (used by `lyse dossier 0xVA`).
pub fn scan_function(env: &LyseEnv, snap: &WorkspaceSnapshot, va: u64) -> FnSemantics {
    let schema = FactsSchema::load(&snap.facts);
    let flags = snap
        .facts
        .query_row(
            &format!(
                "SELECT {} FROM fn f WHERE f.entry_va = ?1",
                schema.flags_expr("f")
            ),
            [va as i64],
            |r| Ok(sql_flags(r.get::<_, Option<i64>>(0)?)),
        )
        .unwrap_or(0);
    let asm = read_fresh_fn_file(&snap.ws_dir, va, FnRenderKind::Asm, 0).map(|(_, c)| c);
    let c = read_fresh_fn_file(&snap.ws_dir, va, FnRenderKind::C, 0).map(|(_, c)| c);

    // Load imports called directly or via 1-hop PLT thunk.
    let mut imports = Vec::new();
    if let Ok(Some(ctx)) = snap.load_fn_context(va) {
        for (_, name) in &ctx.callees {
            if let Some(n) = name.as_deref()
                && lyse_proto::token::is_safe_token(n)
            {
                imports.push(n.to_string());
            }
        }
    }
    let mut ro_tags: Vec<&'static str> = Vec::new();
    let mut extra64: Vec<u64> = Vec::new();
    let mut extra32: Vec<u32> = Vec::new();
    let sample = File::open(env.sample_path(&snap.slice_sha256)).ok();
    if let Some(sample_file) = sample.as_ref() {
        let segs = snap.segments(&schema).unwrap_or_default();
        if let Ok(Some(ctx)) = snap.load_fn_context(va) {
            for d in &ctx.data_refs {
                let extent = snap.data_extent(&schema, d.va, d.file_off, d.max_avail);
                let n = extent.clamp(1, rodata::RODATA_TABLE_MAX) as usize;
                let mut raw = vec![0u8; n];
                if read_exact_at(sample_file, &mut raw, d.file_off).is_ok() {
                    for t in rodata::crypto_tags(&raw) {
                        ro_tags.push(t.label);
                    }
                    scan_raw_constants(&raw, &mut extra64, &mut extra32);
                }
            }
            // Without cached asm/c, scan the function's raw machine code bytes. AArch64
            // code is always decoded: its renders show `movz`/`movk` halves, never the
            // constant they build.
            let aarch64 = is_aarch64_format(workspace_format(snap).as_deref());
            if (aarch64 || (asm.is_none() && c.is_none()))
                && ctx.size > 0
                && ctx.size <= MAX_CODE_SCAN_FN_BYTES
                && let Some(raw) = read_va_bytes(sample_file, &segs, va, ctx.size)
            {
                if asm.is_none() && c.is_none() {
                    scan_raw_constants(&raw, &mut extra64, &mut extra32);
                }
                if aarch64 {
                    scan_mov_imm_constants(&raw, va, &mut extra64, &mut extra32);
                }
            }
        }
        // Also scan inline `dat_<hex>` `.rodata` constants referenced in cached renders.
        scan_dat_refs_in_text(
            sample_file,
            &segs,
            asm.as_deref(),
            c.as_deref(),
            &mut ro_tags,
            &mut extra64,
            &mut extra32,
        );
    }

    analyze_function(
        va,
        &FnEvidence {
            asm: asm.as_deref(),
            c: c.as_deref(),
            flags,
            imports: &imports,
            rodata_tags: &ro_tags,
            extra_imms64: &extra64,
            extra_imms32: &extra32,
        },
    )
}

/// Scan the workspace for algorithm and defensive audit tags.
pub fn scan_workspace(env: &LyseEnv, snap: &WorkspaceSnapshot) -> WorkspaceSemantics {
    scan_workspace_with(env, snap, true)
}

/// [`scan_workspace`] for audit hints only: imports and cached renders, no `.rodata`
/// table reads, raw code-byte constant scans, or large-binary algorithm pass. For
/// snapshots whose indexed `fn_algo` table already answers `algo:`; the returned
/// algorithm tags are cleared so they never mix with the indexed ones.
pub fn scan_workspace_audits(env: &LyseEnv, snap: &WorkspaceSnapshot) -> WorkspaceSemantics {
    let mut sem = scan_workspace_with(env, snap, false);
    for s in sem.by_fn.values_mut() {
        s.algos.clear();
    }
    sem.by_fn.retain(|_, s| !s.is_empty() || !s.apis.is_empty());
    sem
}

fn scan_workspace_with(env: &LyseEnv, snap: &WorkspaceSnapshot, algos: bool) -> WorkspaceSemantics {
    let schema = FactsSchema::load(&snap.facts);
    if !has(&schema.fn_cols, "entry_va") {
        return WorkspaceSemantics::default();
    }
    let large = snap.manifest.app_fns > MAX_FULL_SCAN_FNS;

    // 1. Load application functions (va -> (size, flags)).
    let lib = schema.lib_expr("f");
    let sql = format!(
        "SELECT f.entry_va, {size}, {flags} FROM fn f WHERE {lib} = 0 ORDER BY f.entry_va {lim}",
        size = pick(&schema.fn_cols, "f", &["size"], "0"),
        flags = schema.flags_expr("f"),
        lim = if large { "LIMIT 256" } else { "" },
    );
    let mut app_fns: BTreeMap<u64, (u64, u32)> = BTreeMap::new();
    if let Ok(mut stmt) = snap.facts.prepare(&sql)
        && let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                sql_u64(r.get::<_, Option<i64>>(1)?),
                sql_flags(r.get::<_, Option<i64>>(2)?),
            ))
        })
    {
        for (va, sz, fl) in rows.filter_map(Result::ok) {
            app_fns.insert(va, (sz, fl));
        }
    }
    if app_fns.is_empty() {
        return WorkspaceSemantics::default();
    }

    // 2. Load import calls per app function (with 1-hop thunk resolution).
    let mut fn_imports: HashMap<u64, Vec<String>> = HashMap::new();
    if !large
        && schema.has_call_graph()
        && let Ok(imps) = snap.imports(&schema)
    {
        let mut imp_by_va: HashMap<u64, String> = HashMap::new();
        for imp in imps {
            if let Some(tok) = imp.token
                && normalize_audit_api(&tok).is_some()
            {
                if imp.slot_va != 0 {
                    imp_by_va.insert(imp.slot_va, tok.clone());
                }
                if let Some(stub) = imp.stub_va
                    && stub != 0
                {
                    imp_by_va.insert(stub, tok);
                }
            }
        }
        if !imp_by_va.is_empty()
            && let Ok(mut stmt) = snap.facts.prepare(
                "SELECT caller_va, callee_va FROM call WHERE caller_va <> 0 AND callee_va <> 0",
            )
            && let Ok(rows) = stmt.query_map([], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
            })
        {
            let mut callers_of: HashMap<u64, Vec<u64>> = HashMap::new();
            for (caller, callee) in rows.filter_map(Result::ok) {
                callers_of.entry(callee).or_default().push(caller);
            }
            for (imp_va, tok) in imp_by_va {
                if let Some(direct) = callers_of.get(&imp_va) {
                    for &c in direct {
                        if app_fns.contains_key(&c) {
                            fn_imports.entry(c).or_default().push(tok.clone());
                        } else if let Some(hop2) = callers_of.get(&c) {
                            for &c2 in hop2 {
                                if app_fns.contains_key(&c2) {
                                    fn_imports.entry(c2).or_default().push(tok.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Load cached `fn/*.asm` and `fn/*.c` streams for app functions.
    let cached = load_cached_fn_renders(&snap.ws_dir, &app_fns);

    // 4. Load `.rodata` tags and constants referenced by app functions (bulk query).
    let sample = algos
        .then(|| File::open(env.sample_path(&snap.slice_sha256)).ok())
        .flatten();
    let segs = if algos {
        snap.segments(&schema).unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut fn_ro_tags: HashMap<u64, Vec<&'static str>> = HashMap::new();
    let mut fn_extra64: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut fn_extra32: HashMap<u64, Vec<u32>> = HashMap::new();
    let mut scanned_refs = 0usize;

    if !large
        && let Some(sample_file) = sample.as_ref()
        && has(&schema.xref_cols, "fn_va")
        && has(&schema.xref_cols, "to_va")
        && !segs.is_empty()
    {
        let mut refs_by_target: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        if let Ok(mut stmt) = snap
            .facts
            .prepare("SELECT DISTINCT fn_va, to_va FROM xref WHERE fn_va <> 0 AND to_va <> 0")
            && let Ok(rows) = stmt.query_map([], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
            })
        {
            for (fva, to_va) in rows.filter_map(Result::ok) {
                if app_fns.contains_key(&fva) {
                    refs_by_target.entry(to_va).or_default().push(fva);
                }
            }
        }
        let ro_segs: Vec<&SegInfo> = segs
            .iter()
            .filter(|s| s.file_size > 0 && !s.perm.contains('w') && s.kind != "bss")
            .collect();
        for (to_va, fvas) in refs_by_target {
            if scanned_refs >= MAX_RODATA_SCAN_REFS {
                break;
            }
            let Some(seg) = ro_segs
                .iter()
                .find(|s| to_va >= s.va && to_va < s.va.saturating_add(s.file_size))
            else {
                continue;
            };
            if !seg.is_rodata()
                && app_fns
                    .iter()
                    .any(|(&fva, &(sz, _))| to_va >= fva && to_va < fva + sz.max(1))
            {
                continue;
            }
            let delta = to_va - seg.va;
            let file_off = seg.file_off.saturating_add(delta);
            let max_avail = seg.file_size - delta;
            let extent = snap.data_extent(&schema, to_va, file_off, max_avail);
            let n = extent.clamp(1, rodata::RODATA_TABLE_MAX) as usize;
            let mut raw = vec![0u8; n];
            if read_exact_at(sample_file, &mut raw, file_off).is_ok() {
                scanned_refs += 1;
                let tags = rodata::crypto_tags(&raw);
                let mut c64 = Vec::new();
                let mut c32 = Vec::new();
                scan_raw_constants(&raw, &mut c64, &mut c32);
                if !tags.is_empty() || !c64.is_empty() || !c32.is_empty() {
                    for fva in fvas {
                        if !tags.is_empty() {
                            fn_ro_tags
                                .entry(fva)
                                .or_default()
                                .extend(tags.iter().map(|t| t.label));
                        }
                        if !c64.is_empty() {
                            fn_extra64.entry(fva).or_default().extend_from_slice(&c64);
                        }
                        if !c32.is_empty() {
                            fn_extra32.entry(fva).or_default().extend_from_slice(&c32);
                        }
                    }
                }
            }
        }
    }

    // 5. Analyze each app function.
    let can_scan_code = !large && app_fns.len() <= MAX_CODE_SCAN_FNS && sample.is_some();
    let aarch64 = is_aarch64_format(workspace_format(snap).as_deref());
    let mut by_fn: BTreeMap<u64, FnSemantics> = BTreeMap::new();
    for (&va, &(size, flags)) in &app_fns {
        let (asm, c) = cached
            .get(&va)
            .map(|(a, c)| (a.as_deref(), c.as_deref()))
            .unwrap_or((None, None));
        let imps = fn_imports.get(&va).map(Vec::as_slice).unwrap_or(&[]);
        let mut ro = fn_ro_tags.remove(&va).unwrap_or_default();
        let mut e64 = fn_extra64.remove(&va).unwrap_or_default();
        let mut e32 = fn_extra32.remove(&va).unwrap_or_default();

        if let Some(sample_file) = sample.as_ref() {
            let cached = asm.is_some() || c.is_some();
            if cached {
                scan_dat_refs_in_text(sample_file, &segs, asm, c, &mut ro, &mut e64, &mut e32);
            }
            // Raw code bytes: x86-style inline constants when nothing is cached, and on
            // AArch64 always the `movz`/`movk` decoder (renders show only the halves).
            if can_scan_code
                && (aarch64 || !cached)
                && size > 0
                && size <= MAX_CODE_SCAN_FN_BYTES
                && let Some(raw) = read_va_bytes(sample_file, &segs, va, size)
            {
                if !cached {
                    scan_raw_constants(&raw, &mut e64, &mut e32);
                }
                if aarch64 {
                    scan_mov_imm_constants(&raw, va, &mut e64, &mut e32);
                }
            }
        }

        let sem = analyze_function(
            va,
            &FnEvidence {
                asm,
                c,
                flags,
                imports: imps,
                rodata_tags: &ro,
                extra_imms64: &e64,
                extra_imms32: &e32,
            },
        );
        if !sem.is_empty() || !sem.apis.is_empty() {
            by_fn.insert(va, sem);
        }
    }

    // Past the per-function code-scan cap, or once the `.rodata` reference cap cut the
    // table scan short, the bounded one-pass constant scan covers the rest, so no
    // workspace size falls between the two scanners.
    let mut sem = WorkspaceSemantics { by_fn };
    if algos && (!can_scan_code || scanned_refs >= MAX_RODATA_SCAN_REFS) {
        sem.merge_algos(scan_large_binary_algos(env, snap));
    }
    sem
}

// ---------------------------------------------------------------------------
// Large-binary fast path (`lyse status` above `MAX_FULL_SCAN_FNS` functions)
// ---------------------------------------------------------------------------

/// Total code + `.rodata` bytes one large-binary scan reads (8 MiB).
const LARGE_SCAN_MAX_BYTES: u64 = 8 * 1024 * 1024;
/// Most raw pattern hits mapped back to functions per workspace.
const LARGE_SCAN_MAX_HITS: usize = 256;
/// Most hits kept per pattern, so one repeated constant cannot crowd out the rest.
const LARGE_SCAN_MAX_HITS_PER_PATTERN: u16 = 16;
/// Most functions credited through the `xref`s of one data hit.
const LARGE_SCAN_MAX_REFS: usize = 8;
/// How far below a data hit the referenced table base may start.
const LARGE_SCAN_TABLE_WINDOW: u64 = rodata::RODATA_TABLE_MAX;
/// Reused read buffer: stays cache-resident and never page-faults a fresh 8 MiB.
const LARGE_SCAN_CHUNK: usize = 256 * 1024;
/// Longest large-scan pattern (the 16-byte ChaCha constants); chunks overlap by one less.
const LARGE_SCAN_PATTERN_MAX: usize = 16;
/// AArch64 code bytes one large-binary scan decodes for `movz`/`movk` constants (2 MiB),
/// on top of [`LARGE_SCAN_MAX_BYTES`]; keeps `lyse status` inside G-READ on 20k-fn
/// snapshots.
const LARGE_SCAN_AARCH64_CODE_MAX: u64 = 2 * 1024 * 1024;

/// Target formats whose code never holds a 32-bit or 64-bit constant as contiguous
/// bytes: AArch64, RISC-V, and MIPS build immediates from split instruction fields
/// (`movz/movk`, `lui/addi`) or load them from data sections, which are still scanned.
/// x86 encodes `imm32`/`imm64` inline and ARM32 keeps literal pools inside `.text`.
const SPLIT_IMMEDIATE_FORMATS: &[&str] = &[
    "elf-aarch64",
    "macho-arm64",
    "macho-arm64e",
    "elf-riscv64",
    "elf-riscv32",
    "elf-mips",
];

/// Byte tables recognized by the large-binary scan, with their closed `.rodata` labels
/// (same signatures as `rodata::crypto_tags`).
const LARGE_SCAN_TABLES: &[(&str, &[u8])] = &[
    (
        "aes-sbox",
        &[0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5],
    ),
    (
        "aes-inv-sbox",
        &[0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38],
    ),
    ("chacha-sigma", b"expand 32-byte k"),
    ("chacha-tau", b"expand 16-byte k"),
    (
        "blake2-sigma",
        &[4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 14, 10, 4, 8],
    ),
];

/// What a large-scan pattern contributes to the function that owns a hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LargeEvidence {
    Imm64(u64),
    Imm32(u32),
    Table(&'static str),
}

#[derive(Debug, Clone)]
struct LargePattern {
    bytes: Vec<u8>,
    evidence: LargeEvidence,
    /// Printable-ASCII 4-byte word constants (`expa`, `nd 3`, ...) also occur inside
    /// ordinary strings, so they only count as instruction immediates inside code segments.
    code_only: bool,
}

/// One-pass multi-pattern matcher for [`scan_large_binary_algos`] and
/// [`scan_raw_constants`].
///
/// Every pattern is at least 4 bytes long. For each pattern we pick a window of 4 bytes,
/// i.e. three consecutive 2-byte grams at pattern offsets `j, j+1, j+2`. Any occurrence
/// at file offset `p` puts one of those grams at an offset divisible by 3, so probing a
/// 65,536-bit gram bitmap only at every third byte finds every occurrence exactly once.
struct LargeMatcher {
    patterns: Vec<LargePattern>,
    /// One bit per 2-byte gram (big-endian `u16` of the two bytes).
    bitmap: Box<[u64; 1024]>,
    /// Second stage: one bit per [`window_hash`] of each pattern's 4-byte window, so a
    /// common gram only reaches the pattern lookup when a whole window may match.
    windows: Box<[u64; 1024]>,
    /// `(gram, offset of gram in pattern, pattern index)`, sorted by gram.
    grams: Vec<(u16, u8, u16)>,
    /// Patterns with no padding-free window, matched only by [`scan_raw_constants`] on
    /// its small buffers (only the FNV-1a 64 prime).
    unindexed: Vec<LargePattern>,
}

/// The matcher, built once per process.
fn raw_matcher() -> &'static LargeMatcher {
    static MATCHER: OnceLock<LargeMatcher> = OnceLock::new();
    MATCHER.get_or_init(LargeMatcher::new)
}

/// Grams that are everywhere in padding and zero-filled data; a pattern window made of
/// them would turn the prefilter into a full verify on most offsets.
fn is_padding_gram(a: u8, b: u8) -> bool {
    a == b && matches!(a, 0x00 | 0x90 | 0xcc | 0xff)
}

/// Grams frequent in code and text (small or all-ones bytes, ASCII pairs); windows
/// avoid them when a pattern offers a choice.
fn is_common_gram(a: u8, b: u8) -> bool {
    let printable = |c: u8| (0x20..0x7f).contains(&c);
    matches!(a, 0x00 | 0x01 | 0xff)
        || matches!(b, 0x00 | 0x01 | 0xff)
        || (printable(a) && printable(b))
}

/// 16-bit multiplicative hash of a 4-byte window.
fn window_hash(w: [u8; 4]) -> u16 {
    (u32::from_le_bytes(w).wrapping_mul(0x9e37_79b1) >> 16) as u16
}

fn bit(map: &[u64; 1024], h: u16) -> u64 {
    (map[usize::from(h >> 6)] >> (h & 63)) & 1
}

impl LargeMatcher {
    fn new() -> Self {
        let mut patterns: Vec<LargePattern> = Vec::new();
        let printable = |b: &[u8]| b.iter().all(|c| (0x20..0x7f).contains(c));
        for &c in RAW_CONSTS_64 {
            let (le, be) = (c.to_le_bytes(), c.to_be_bytes());
            for bytes in [le, be] {
                // 8-byte constants (including SipHash's 8-byte IVs like "somepseu") are
                // specific enough to scan in `.rodata` and Mach-O `__TEXT,__const` too.
                patterns.push(LargePattern {
                    code_only: false,
                    bytes: bytes.to_vec(),
                    evidence: LargeEvidence::Imm64(c),
                });
            }
        }
        for &c in RAW_CONSTS_32 {
            let (le, be) = (c.to_le_bytes(), c.to_be_bytes());
            for bytes in [le, be] {
                patterns.push(LargePattern {
                    code_only: printable(&bytes),
                    bytes: bytes.to_vec(),
                    evidence: LargeEvidence::Imm32(c),
                });
            }
        }
        for &(label, bytes) in LARGE_SCAN_TABLES {
            patterns.push(LargePattern {
                bytes: bytes.to_vec(),
                evidence: LargeEvidence::Table(label),
                code_only: false,
            });
        }
        patterns.dedup_by(|a, b| a.bytes == b.bytes);

        let mut kept: Vec<LargePattern> = Vec::with_capacity(patterns.len());
        let mut grams: Vec<(u16, u8, u16)> = Vec::new();
        let mut bitmap = Box::new([0u64; 1024]);
        let mut windows = Box::new([0u64; 1024]);
        let mut unindexed: Vec<LargePattern> = Vec::new();
        for p in patterns {
            let b = &p.bytes;
            // Window with no padding gram and the fewest common grams. A pattern with no
            // padding-free window (only the FNV-1a 64 prime) stays out of the bitmap; the
            // large scan then relies on the FNV-1a 64 offset basis instead.
            let Some(j) = (0..=b.len() - 4)
                .filter(|&j| (j..j + 3).all(|k| !is_padding_gram(b[k], b[k + 1])))
                .min_by_key(|&j| {
                    (j..j + 3)
                        .filter(|&k| is_common_gram(b[k], b[k + 1]))
                        .count()
                })
            else {
                unindexed.push(p);
                continue;
            };
            let idx = kept.len() as u16;
            for k in j..j + 3 {
                let g = u16::from_be_bytes([b[k], b[k + 1]]);
                bitmap[usize::from(g >> 6)] |= 1u64 << (g & 63);
                grams.push((g, k as u8, idx));
            }
            let h = window_hash([b[j], b[j + 1], b[j + 2], b[j + 3]]);
            windows[usize::from(h >> 6)] |= 1u64 << (h & 63);
            kept.push(p);
        }
        grams.sort_unstable();
        Self {
            patterns: kept,
            bitmap,
            windows,
            grams,
            unindexed,
        }
    }

    fn probe(&self, a: u8, b: u8) -> u64 {
        bit(&self.bitmap, u16::from_be_bytes([a, b]))
    }

    /// Single pass over `bytes`, probing every third offset; appends `(offset, pattern
    /// index)` for each verified hit that starts below `accept_below`, while
    /// `per_pattern` and `max_hits` allow.
    fn scan(
        &self,
        bytes: &[u8],
        accept_below: usize,
        in_code: bool,
        per_pattern: &mut [u16],
        max_hits: usize,
        out: &mut Vec<(usize, u16)>,
    ) {
        // Eight probes per 24-byte block and one branch on their union.
        let (blocks, _) = bytes.as_chunks::<24>();
        let mut base = 0usize;
        for blk in blocks {
            let mut any = 0u64;
            for k in 0..8 {
                any |= self.probe(blk[3 * k], blk[3 * k + 1]);
            }
            if any != 0 {
                for k in 0..8 {
                    if self.probe(blk[3 * k], blk[3 * k + 1]) != 0
                        && !self.verify(
                            bytes,
                            base + 3 * k,
                            accept_below,
                            in_code,
                            per_pattern,
                            max_hits,
                            out,
                        )
                    {
                        return;
                    }
                }
            }
            base += 24;
        }
        let mut q = base;
        while q + 1 < bytes.len() {
            if self.probe(bytes[q], bytes[q + 1]) != 0
                && !self.verify(bytes, q, accept_below, in_code, per_pattern, max_hits, out)
            {
                return;
            }
            q += 3;
        }
    }

    /// Checks every pattern that has the gram at `q`; `false` once `max_hits` is reached.
    #[allow(clippy::too_many_arguments)]
    fn verify(
        &self,
        bytes: &[u8],
        q: usize,
        accept_below: usize,
        in_code: bool,
        per_pattern: &mut [u16],
        max_hits: usize,
        out: &mut Vec<(usize, u16)>,
    ) -> bool {
        // Stage 2: the gram sits at window offset 0, 1, or 2; skip unless one of those
        // 4-byte windows hashes into the window bitmap.
        let window_at = |d: usize| {
            let s = q.checked_sub(d)?;
            let w = bytes.get(s..s + 4)?;
            Some(bit(&self.windows, window_hash([w[0], w[1], w[2], w[3]])) != 0)
        };
        if !(0..3).any(|d| window_at(d) == Some(true)) {
            return true;
        }
        let g = u16::from_be_bytes([bytes[q], bytes[q + 1]]);
        let lo = self.grams.partition_point(|&(gg, _, _)| gg < g);
        for &(gg, off, idx) in &self.grams[lo..] {
            if gg != g {
                break;
            }
            let Some(start) = q.checked_sub(usize::from(off)) else {
                continue;
            };
            let p = &self.patterns[usize::from(idx)];
            if start >= accept_below
                || (p.code_only && !in_code)
                || per_pattern[usize::from(idx)] >= LARGE_SCAN_MAX_HITS_PER_PATTERN
                || bytes.get(start..start + p.bytes.len()) != Some(p.bytes.as_slice())
            {
                continue;
            }
            per_pattern[usize::from(idx)] += 1;
            out.push((start, idx));
            if out.len() >= max_hits {
                return false;
            }
        }
        true
    }
}

/// Algorithm tags for `lyse status` on workspaces too large for [`scan_workspace`].
///
/// Reads at most [`LARGE_SCAN_MAX_BYTES`] of code and `.rodata` from the sample, finds
/// every raw constant and table signature in one prefiltered pass, and maps each hit to
/// its owning non-library function: code hits by the enclosing `fn` range, data hits by
/// the `xref`s to the nearest referenced address at or below the hit. Each function's
/// evidence is then classified by [`analyze_function`], so multi-constant rules still
/// apply. Emits only closed `AlgoTag`s keyed by function VA (INV-RED-6/7).
pub fn scan_large_binary_algos(env: &LyseEnv, snap: &WorkspaceSnapshot) -> WorkspaceSemantics {
    let Ok(sample) = File::open(env.sample_path(&snap.slice_sha256)) else {
        return WorkspaceSemantics::default();
    };
    let sample_len = match sample.metadata() {
        Ok(m) if m.len() > 0 => m.len(),
        _ => return WorkspaceSemantics::default(),
    };
    let schema = FactsSchema::load(&snap.facts);
    if !has(&schema.fn_cols, "entry_va") {
        return WorkspaceSemantics::default();
    }
    let format = workspace_format(snap);
    let scan_code = !format
        .as_deref()
        .is_some_and(|f| SPLIT_IMMEDIATE_FORMATS.contains(&f));
    let is_macho_split = !scan_code && format.as_deref().is_some_and(|f| f.starts_with("macho-"));
    let segs = snap.segments(&schema).unwrap_or_default();
    let max_fn_end_sql = format!(
        "SELECT f.entry_va, {size} FROM fn f \
         WHERE f.entry_va >= ?1 AND f.entry_va < ?2 \
         ORDER BY f.entry_va DESC LIMIT 1",
        size = pick(&schema.fn_cols, "f", &["size"], "0"),
    );
    let mut max_fn_stmt = is_macho_split
        .then(|| snap.facts.prepare(&max_fn_end_sql).ok())
        .flatten();
    // Cap Mach-O `__TEXT,__const` tail scan to 256 KiB so synthetic 20k-fn perf fixtures
    // stay well inside G-READ (<= 5 ms) while real Mach-O constant tables are covered.
    const MACHO_TEXT_TAIL_MAX: u64 = 256 * 1024;
    // `(va, file_off, file_len, in_code)` slices to scan.
    let mut scan_slices: Vec<(u64, u64, u64, bool)> = Vec::new();
    for s in &segs {
        if s.file_size == 0 || s.file_off >= sample_len {
            continue;
        }
        let avail = s.file_size.min(sample_len - s.file_off);
        if s.is_rodata() {
            scan_slices.push((s.va, s.file_off, avail, false));
        } else if s.is_code() {
            if scan_code {
                scan_slices.push((s.va, s.file_off, avail, true));
            } else if let Some(stmt) = max_fn_stmt.as_mut() {
                // On Mach-O arm64, `__TEXT,__const` lives inside the `r-x` segment after
                // `__TEXT,__text`. Scan only the non-function tail as data (`in_code=false`)
                // so constant tables are found without scanning megabytes of split-imm code.
                let seg_end = s.va.saturating_add(avail);
                let tail_va = stmt
                    .query_row([s.va as i64, seg_end as i64], |r| {
                        let entry = r.get::<_, i64>(0)? as u64;
                        let sz = sql_u64(r.get::<_, Option<i64>>(1)?);
                        Ok(entry.saturating_add(sz.max(1)))
                    })
                    .ok();
                if let Some(tva) = tail_va
                    && tva > s.va
                    && tva < seg_end
                {
                    let delta = tva - s.va;
                    let tail_len = (avail - delta).min(MACHO_TEXT_TAIL_MAX);
                    scan_slices.push((tva, s.file_off.saturating_add(delta), tail_len, false));
                }
            }
        }
    }
    // `.rodata` and `__TEXT,__const` tails first: far smaller than code and hold dense tables.
    scan_slices.sort_by_key(|&(va, _, _, in_code)| (in_code, va));
    // AArch64 code (4-byte aligned `(va, file_off, file_len)`) for the `movz`/`movk` decoder.
    let mut mov_slices: Vec<(u64, u64, u64)> = Vec::new();
    if is_aarch64_format(format.as_deref()) {
        for s in segs.iter().filter(|s| s.is_code()) {
            if s.file_size == 0 || s.file_off >= sample_len {
                continue;
            }
            let skip = s.va.wrapping_neg() & 3;
            let avail = s.file_size.min(sample_len - s.file_off);
            if avail > skip {
                mov_slices.push((s.va + skip, s.file_off + skip, (avail - skip) & !3));
            }
        }
        mov_slices.sort_unstable();
    }
    if scan_slices.is_empty() && mov_slices.is_empty() {
        return WorkspaceSemantics::default();
    }

    // 1. One prefiltered byte pass per slice, within the byte and hit caps.
    let matcher = raw_matcher();
    let mut per_pattern = vec![0u16; matcher.patterns.len()];
    let mut hits: Vec<(u64, bool, bool, LargeEvidence)> = Vec::new();
    let mut budget = LARGE_SCAN_MAX_BYTES;
    let max_slice = scan_slices
        .iter()
        .map(|&(_, _, len, _)| len)
        .max()
        .unwrap_or(0)
        .min(budget)
        .min(LARGE_SCAN_CHUNK as u64) as usize;
    let mut buf = vec![0u8; max_slice];
    let mut chunk_hits: Vec<(usize, u16)> = Vec::new();
    'segs: for (seg_va, seg_off, seg_len, in_code) in scan_slices {
        let n = seg_len.min(budget);
        budget -= n;
        // Chunks overlap by `LARGE_SCAN_PATTERN_MAX - 1` bytes; each keeps only hits that
        // start before the next chunk, so a hit across a boundary is reported once.
        let mut pos = 0u64;
        while pos < n {
            if hits.len() >= LARGE_SCAN_MAX_HITS {
                break 'segs;
            }
            let len = (n - pos).min(buf.len() as u64) as usize;
            let last = pos + len as u64 >= n;
            let advance = if last {
                len
            } else {
                len - (LARGE_SCAN_PATTERN_MAX - 1)
            };
            if read_exact_at(&sample, &mut buf[..len], seg_off + pos).is_err() {
                continue 'segs;
            }
            chunk_hits.clear();
            matcher.scan(
                &buf[..len],
                advance,
                in_code,
                &mut per_pattern,
                LARGE_SCAN_MAX_HITS - hits.len(),
                &mut chunk_hits,
            );
            for &(off, idx) in &chunk_hits {
                let va = seg_va.saturating_add(pos + off as u64);
                let pat = &matcher.patterns[usize::from(idx)];
                hits.push((va, in_code, pat.code_only, pat.evidence));
            }
            pos += advance as u64;
        }
        if budget == 0 {
            break;
        }
    }
    // 1b. AArch64 builds 32/64-bit constants with `movz`/`movn` + `movk`, so they never
    // appear as bytes: decode the first `LARGE_SCAN_AARCH64_CODE_MAX` bytes of code.
    // Chunks overlap by one decoder block of lookback, so hits match a single pass.
    if !mov_slices.is_empty() && hits.len() < LARGE_SCAN_MAX_HITS {
        let lookback = MOV_BLOCK_WORDS * 4;
        let mut code_budget = LARGE_SCAN_AARCH64_CODE_MAX;
        let want = (LARGE_SCAN_CHUNK as u64).min(code_budget) as usize + lookback;
        if buf.len() < want {
            buf.resize(want, 0);
        }
        let mut per_value: HashMap<(bool, u64), u16> = HashMap::new();
        'code: for (seg_va, seg_off, seg_len) in mov_slices {
            let n = seg_len.min(code_budget);
            code_budget -= n;
            let mut pos = 0u64;
            while pos < n && hits.len() < LARGE_SCAN_MAX_HITS {
                let back = pos.min(lookback as u64);
                let len = (n - pos).min(LARGE_SCAN_CHUNK as u64);
                let total = (back + len) as usize;
                if read_exact_at(&sample, &mut buf[..total], seg_off + pos - back).is_err() {
                    continue 'code;
                }
                scan_aarch64_mov_imms_chunk(
                    &buf[..total],
                    seg_va + pos - back,
                    (back / 4) as usize,
                    false,
                    |m| {
                        let Some(ev) = mov_imm_evidence(&m) else {
                            return;
                        };
                        let key = match ev {
                            LargeEvidence::Imm64(c) => (true, c),
                            LargeEvidence::Imm32(c) => (false, u64::from(c)),
                            LargeEvidence::Table(_) => return,
                        };
                        let seen = per_value.entry(key).or_default();
                        if *seen < LARGE_SCAN_MAX_HITS_PER_PATTERN
                            && hits.len() < LARGE_SCAN_MAX_HITS
                        {
                            *seen += 1;
                            hits.push((m.va, true, true, ev));
                        }
                    },
                );
                pos += len;
            }
            if code_budget == 0 {
                break;
            }
        }
    }
    if hits.is_empty() {
        return WorkspaceSemantics::default();
    }

    // 2. Map each hit to the non-library functions that own or reference it.
    let owner_sql = format!(
        "SELECT f.entry_va, {size}, {lib} FROM fn f WHERE f.entry_va <= ?1 \
         ORDER BY f.entry_va DESC LIMIT 1",
        size = pick(&schema.fn_cols, "f", &["size"], "0"),
        lib = schema.lib_expr("f"),
    );
    let Ok(mut owner_stmt) = snap.facts.prepare(&owner_sql) else {
        return WorkspaceSemantics::default();
    };
    // `Some(Some(fn))`: inside app fn; `Some(None)`: inside a library fn; `None`: no fn.
    let mut owner_of = |va: u64| -> Option<Option<u64>> {
        let (entry, size, lib) = owner_stmt
            .query_row([va as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    sql_u64(r.get::<_, Option<i64>>(1)?),
                    sql_u64(r.get::<_, Option<i64>>(2)?),
                ))
            })
            .ok()?;
        (va < entry.saturating_add(size.max(1))).then_some((lib == 0).then_some(entry))
    };

    let ref_col = if has(&schema.xref_cols, "fn_va") {
        Some("fn_va")
    } else if has(&schema.xref_cols, "from_va") {
        Some("from_va")
    } else {
        None
    };
    let mut ref_stmts = match ref_col {
        Some(col) if has(&schema.xref_cols, "to_va") => {
            let base = snap.facts.prepare(
                "SELECT x.to_va FROM xref x WHERE x.to_va BETWEEN ?1 AND ?2 \
                 ORDER BY x.to_va DESC LIMIT 1",
            );
            let refs = snap.facts.prepare(&format!(
                "SELECT DISTINCT x.{col} FROM xref x WHERE x.to_va = ?1 AND x.{col} <> 0 \
                 LIMIT {LARGE_SCAN_MAX_REFS}"
            ));
            base.ok().zip(refs.ok())
        }
        _ => None,
    };
    let mut fns_by_base: HashMap<u64, Vec<u64>> = HashMap::new();

    #[derive(Default)]
    struct Evidence {
        e64: Vec<u64>,
        e32: Vec<u32>,
        ro: Vec<&'static str>,
    }
    let mut ev_by_fn: BTreeMap<u64, Evidence> = BTreeMap::new();
    for (va, in_code, code_only, evidence) in hits {
        let mut owners: Vec<u64> = Vec::new();
        let owned = if in_code { owner_of(va) } else { None };
        match owned {
            Some(Some(fva)) => owners.push(fva),
            Some(None) => continue,
            None => {
                if code_only {
                    continue;
                }
                let Some((base_stmt, refs_stmt)) = ref_stmts.as_mut() else {
                    continue;
                };
                let lo = va.saturating_sub(LARGE_SCAN_TABLE_WINDOW);
                let Ok(base) =
                    base_stmt.query_row([lo as i64, va as i64], |r| Ok(r.get::<_, i64>(0)? as u64))
                else {
                    continue;
                };
                if let Some(fns) = fns_by_base.get(&base) {
                    owners.extend_from_slice(fns);
                } else {
                    let srcs: Vec<u64> = refs_stmt
                        .query_map([base as i64], |r| Ok(r.get::<_, i64>(0)? as u64))
                        .map(|rows| rows.filter_map(Result::ok).collect())
                        .unwrap_or_default();
                    let mut fns: Vec<u64> = srcs
                        .into_iter()
                        .filter_map(|src| owner_of(src).flatten())
                        .collect();
                    fns.sort_unstable();
                    fns.dedup();
                    owners.extend_from_slice(&fns);
                    fns_by_base.insert(base, fns);
                }
            }
        }
        for fva in owners {
            let ev = ev_by_fn.entry(fva).or_default();
            match evidence {
                LargeEvidence::Imm64(c) => ev.e64.push(c),
                LargeEvidence::Imm32(c) => ev.e32.push(c),
                LargeEvidence::Table(label) => ev.ro.push(label),
            }
        }
    }

    // 3. Classify with the same closed rules as the full scan.
    let mut by_fn: BTreeMap<u64, FnSemantics> = BTreeMap::new();
    for (va, ev) in ev_by_fn {
        let sem = analyze_function(
            va,
            &FnEvidence {
                rodata_tags: &ev.ro,
                extra_imms64: &ev.e64,
                extra_imms32: &ev.e32,
                ..Default::default()
            },
        );
        if !sem.algos.is_empty() {
            by_fn.insert(va, sem);
        }
    }
    WorkspaceSemantics { by_fn }
}

fn load_cached_fn_renders(
    ws_dir: &Path,
    app_fns: &BTreeMap<u64, (u64, u32)>,
) -> HashMap<u64, (Option<String>, Option<String>)> {
    let mut out: HashMap<u64, (Option<String>, Option<String>)> = HashMap::new();
    let fn_dir = ws_dir.join("fn");
    let Ok(entries) = fs::read_dir(&fn_dir) else {
        return out;
    };
    let mut files: Vec<(u64, bool, std::path::PathBuf)> = Vec::new();
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(name) = name.to_str() else { continue };
        let (stem, is_asm) = if let Some(s) = name.strip_suffix(".asm") {
            (s, true)
        } else if let Some(s) = name.strip_suffix(".c") {
            (s, false)
        } else {
            continue;
        };
        let hex = stem
            .strip_prefix("0x")
            .or_else(|| stem.strip_prefix("0X"))
            .unwrap_or(stem);
        let Ok(va) = u64::from_str_radix(hex, 16) else {
            continue;
        };
        if !app_fns.contains_key(&va) {
            continue;
        }
        files.push((va, is_asm, e.path()));
    }
    files.sort_by_key(|(va, is_asm, _)| (*va, *is_asm));
    for (va, is_asm, path) in files.into_iter().take(MAX_CACHED_FN_FILES) {
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let entry = out.entry(va).or_insert((None, None));
        if is_asm {
            entry.0 = Some(content);
        } else {
            entry.1 = Some(content);
        }
    }
    out
}

fn scan_dat_refs_in_text(
    sample: &File,
    segs: &[SegInfo],
    asm: Option<&str>,
    c: Option<&str>,
    ro_tags: &mut Vec<&'static str>,
    out64: &mut Vec<u64>,
    out32: &mut Vec<u32>,
) {
    let mut seen: HashSet<u64> = HashSet::new();
    for text in [asm, c].into_iter().flatten() {
        if !rodata::has_dat_ref(text) {
            continue;
        }
        for line in text.lines().skip(1) {
            for va in rodata::extract_dat_vas(line) {
                if !seen.insert(va) || seen.len() > 32 {
                    continue;
                }
                let Some(seg) = segs
                    .iter()
                    .find(|s| s.is_rodata() && va >= s.va && va < s.va.saturating_add(s.file_size))
                else {
                    continue;
                };
                let delta = va - seg.va;
                let avail = (seg.file_size - delta).min(32) as usize;
                if avail < 4 {
                    continue;
                }
                let mut raw = vec![0u8; avail];
                if read_exact_at(sample, &mut raw, seg.file_off.saturating_add(delta)).is_ok() {
                    for t in rodata::crypto_tags(&raw) {
                        ro_tags.push(t.label);
                    }
                    scan_raw_constants(&raw, out64, out32);
                }
            }
        }
    }
}

fn read_va_bytes(sample: &File, segs: &[SegInfo], va: u64, size: u64) -> Option<Vec<u8>> {
    let seg = segs
        .iter()
        .find(|s| va >= s.va && va < s.va.saturating_add(s.file_size))?;
    let delta = va - seg.va;
    let avail = seg.file_size - delta;
    let n = size.min(avail) as usize;
    if n < 4 {
        return None;
    }
    let mut buf = vec![0u8; n];
    read_exact_at(sample, &mut buf, seg.file_off.saturating_add(delta)).ok()?;
    Some(buf)
}

/// Every `RAW_CONSTS_64` / `RAW_CONSTS_32` value present in `bytes` (either byte order),
/// found in one pass of the shared matcher.
fn scan_raw_constants(bytes: &[u8], out64: &mut Vec<u64>, out32: &mut Vec<u32>) {
    let m = raw_matcher();
    let mut per_pattern = vec![0u16; m.patterns.len()];
    let mut hits: Vec<(usize, u16)> = Vec::new();
    m.scan(
        bytes,
        bytes.len(),
        true,
        &mut per_pattern,
        usize::MAX,
        &mut hits,
    );
    let unindexed = m.unindexed.iter().filter(|p| {
        bytes
            .windows(p.bytes.len())
            .any(|w| w == p.bytes.as_slice())
    });
    let mut c64: BTreeSet<u64> = BTreeSet::new();
    let mut c32: BTreeSet<u32> = BTreeSet::new();
    for p in hits
        .iter()
        .map(|&(_, idx)| &m.patterns[usize::from(idx)])
        .chain(unindexed)
    {
        match p.evidence {
            LargeEvidence::Imm64(c) => {
                c64.insert(c);
            }
            LargeEvidence::Imm32(c) => {
                c32.insert(c);
            }
            LargeEvidence::Table(_) => {}
        }
    }
    out64.extend(c64);
    out32.extend(c32);
}

// ---------------------------------------------------------------------------
// Text / instruction token helpers (pure, zero raw text emitted)
// ---------------------------------------------------------------------------

fn strip_asm_addr_prefix(line: &str) -> &str {
    let Some((prefix, rest)) = line.split_once(':') else {
        return line;
    };
    let p = prefix.trim();
    let hex = p
        .strip_prefix("0x")
        .or_else(|| p.strip_prefix("0X"))
        .unwrap_or(p);
    if !hex.is_empty() && hex.len() <= 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        rest.trim()
    } else {
        line
    }
}

fn parse_line_addr(line: &str) -> Option<u64> {
    let (prefix, _) = line.split_once(':')?;
    let p = prefix.trim();
    let hex = p
        .strip_prefix("0x")
        .or_else(|| p.strip_prefix("0X"))
        .unwrap_or(p);
    if !hex.is_empty() && hex.len() <= 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        None
    }
}

fn parse_first_hex(s: &str) -> Option<u64> {
    let idx = s.find("0x").or_else(|| s.find("0X"))?;
    let rest = &s[idx + 2..];
    let len = rest.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
    if (1..=16).contains(&len) {
        u64::from_str_radix(&rest[..len], 16).ok()
    } else {
        None
    }
}

/// Extract hex and key decimal immediates from a single asm or C line.
fn extract_immediates_from_line(line: &str, out64: &mut HashSet<u64>, out32: &mut HashSet<u32>) {
    let b = line.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        // Hex literal: optional leading `-`, then `0x<hex>`.
        if b[i] == b'0' && matches!(b.get(i + 1), Some(b'x' | b'X')) {
            let neg = i > 0 && b[i - 1] == b'-';
            let prev_ok = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
            if prev_ok {
                let start = i + 2;
                let mut j = start;
                while j < b.len() && b[j].is_ascii_hexdigit() {
                    j += 1;
                }
                let hex_len = j - start;
                // Consume C integer suffixes (`u`, `U`, `l`, `L`).
                let mut k = j;
                while k < b.len() && matches!(b[k], b'u' | b'U' | b'l' | b'L') {
                    k += 1;
                }
                let end_ok = k == b.len() || !(b[k].is_ascii_alphanumeric() || b[k] == b'_');
                if end_ok
                    && (1..=16).contains(&hex_len)
                    && let Ok(v) = u64::from_str_radix(&line[start..j], 16)
                {
                    record_imm(v, neg, hex_len > 8, out64, out32);
                }
                i = k;
                continue;
            }
        }
        // Decimal literal (capture notable constants like 65521, 256, 255, LCG/FNV/TEA primes).
        if b[i].is_ascii_digit()
            && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
        {
            let neg = i > 0 && b[i - 1] == b'-';
            let start = i;
            let mut j = start;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            let mut k = j;
            while k < b.len() && matches!(b[k], b'u' | b'U' | b'l' | b'L') {
                k += 1;
            }
            let end_ok = k == b.len() || !(b[k].is_ascii_alphanumeric() || b[k] == b'_');
            if end_ok
                && j - start >= 3
                && let Ok(v) = line[start..j].parse::<u64>()
            {
                record_imm(v, neg, v > u64::from(u32::MAX), out64, out32);
            }
            i = k;
            continue;
        }
        i += 1;
    }
}

fn record_imm(v: u64, neg: bool, wide: bool, out64: &mut HashSet<u64>, out32: &mut HashSet<u32>) {
    if neg {
        let neg64 = v.wrapping_neg();
        out64.insert(neg64);
        if !wide && v <= 0x8000_0000 {
            let neg32 = (v as u32).wrapping_neg();
            out32.insert(neg32);
            out64.insert(u64::from(neg32));
        }
    } else {
        out64.insert(v);
        if !wide && let Ok(w) = u32::try_from(v) {
            out32.insert(w);
        }
    }
}

fn is_simd_mnemonic(mnem: &str, ops: &str) -> bool {
    if matches!(
        mnem,
        "movdqa"
            | "movdqu"
            | "movaps"
            | "movups"
            | "movapd"
            | "movupd"
            | "movd"
            | "movq"
            | "pxor"
            | "por"
            | "pand"
            | "pandn"
            | "palignr"
            | "addps"
            | "subps"
            | "mulps"
            | "divps"
            | "addpd"
            | "subpd"
            | "mulpd"
            | "divpd"
            | "xorps"
            | "xorpd"
            | "andps"
            | "orps"
            | "shufps"
            | "shufpd"
            | "ld1"
            | "ld2"
            | "ld3"
            | "ld4"
            | "st1"
            | "st2"
            | "st3"
            | "st4"
            | "dup"
            | "fmla"
            | "fmls"
            | "uzp1"
            | "uzp2"
            | "zip1"
            | "zip2"
            | "trn1"
            | "trn2"
            | "tbl"
            | "ushl"
            | "sshl"
            | "ushr"
            | "sshr"
    ) {
        return true;
    }
    for prefix in [
        "vmov", "vp", "vadd", "vsub", "vmul", "vxor", "vfmadd", "padd", "psub", "pmul", "pshuf",
        "psrl", "psll", "psra", "punpck", "packus", "packss", "pcmpeq", "pcmpgt", "pmin", "pmax",
        "pblend",
    ] {
        if mnem.starts_with(prefix) {
            return true;
        }
    }
    // ARM64 NEON vector register operands (`v0.4s`, `q0`).
    if matches!(mnem, "ldr" | "str") && (ops.starts_with("q") || ops.contains(", q")) {
        return true;
    }
    if matches!(
        mnem,
        "eor" | "and" | "orr" | "add" | "sub" | "mul" | "fmul" | "fadd"
    ) && ops.contains("v")
        && (ops.contains(".16b")
            || ops.contains(".8b")
            || ops.contains(".4s")
            || ops.contains(".2d")
            || ops.contains(".8h")
            || ops.contains(".4h"))
    {
        return true;
    }
    false
}

fn is_indirect_jump(mnem: &str, ops: &str) -> bool {
    if mnem == "br" && (ops.starts_with('x') || ops.starts_with('w')) {
        return true;
    }
    if mnem != "jmp" {
        return false;
    }
    if ops.contains('[') || ops.contains("ptr") {
        return true;
    }
    matches!(
        ops,
        "rax"
            | "rbx"
            | "rcx"
            | "rdx"
            | "rsi"
            | "rdi"
            | "rbp"
            | "rsp"
            | "r8"
            | "r9"
            | "r10"
            | "r11"
            | "r12"
            | "r13"
            | "r14"
            | "r15"
            | "eax"
            | "ebx"
            | "ecx"
            | "edx"
            | "esi"
            | "edi"
    )
}

pub(crate) fn is_cond_branch_mnemonic(mnem: &str) -> bool {
    matches!(
        mnem,
        "je" | "jne"
            | "jz"
            | "jnz"
            | "ja"
            | "jae"
            | "jb"
            | "jbe"
            | "jg"
            | "jge"
            | "jl"
            | "jle"
            | "js"
            | "jns"
            | "jo"
            | "jno"
            | "jc"
            | "jnc"
            | "jnge"
            | "jng"
            | "jnle"
            | "jnl"
            | "cbz"
            | "cbnz"
            | "tbz"
            | "tbnz"
            | "b.eq"
            | "b.ne"
            | "b.lt"
            | "b.le"
            | "b.gt"
            | "b.ge"
            | "b.lo"
            | "b.ls"
            | "b.hi"
            | "b.hs"
            | "b.cs"
            | "b.cc"
            | "b.mi"
            | "b.pl"
            | "beq"
            | "bne"
            | "blt"
            | "ble"
            | "bgt"
            | "bge"
    )
}

fn is_signed_branch_mnemonic(mnem: &str) -> bool {
    matches!(
        mnem,
        "jl" | "jle"
            | "jg"
            | "jge"
            | "jnge"
            | "jng"
            | "jnle"
            | "jnl"
            | "b.lt"
            | "b.le"
            | "b.gt"
            | "b.ge"
            | "blt"
            | "ble"
            | "bgt"
            | "bge"
    )
}

fn ends_with_shift(ops: &str, amount: u64) -> bool {
    let Some(last) = ops.rsplit(',').next() else {
        return false;
    };
    let tok = last.trim().trim_start_matches('#');
    if let Some(hex) = tok.strip_prefix("0x") {
        u64::from_str_radix(hex, 16) == Ok(amount)
    } else {
        tok.parse::<u64>() == Ok(amount)
    }
}

fn has_signed_c_type(line: &str) -> bool {
    for tok in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if matches!(
            tok,
            "int" | "int32_t" | "int64_t" | "int16_t" | "ssize_t" | "long" | "short"
        ) || tok.starts_with("iVar")
        {
            return true;
        }
    }
    false
}

fn is_c_cond_line(line: &str) -> bool {
    line.starts_with("if (")
        || line.starts_with("if(")
        || line.contains(" if (")
        || line.contains(" if(")
        || line.starts_with("else if")
}

fn line_has_arith_mul(line: &str) -> bool {
    // Match binary `*` while ignoring comments (`/*`, `*/`) and pointer types (`void *`, `char *`).
    let stripped = line.split("//").next().unwrap_or(line);
    if stripped.contains("/*") || stripped.contains("*/") {
        return false;
    }
    let bytes = stripped.as_bytes();
    for i in 1..bytes.len().saturating_sub(1) {
        if bytes[i] == b'*' {
            let left = stripped[..i].trim_end();
            let right = stripped[i + 1..].trim_start();
            if left.is_empty() || right.is_empty() {
                continue;
            }
            let prev_word = left
                .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .next()
                .unwrap_or("");
            let is_type = matches!(
                prev_word,
                "void"
                    | "char"
                    | "int"
                    | "short"
                    | "long"
                    | "float"
                    | "double"
                    | "const"
                    | "unsigned"
                    | "signed"
                    | "struct"
                    | "uint8_t"
                    | "uint16_t"
                    | "uint32_t"
                    | "uint64_t"
                    | "int8_t"
                    | "int16_t"
                    | "int32_t"
                    | "int64_t"
                    | "size_t"
                    | "ssize_t"
                    | "byte"
                    | "undefined"
            );
            let left_ch = left.as_bytes()[left.len() - 1];
            let right_ch = right.as_bytes()[0];
            if !is_type
                && (left_ch.is_ascii_alphanumeric() || left_ch == b'_' || left_ch == b')')
                && (right_ch.is_ascii_alphanumeric() || right_ch == b'_' || right_ch == b'(')
            {
                return true;
            }
        }
    }
    false
}

/// Extract identifier names immediately preceding `(` in a C line (for allowlist lookup only).
fn extract_c_call_names(line: &str) -> Vec<&str> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    for i in 0..b.len() {
        if b[i] == b'(' {
            let mut end = i;
            while end > 0 && b[end - 1].is_ascii_whitespace() {
                end -= 1;
            }
            let mut start = end;
            while start > 0 && (b[start - 1].is_ascii_alphanumeric() || b[start - 1] == b'_') {
                start -= 1;
            }
            if start < end {
                out.push(&line[start..end]);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_xxhash64_and_distinguishes_from_xxhash32_and_tea() {
        let asm = "\
// lyse gen=1 va=0x401000 kind=asm engine=lyse-disasm
0x401000: movabs rax, 0x9e3779b185ebca87
0x40100a: movabs rcx, 0xc2b2ae3d27d4eb4f
0x401014: imul rax, rcx
0x401018: ret
";
        let sem = analyze_function(
            0x401000,
            &FnEvidence {
                asm: Some(asm),
                ..Default::default()
            },
        );
        assert_eq!(sem.algos, vec![AlgoTag::Xxhash64]);
        assert!(!sem.algos.contains(&AlgoTag::Xxhash32));
        assert!(!sem.algos.contains(&AlgoTag::Tea));

        let xxh32 = "0x401000: imul eax, eax, 0x9e3779b1\n0x401006: ret\n";
        let sem32 = analyze_function(
            0x401000,
            &FnEvidence {
                asm: Some(xxh32),
                ..Default::default()
            },
        );
        assert_eq!(sem32.algos, vec![AlgoTag::Xxhash32]);

        let tea_c = "\
// lyse gen=1 va=0x401100 kind=c engine=kuna
void enc(uint32_t *v, uint32_t *k) {
    uint32_t sum = 0;
    for (int i = 0; i < 32; i++) {
        sum += 0x9e3779b9;
        v[0] += ((v[1] << 4) + k[0]) ^ (v[1] + sum) ^ ((v[1] >> 5) + k[1]);
    }
}
";
        let sem_tea = analyze_function(
            0x401100,
            &FnEvidence {
                c: Some(tea_c),
                ..Default::default()
            },
        );
        assert_eq!(sem_tea.algos, vec![AlgoTag::Tea]);

        let xtea_c = "\
// lyse gen=1 va=0x401200 kind=c engine=kuna
void xenc(uint32_t *v, uint32_t *k) {
    uint32_t sum = 0;
    for (int i = 0; i < 32; i++) {
        v[0] += (((v[1] << 4) ^ (v[1] >> 5)) + v[1]) ^ (sum + k[sum & 3]);
        sum += 0x9e3779b9;
        v[1] += (((v[0] << 4) ^ (v[0] >> 5)) + v[0]) ^ (sum + k[(sum >> 11) & 3]);
    }
}
";
        let sem_xtea = analyze_function(
            0x401200,
            &FnEvidence {
                c: Some(xtea_c),
                ..Default::default()
            },
        );
        assert_eq!(sem_xtea.algos, vec![AlgoTag::Xtea]);
    }

    #[test]
    fn detects_murmur3_lcg_splitmix_fnv_siphash_sha_chacha_crc_adler_rc4() {
        let m3 = "0x401000: imul eax, eax, 0xcc9e2d51\n0x401006: imul eax, eax, 0x1b873593\n";
        assert_eq!(
            analyze_function(
                0x401000,
                &FnEvidence {
                    asm: Some(m3),
                    ..Default::default()
                }
            )
            .algos,
            vec![AlgoTag::Murmur3]
        );

        let lcg = "0x401000: imul eax, eax, 0x19660d\n0x401006: add eax, 0x3c6ef35f\n";
        assert_eq!(
            analyze_function(
                0x401000,
                &FnEvidence {
                    asm: Some(lcg),
                    ..Default::default()
                }
            )
            .algos,
            vec![AlgoTag::Lcg]
        );

        let sm64 =
            "0x401000: movabs rax, 0x9e3779b97f4a7c15\n0x40100a: movabs rcx, 0xbf58476d1ce4e5b9\n";
        assert_eq!(
            analyze_function(
                0x401000,
                &FnEvidence {
                    asm: Some(sm64),
                    ..Default::default()
                }
            )
            .algos,
            vec![AlgoTag::Splitmix64]
        );

        let fnv = "0x401000: mov eax, 0x811c9dc5\n0x401005: imul eax, eax, 0x01000193\n";
        assert_eq!(
            analyze_function(
                0x401000,
                &FnEvidence {
                    asm: Some(fnv),
                    ..Default::default()
                }
            )
            .algos,
            vec![AlgoTag::Fnv1a]
        );

        let sip = "0x401000: movabs rax, 0x736f6d6570736575\n";
        assert_eq!(
            analyze_function(
                0x401000,
                &FnEvidence {
                    asm: Some(sip),
                    ..Default::default()
                }
            )
            .algos,
            vec![AlgoTag::Siphash]
        );

        let sha256 = "0x401000: mov eax, 0x6a09e667\n0x401005: add eax, 0x428a2f98\n";
        assert_eq!(
            analyze_function(
                0x401000,
                &FnEvidence {
                    asm: Some(sha256),
                    ..Default::default()
                }
            )
            .algos,
            vec![AlgoTag::Sha256]
        );

        let adler = "for (int i = 0; i < n; i++) { a = (a + p[i]) % 0xfff1; }";
        assert_eq!(
            analyze_function(
                0x401000,
                &FnEvidence {
                    c: Some(adler),
                    ..Default::default()
                }
            )
            .algos,
            vec![AlgoTag::Adler32]
        );

        let rc4 = "\
void ksa(uint8_t *s, uint8_t *k) {
    for (int i = 0; i < 0x100; i++) { s[i] = i; }
    int j = 0;
    for (int i = 0; i < 256; i++) {
        j = (j + s[i] + k[i & 0xff]) & 0xff;
        uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
    }
}
";
        assert_eq!(
            analyze_function(
                0x401000,
                &FnEvidence {
                    c: Some(rc4),
                    ..Default::default()
                }
            )
            .algos,
            vec![AlgoTag::Rc4]
        );
    }

    #[test]
    fn detects_simd_vector_aes_ni_jump_table_and_audit_patterns() {
        let simd_asm = "\
0x401000: movdqa xmm0, [dat_402100]
0x401008: movdqa xmm1, [dat_402110]
0x401010: paddd xmm0, xmm1
0x401014: pxor xmm0, xmm2
0x401018: pmuludq xmm0, xmm1
0x40101c: psrld xmm0, 0x10
0x401020: por xmm0, xmm3
0x401024: pand xmm0, xmm4
0x401028: aesenc xmm0, xmm1
0x40102c: jmp qword ptr [rax*8 + 0x404000]
";
        let sem = analyze_function(
            0x401000,
            &FnEvidence {
                asm: Some(simd_asm),
                rodata_tags: &["aes-sbox"],
                ..Default::default()
            },
        );
        assert!(sem.algos.contains(&AlgoTag::SimdVector), "{:?}", sem.algos);
        assert!(sem.algos.contains(&AlgoTag::AesNi), "{:?}", sem.algos);
        assert!(sem.algos.contains(&AlgoTag::AesSbox), "{:?}", sem.algos);
        assert!(sem.algos.contains(&AlgoTag::JumpTable), "{:?}", sem.algos);

        let audit_asm = "\
0x402000: imul rdi, rsi
0x402004: call 0x400500
0x402009: cmp eax, 0x100
0x40200e: jle 0x402020
0x402010: ret
";
        let imports = vec![
            "malloc".to_string(),
            "memcpy".to_string(),
            "__strcpy_chk".to_string(),
            "system".to_string(),
        ];
        let asem = analyze_function(
            0x402000,
            &FnEvidence {
                asm: Some(audit_asm),
                imports: &imports,
                ..Default::default()
            },
        );
        assert!(
            asem.audits.contains(&AuditTag::UnboundedCopy),
            "{:?}",
            asem.audits
        );
        assert!(
            asem.audits.contains(&AuditTag::CopySink),
            "{:?}",
            asem.audits
        );
        assert!(
            asem.audits.contains(&AuditTag::AllocMul),
            "{:?}",
            asem.audits
        );
        assert!(
            asem.audits.contains(&AuditTag::SignedCmpGuard),
            "{:?}",
            asem.audits
        );
        assert!(
            asem.audits.contains(&AuditTag::ProcessApi),
            "{:?}",
            asem.audits
        );
    }

    #[test]
    fn large_matcher_finds_every_pattern_once_at_every_alignment() {
        let m = raw_matcher();
        // Only the FNV-1a 64 prime has no window free of padding grams.
        let dropped: Vec<u64> = RAW_CONSTS_64
            .iter()
            .copied()
            .filter(|c| {
                !m.patterns
                    .iter()
                    .any(|p| p.evidence == LargeEvidence::Imm64(*c))
            })
            .collect();
        assert_eq!(dropped, vec![0x0000_0100_0000_01b3]);
        for (idx, p) in m.patterns.iter().enumerate() {
            for shift in 0..6 {
                let mut buf = vec![0x90u8; 64];
                buf[shift + 8..shift + 8 + p.bytes.len()].copy_from_slice(&p.bytes);
                let mut per = vec![0u16; m.patterns.len()];
                let mut out = Vec::new();
                m.scan(&buf, buf.len(), true, &mut per, usize::MAX, &mut out);
                let mine: Vec<usize> = out
                    .iter()
                    .filter(|&&(_, i)| usize::from(i) == idx)
                    .map(|&(o, _)| o)
                    .collect();
                assert_eq!(mine, vec![shift + 8], "{:?} shift {shift}", p.evidence);
            }
        }
    }

    #[test]
    fn scan_raw_constants_matches_per_constant_windows() {
        let naive = |bytes: &[u8]| {
            let mut c64: Vec<u64> = RAW_CONSTS_64
                .iter()
                .copied()
                .filter(|c| {
                    let (le, be) = (c.to_le_bytes(), c.to_be_bytes());
                    bytes.windows(8).any(|w| w == le || w == be)
                })
                .collect();
            let mut c32: Vec<u32> = RAW_CONSTS_32
                .iter()
                .copied()
                .filter(|c| {
                    let (le, be) = (c.to_le_bytes(), c.to_be_bytes());
                    bytes.windows(4).any(|w| w == le || w == be)
                })
                .collect();
            c64.sort_unstable();
            c32.sort_unstable();
            (c64, c32)
        };
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for round in 0..64u32 {
            let mut buf: Vec<u8> = (0..1024).map(|_| next() as u8).collect();
            if round.is_multiple_of(2) {
                buf.iter_mut().take(512).for_each(|b| *b = 0);
            }
            for _ in 0..6 {
                let pick = next() as usize;
                let at = (next() as usize) % (buf.len() - 8);
                let be = next() & 1 == 1;
                if pick.is_multiple_of(2) {
                    let c = RAW_CONSTS_64[pick / 2 % RAW_CONSTS_64.len()];
                    let b = if be { c.to_be_bytes() } else { c.to_le_bytes() };
                    buf[at..at + 8].copy_from_slice(&b);
                } else {
                    let c = RAW_CONSTS_32[pick / 2 % RAW_CONSTS_32.len()];
                    let b = if be { c.to_be_bytes() } else { c.to_le_bytes() };
                    buf[at..at + 4].copy_from_slice(&b);
                }
            }
            // The unindexed FNV-1a 64 prime still counts on small buffers.
            if round.is_multiple_of(3) {
                buf[700..708].copy_from_slice(&0x0000_0100_0000_01b3u64.to_le_bytes());
            }
            let (mut c64, mut c32) = (Vec::new(), Vec::new());
            scan_raw_constants(&buf, &mut c64, &mut c32);
            c64.sort_unstable();
            c32.sort_unstable();
            assert_eq!((c64, c32), naive(&buf), "round {round}");
        }
    }

    /// Sample + facts for a large (>2,000 fn) workspace:
    /// code `[0x400000, +16 * n_fns)` at file offset 0 (one 16-byte fn each, the last
    /// one library), `.rodata` at `0x500000` right after it.
    struct LargeFixture {
        dir: std::path::PathBuf,
        env: LyseEnv,
        snap: WorkspaceSnapshot,
    }

    impl Drop for LargeFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    const LF_CODE_VA: u64 = 0x40_0000;
    const LF_RO_VA: u64 = 0x50_0000;
    const LF_FNS: u64 = 2_100;
    const LF_LIB_FN: u64 = LF_CODE_VA + (LF_FNS - 1) * 16;

    fn large_fixture(
        name: &str,
        code_patch: &[(u64, &[u8])],
        ro: &[u8],
        xrefs: &[(u64, u64)],
        write_sample: bool,
    ) -> LargeFixture {
        sized_fixture(name, LF_FNS, None, code_patch, ro, xrefs, write_sample)
    }

    /// [`large_fixture`] with `n_fns` functions (the last one library) and an optional
    /// `meta.format`.
    fn sized_fixture(
        name: &str,
        n_fns: u64,
        format: Option<&str>,
        code_patch: &[(u64, &[u8])],
        ro: &[u8],
        xrefs: &[(u64, u64)],
        write_sample: bool,
    ) -> LargeFixture {
        let lib_fn = LF_CODE_VA + (n_fns - 1) * 16;
        let dir = std::env::temp_dir().join(format!("lyse-sem-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let samples_dir = dir.join("samples");
        let ws_dir = dir.join("ws");
        std::fs::create_dir_all(&samples_dir).unwrap();
        std::fs::create_dir_all(&ws_dir).unwrap();

        let code_len = n_fns * 16;
        let mut raw = vec![0xccu8; code_len as usize];
        for &(va, bytes) in code_patch {
            let off = (va - LF_CODE_VA) as usize;
            raw[off..off + bytes.len()].copy_from_slice(bytes);
        }
        raw.extend_from_slice(ro);
        let slice = lyse_proto::id::SliceSha256::digest(&raw);
        if write_sample {
            std::fs::write(samples_dir.join(slice.to_string()), &raw).unwrap();
        }

        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE seg(va INTEGER PRIMARY KEY, size INTEGER, file_off INTEGER, file_size INTEGER, perm TEXT, kind TEXT);
             CREATE TABLE fn(entry_va INTEGER PRIMARY KEY, size INTEGER NOT NULL, lib INTEGER NOT NULL, flags INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE xref(from_va INTEGER NOT NULL, to_va INTEGER NOT NULL, fn_va INTEGER NOT NULL, kind TEXT NOT NULL);
             CREATE INDEX idx_xref_to_from ON xref(to_va, from_va);
             CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);",
        )
        .unwrap();
        if let Some(f) = format {
            conn.execute("INSERT INTO meta VALUES ('format', ?1)", [f])
                .unwrap();
        }
        conn.execute(
            "INSERT INTO seg VALUES (?1, ?2, 0, ?2, 'r-x', 'code')",
            [LF_CODE_VA as i64, code_len as i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO seg VALUES (?1, ?2, ?3, ?2, 'r--', 'rodata')",
            [LF_RO_VA as i64, ro.len() as i64, code_len as i64],
        )
        .unwrap();
        {
            let mut ins = conn
                .prepare("INSERT INTO fn VALUES (?1, 16, ?2, 0)")
                .unwrap();
            for i in 0..n_fns {
                let va = LF_CODE_VA + i * 16;
                ins.execute([va as i64, i64::from(va == lib_fn)]).unwrap();
            }
        }
        for &(fn_va, to_va) in xrefs {
            conn.execute(
                "INSERT INTO xref VALUES (?1, ?2, ?3, 'data_read')",
                [(fn_va + 4) as i64, to_va as i64, fn_va as i64],
            )
            .unwrap();
        }

        let snap = WorkspaceSnapshot {
            slice_sha256: slice,
            ws_dir,
            manifest: lyse_proto::manifest::Manifest {
                manifest_version: lyse_proto::manifest::MANIFEST_VERSION,
                slice_sha256: slice,
                generation: 1,
                claims_seq: 0,
                tier: lyse_proto::attest::IsolationTier::MicrovmStrict,
                app_fns: n_fns - 1,
                lib_fns: 1,
                pseudocode_fns: 0,
                asm_fns: 0,
                idx_files: BTreeMap::new(),
            },
            facts: conn,
        };
        let env = LyseEnv {
            state_dir: dir.clone(),
            trust_pub_path: dir.join("trust.pub"),
            ws_override: None,
        };
        LargeFixture { dir, env, snap }
    }

    fn movabs_rax(imm: u64) -> Vec<u8> {
        let mut v = vec![0x48, 0xb8];
        v.extend_from_slice(&imm.to_le_bytes());
        v
    }

    #[test]
    fn large_scan_detects_xxhash64_in_code_and_skips_library_fns() {
        let app_fn = LF_CODE_VA + 1_500 * 16;
        let xxh = movabs_rax(0x9e37_79b1_85eb_ca87);
        let fx = large_fixture(
            "xxh",
            &[(app_fn + 2, &xxh), (LF_LIB_FN + 2, &xxh)],
            &[0u8; 64],
            &[],
            true,
        );
        let sem = scan_large_binary_algos(&fx.env, &fx.snap);
        assert_eq!(sem.by_fn.keys().copied().collect::<Vec<_>>(), vec![app_fn]);
        assert_eq!(sem.get(app_fn).unwrap().algos, vec![AlgoTag::Xxhash64]);
        assert_eq!(
            sem.format_status_algo(6).as_deref(),
            Some("algo: 0x405dc0[xxhash64]")
        );
    }

    #[test]
    fn large_scan_maps_rodata_sbox_through_xref_and_ignores_text() {
        let aes_fn = LF_CODE_VA + 100 * 16;
        let text_fn = LF_CODE_VA + 200 * 16;
        let mut ro = vec![0u8; 0x200];
        ro[0x100..0x110].copy_from_slice(&[
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
            0xab, 0x76,
        ]);
        // Plain text holding `expa` + `nd 3` (ChaCha sigma words) must not tag anything.
        ro[0x40..0x52].copy_from_slice(b"expand 3 columns\0\0");
        let fx = large_fixture(
            "aes",
            &[],
            &ro,
            &[
                (aes_fn, LF_RO_VA + 0x100),
                (LF_LIB_FN, LF_RO_VA + 0x100),
                (text_fn, LF_RO_VA + 0x40),
            ],
            true,
        );
        let sem = scan_large_binary_algos(&fx.env, &fx.snap);
        assert_eq!(sem.by_fn.keys().copied().collect::<Vec<_>>(), vec![aes_fn]);
        assert_eq!(sem.get(aes_fn).unwrap().algos, vec![AlgoTag::AesSbox]);
    }

    #[test]
    fn large_scan_returns_empty_without_sample() {
        let xxh = movabs_rax(0x9e37_79b1_85eb_ca87);
        let fx = large_fixture(
            "nosample",
            &[(LF_CODE_VA + 2, &xxh)],
            &[0u8; 64],
            &[],
            false,
        );
        assert!(scan_large_binary_algos(&fx.env, &fx.snap).by_fn.is_empty());
    }

    #[test]
    fn large_scan_skips_code_only_cstring_in_rx_and_detects_rodata_siphash() {
        let str_fn = LF_CODE_VA + 300 * 16;
        let sip_fn = LF_CODE_VA + 400 * 16;
        // Put plain text containing "expa" + "nd 3" outside any function inside the `r-x`
        // segment (modeling Mach-O `__TEXT,__cstring`), referenced by `str_fn`.
        let cstr_va = LF_CODE_VA + 350 * 16;
        let mut ro = vec![0u8; 0x200];
        // Put two 8-byte SipHash IVs in `.rodata`, referenced by `sip_fn`.
        ro[0x80..0x88].copy_from_slice(&0x736f_6d65_7073_6575u64.to_le_bytes());
        ro[0x88..0x90].copy_from_slice(&0x646f_7261_6e64_6f6du64.to_le_bytes());
        let fx = large_fixture(
            "siphash-and-cstr",
            &[(cstr_va, b"expand 3 columns")],
            &ro,
            &[(str_fn, cstr_va), (sip_fn, LF_RO_VA + 0x80)],
            true,
        );
        fx.snap
            .facts
            .execute("DELETE FROM fn WHERE entry_va = ?1", [cstr_va as i64])
            .unwrap();
        let sem = scan_large_binary_algos(&fx.env, &fx.snap);
        assert!(sem.get(str_fn).is_none(), "cstr in r-x must not tag chacha");
        assert_eq!(sem.get(sip_fn).unwrap().algos, vec![AlgoTag::Siphash]);
    }

    // -----------------------------------------------------------------------
    // AArch64 `movz`/`movn`/`movk` decoder
    // -----------------------------------------------------------------------

    const MOVZ_X: u32 = 0xd280_0000;
    const MOVN_X: u32 = 0x9280_0000;
    const MOVK_X: u32 = 0xf280_0000;
    const MOVZ_W: u32 = 0x5280_0000;
    const MOVN_W: u32 = 0x1280_0000;
    const MOVK_W: u32 = 0x7280_0000;
    const NOP: u32 = 0xd503_201f;
    const RET: u32 = 0xd65f_03c0;

    fn mw(op: u32, rd: u32, imm: u16, hw: u32) -> u32 {
        op | (hw << 21) | (u32::from(imm) << 5) | rd
    }

    /// `movz xR, lane0` + `movk xR, laneN` for every lane, the way clang builds `v`.
    fn mov_x(rd: u32, v: u64) -> Vec<u32> {
        let lane = |i: u32| ((v >> (16 * i)) & 0xffff) as u16;
        let mut w = vec![mw(MOVZ_X, rd, lane(0), 0)];
        w.extend((1..4).map(|i| mw(MOVK_X, rd, lane(i), i)));
        w
    }

    fn a64(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn decode(words: &[u32], singles: bool) -> Vec<MovImm> {
        let mut out = Vec::new();
        scan_aarch64_mov_imms(&a64(words), 0x1000, singles, |m| out.push(m));
        out
    }

    /// Reference: the decoder fed every word, with no prefilter or block skipping.
    fn decode_naive(words: &[u32], base: u64, singles: bool) -> Vec<MovImm> {
        let mut d = MovDecoder::new();
        let mut out = Vec::new();
        for (i, &w) in words.iter().enumerate() {
            if let Some((start, val, is64, lanes)) = d.step(i as u32, w, singles) {
                out.push(MovImm {
                    va: base + u64::from(start) * 4,
                    val,
                    is64,
                    lanes,
                });
            }
        }
        out
    }

    #[test]
    fn mov_decoder_tracks_interleaved_32_and_64_bit_sequences() {
        let words = [
            mw(MOVZ_X, 0, 0x67c5, 0), // 0x1000
            mw(MOVZ_W, 1, 0x9dc5, 0), // 0x1004
            mw(MOVK_X, 0, 0x1656, 1), // 0x1008
            mw(MOVK_W, 1, 0x811c, 1), // 0x100c
            NOP,                      // 0x1010
            mw(MOVK_X, 0, 0xeb2f, 2), // 0x1014
            mw(MOVK_X, 0, 0x27d4, 3), // 0x1018
            mw(MOVN_X, 2, 0, 0),      // 0x101c: x2 = !0
            mw(MOVK_X, 2, 0x1234, 0), // 0x1020
            mw(MOVZ_W, 3, 0x1, 2),    // 0x1024: 32-bit hw=2 is unallocated
            mw(MOVK_W, 3, 0x2, 1),    // 0x1028: x3 never started
            mw(MOVZ_X, 31, 0x1, 0),   // 0x102c: xzr
            mw(MOVK_X, 31, 0x2, 1),   // 0x1030
            mw(MOVN_W, 4, 0x1, 1),    // 0x1034: w4 = 0x0001ffff ^ ... = 0xfffeffff
            mw(MOVK_W, 4, 0x5678, 0), // 0x1038
            mw(MOVK_W, 0, 0xaaaa, 0), // 0x103c: w write zeroes x0's upper half
        ];
        let m = |va, val, is64, lanes| MovImm {
            va,
            val,
            is64,
            lanes,
        };
        let got = decode(&words, false);
        assert_eq!(
            got,
            vec![
                m(0x1000, 0x1656_67c5, true, 0b11),
                m(0x1004, 0x811c_9dc5, false, 0b11),
                m(0x1000, 0x0000_eb2f_1656_67c5, true, 0b111),
                m(0x1000, 0x27d4_eb2f_1656_67c5, true, 0b1111),
                m(0x101c, 0xffff_ffff_ffff_1234, true, 0b1),
                m(0x1034, 0xfffe_5678, false, 0b11),
                m(0x1000, 0x1656_aaaa, false, 0b11),
            ]
        );
        // `singles` adds every lone `movz`/`movn` (never `xzr` or unallocated forms).
        let singles = decode(&words, true);
        let lone: Vec<MovImm> = singles
            .iter()
            .filter(|s| !got.contains(s))
            .copied()
            .collect();
        assert_eq!(
            lone,
            vec![
                m(0x1000, 0x67c5, true, 0b1),
                m(0x1004, 0x9dc5, false, 0b1),
                m(0x101c, u64::MAX, true, 0b1),
                m(0x1034, 0xfffe_ffff, false, 0b10),
            ]
        );
        assert_eq!(singles.len(), got.len() + lone.len());
    }

    #[test]
    fn mov_decoder_clears_state_at_branches_and_bounds_sequences() {
        let tail = [mw(MOVK_X, 5, 0x1656, 1)];
        for boundary in [
            RET,
            0xd65f_0fff, // retab
            0x1400_0010, // b
            0x9400_0010, // bl
            0xd61f_0200, // br x16
            0xd63f_0100, // blr x8
            0xd73f_0811, // blraa x0, x17
        ] {
            let mut w = vec![mw(MOVZ_X, 5, 0x67c5, 0), boundary];
            w.extend_from_slice(&tail);
            assert!(decode(&w, false).is_empty(), "{boundary:#x}");
        }
        // Conditional branches and other instructions keep the sequence alive.
        let w = [mw(MOVZ_X, 5, 0x67c5, 0), 0x5400_0040, NOP, tail[0]];
        assert_eq!(decode(&w, false).len(), 1);

        // Each `movk` must follow within 16 instructions of the previous one...
        let gap = |n: usize| {
            let mut w = vec![mw(MOVZ_X, 5, 0x67c5, 0)];
            w.extend(std::iter::repeat_n(NOP, n));
            w.push(tail[0]);
            decode(&w, false).len()
        };
        assert_eq!(gap(15), 1);
        assert_eq!(gap(16), 0);
        // ...and within 64 instructions of the sequence start.
        let span = |links: u32| {
            let mut w = vec![mw(MOVZ_X, 5, 0x1, 0)];
            for k in 0..links {
                w.extend(std::iter::repeat_n(NOP, 15));
                w.push(mw(MOVK_X, 5, k as u16, 1 + k % 3));
            }
            decode(&w, false).len()
        };
        assert_eq!(span(3), 3);
        assert_eq!(span(4), 3);
    }

    #[test]
    fn mov_decoder_block_skipping_and_chunking_match_a_naive_pass() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for round in 0..40 {
            let n = 64 + (next() % 3000) as usize;
            // Sparser `mov`s in later rounds, so whole blocks get skipped.
            let density = 64u64 << (round % 4);
            let mut words: Vec<u32> = Vec::with_capacity(n);
            while words.len() < n {
                let r = next();
                let rd = (r % 4) as u32;
                let imm = (r >> 8) as u16;
                let hw = ((r >> 24) % 4) as u32;
                words.push(match (r >> 32) % density {
                    0..=1 => mw(MOVZ_X, rd, imm, hw),
                    2 => mw(MOVN_X, rd, imm, hw),
                    3 => mw(MOVZ_W, rd, imm, hw & 1),
                    4 => mw(MOVN_W, rd, imm, hw & 1),
                    5..=6 => mw(MOVK_X, rd, imm, hw),
                    7 => mw(MOVK_W, rd, imm, hw & 1),
                    8 => RET,
                    // Long runs of plain code let whole blocks be skipped.
                    _ => NOP,
                });
            }
            let code = a64(&words);
            for singles in [false, true] {
                let want = decode_naive(&words, 0x8000, singles);
                let mut got = Vec::new();
                scan_aarch64_mov_imms(&code, 0x8000, singles, |m| got.push(m));
                assert_eq!(got, want, "round {round} singles {singles}");

                // Chunked like `scan_large_binary_algos`: one block of lookback.
                let lookback = MOV_BLOCK_WORDS * 4;
                let chunk = 4 * (1 + (next() % 700) as usize);
                let mut got = Vec::new();
                let mut pos = 0usize;
                while pos < code.len() {
                    let back = pos.min(lookback);
                    let end = (pos + chunk).min(code.len());
                    scan_aarch64_mov_imms_chunk(
                        &code[pos - back..end],
                        0x8000 + (pos - back) as u64,
                        back / 4,
                        singles,
                        |m| got.push(m),
                    );
                    pos = end;
                }
                assert_eq!(got, want, "round {round} chunk {chunk} singles {singles}");
            }
        }
    }

    #[test]
    fn mov_imm_constants_feed_the_classifier() {
        let mut words = mov_x(8, 0x9e37_79b1_85eb_ca87);
        words.extend([mw(MOVZ_W, 9, 0x9dc5, 0), mw(MOVK_W, 9, 0x811c, 1), RET]);
        let (mut e64, mut e32) = (Vec::new(), Vec::new());
        scan_mov_imm_constants(&a64(&words), 0x1000, &mut e64, &mut e32);
        assert_eq!(e64, vec![0x9e37_79b1_85eb_ca87]);
        assert_eq!(e32, vec![0x811c_9dc5]);
        let sem = analyze_function(
            0x1000,
            &FnEvidence {
                extra_imms64: &e64,
                extra_imms32: &e32,
                ..Default::default()
            },
        );
        assert_eq!(sem.algos, vec![AlgoTag::Xxhash64, AlgoTag::Fnv1a]);
        // A 64-bit constant is built low halfword first, so its partial values are its
        // low halves: none may alias a 32-bit constant.
        let (_, set32) = raw_const_sets();
        for &c in RAW_CONSTS_64 {
            assert!(!set32.contains(&(c as u32)), "{c:#x}");
        }
    }

    #[test]
    fn large_scan_decodes_aarch64_mov_sequences_across_chunks() {
        // 20,000 fns: 320,000 code bytes, past the 256 KiB read chunk. The sequence at
        // `straddle` starts in the last word of the first chunk.
        let n_fns = 20_000;
        let app_fn = LF_CODE_VA + 1_500 * 16;
        let lib_fn = LF_CODE_VA + (n_fns - 1) * 16;
        let straddle = LF_CODE_VA + LARGE_SCAN_CHUNK as u64 - 16;
        let xxh = a64(&mov_x(3, 0x9e37_79b1_85eb_ca87));
        let mut split = vec![0xccu8; 12];
        split.extend(a64(&mov_x(4, 0x9e37_79b9_7f4a_7c15)));
        let fx = sized_fixture(
            "a64",
            n_fns,
            Some("macho-arm64"),
            &[(app_fn, &xxh), (lib_fn, &xxh), (straddle, &split)],
            &[0u8; 64],
            &[],
            true,
        );
        let sem = scan_large_binary_algos(&fx.env, &fx.snap);
        assert_eq!(sem.get(app_fn).unwrap().algos, vec![AlgoTag::Xxhash64]);
        assert_eq!(sem.get(straddle).unwrap().algos, vec![AlgoTag::Splitmix64]);
        assert!(sem.get(lib_fn).is_none());
        assert_eq!(sem.by_fn.len(), 2);

        // Not decoded on other formats: the same words are no constant there.
        drop(fx);
        let fx = sized_fixture(
            "a64-x86",
            2_100,
            Some("elf-x86_64"),
            &[(app_fn, &xxh)],
            &[0u8; 64],
            &[],
            true,
        );
        assert!(scan_large_binary_algos(&fx.env, &fx.snap).by_fn.is_empty());
    }

    #[test]
    fn workspace_scan_merges_large_scan_in_the_dead_zone() {
        // 1,000 fns: above the 512-fn raw code-scan cap, below the 2,000-fn status cap.
        let n_fns = 1_000;
        let xxh_fn = LF_CODE_VA + 700 * 16;
        let a64_fn = LF_CODE_VA + 800 * 16;
        let xxh = movabs_rax(0x9e37_79b1_85eb_ca87);
        let fx = sized_fixture(
            "deadzone",
            n_fns,
            None,
            &[(xxh_fn + 2, &xxh)],
            &[0u8; 64],
            &[],
            true,
        );
        // The cached render of `xxh_fn` holds an audit hint the merge must keep.
        std::fs::create_dir_all(fx.snap.ws_dir.join("fn")).unwrap();
        std::fs::write(
            fx.snap.ws_dir.join("fn").join(format!("0x{xxh_fn:x}.asm")),
            format!("// lyse gen=1\n0x{xxh_fn:x}: call strcpy\n"),
        )
        .unwrap();
        let sem = scan_workspace(&fx.env, &fx.snap);
        let s = sem.get(xxh_fn).unwrap();
        assert_eq!(s.algos, vec![AlgoTag::Xxhash64]);
        assert_eq!(s.audits, vec![AuditTag::UnboundedCopy]);
        assert_eq!(s.apis, vec!["strcpy".to_string()]);
        drop(fx);

        // Same on AArch64, where the constant is a `movz`/`movk` sequence.
        let seq = a64(&mov_x(3, 0x9e37_79b1_85eb_ca87));
        let fx = sized_fixture(
            "deadzone-a64",
            n_fns,
            Some("elf-aarch64"),
            &[(a64_fn, &seq)],
            &[0u8; 64],
            &[],
            true,
        );
        let sem = scan_workspace(&fx.env, &fx.snap);
        assert_eq!(sem.get(a64_fn).unwrap().algos, vec![AlgoTag::Xxhash64]);
        drop(fx);

        // At or below 512 fns the per-function scan decodes AArch64 code itself.
        let fx = sized_fixture(
            "small-a64",
            400,
            Some("macho-arm64e"),
            &[(LF_CODE_VA + 300 * 16, &seq)],
            &[0u8; 64],
            &[],
            true,
        );
        let sem = scan_workspace(&fx.env, &fx.snap);
        assert_eq!(
            sem.get(LF_CODE_VA + 300 * 16).unwrap().algos,
            vec![AlgoTag::Xxhash64]
        );
    }

    #[test]
    fn workspace_scan_merges_large_scan_past_the_rodata_ref_cap() {
        // 300 fns can be code-scanned, but fn 0 references 300 `.rodata` objects, so the
        // AES S-box behind the 260th reference is past `MAX_RODATA_SCAN_REFS`.
        let sbox_fn = LF_CODE_VA + 200 * 16;
        let mut ro = vec![0u8; 300 * 16];
        ro[259 * 16..259 * 16 + 16].copy_from_slice(&[
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
            0xab, 0x76,
        ]);
        let mut xrefs: Vec<(u64, u64)> =
            (0..300).map(|i| (LF_CODE_VA, LF_RO_VA + i * 16)).collect();
        xrefs.push((sbox_fn, LF_RO_VA + 259 * 16));
        let fx = sized_fixture("rocap", 300, None, &[], &ro, &xrefs, true);
        let sem = scan_workspace(&fx.env, &fx.snap);
        assert_eq!(sem.get(sbox_fn).unwrap().algos, vec![AlgoTag::AesSbox]);
    }

    #[test]
    fn status_algo_ranks_specific_tags_above_generic_ones() {
        let mut ws = WorkspaceSemantics::default();
        for (va, algos) in [
            (0x10, vec![AlgoTag::SimdVector, AlgoTag::JumpTable]),
            (0x20, vec![AlgoTag::Lcg]),
            (0x30, vec![AlgoTag::Adler32, AlgoTag::Lcg]),
            (0x40, vec![AlgoTag::Xxhash64]),
            (0x50, vec![AlgoTag::Crc32, AlgoTag::SimdVector]),
            (0x60, vec![AlgoTag::Xxhash64]),
        ] {
            ws.by_fn.insert(
                va,
                FnSemantics {
                    va,
                    algos,
                    ..FnSemantics::default()
                },
            );
        }
        assert_eq!(
            ws.format_status_algo(6).as_deref(),
            Some(
                "algo: 0x50[crc32,simd-vector] 0x40[xxhash64] 0x60[xxhash64] \
                 0x30[adler32,lcg] 0x20[lcg] 0x10[simd-vector,jump-table]"
            )
        );

        // Merging unions algo tags and keeps audit tags, APIs, and guards.
        let mut other = WorkspaceSemantics::default();
        for (va, algos) in [
            (0x20, vec![AlgoTag::Sha256, AlgoTag::Lcg]),
            (0x70, vec![AlgoTag::Md5]),
        ] {
            other.by_fn.insert(
                va,
                FnSemantics {
                    va,
                    algos,
                    ..FnSemantics::default()
                },
            );
        }
        let e = ws.by_fn.get_mut(&0x20).unwrap();
        e.audits = vec![AuditTag::CopySink];
        e.apis = vec!["memcpy".to_string()];
        e.guard_count = 3;
        ws.merge_algos(other);
        let e = ws.get(0x20).unwrap();
        assert_eq!(e.algos, vec![AlgoTag::Sha256, AlgoTag::Lcg]);
        assert_eq!(
            (e.audits.clone(), e.apis.clone(), e.guard_count),
            (vec![AuditTag::CopySink], vec!["memcpy".to_string()], 3)
        );
        assert_eq!(ws.get(0x70).unwrap().algos, vec![AlgoTag::Md5]);
    }
}
