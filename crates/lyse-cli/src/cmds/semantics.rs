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

    /// Top `limit` functions with algorithm hits, highest specificity first.
    pub fn top_algo_fns(&self, limit: usize) -> Vec<&FnSemantics> {
        let mut hits: Vec<&FnSemantics> = self
            .by_fn
            .values()
            .filter(|s| !s.algos.is_empty())
            .collect();
        hits.sort_by_key(|s| (std::cmp::Reverse(s.algo_score()), s.va));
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
pub(crate) const MAX_FULL_SCAN_FNS: u64 = 2_000;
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
];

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
];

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
            // If no cached asm/c exists yet, scan the function's raw machine code bytes.
            if asm.is_none()
                && c.is_none()
                && ctx.size > 0
                && ctx.size <= MAX_CODE_SCAN_FN_BYTES
                && let Some(raw) = read_va_bytes(sample_file, &segs, va, ctx.size)
            {
                scan_raw_constants(&raw, &mut extra64, &mut extra32);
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
    let sample = File::open(env.sample_path(&snap.slice_sha256)).ok();
    let segs = snap.segments(&schema).unwrap_or_default();
    let mut fn_ro_tags: HashMap<u64, Vec<&'static str>> = HashMap::new();
    let mut fn_extra64: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut fn_extra32: HashMap<u64, Vec<u32>> = HashMap::new();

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
        let mut scanned_refs = 0usize;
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
            if asm.is_some() || c.is_some() {
                scan_dat_refs_in_text(sample_file, &segs, asm, c, &mut ro, &mut e64, &mut e32);
            } else if can_scan_code
                && size > 0
                && size <= MAX_CODE_SCAN_FN_BYTES
                && let Some(raw) = read_va_bytes(sample_file, &segs, va, size)
            {
                scan_raw_constants(&raw, &mut e64, &mut e32);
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

fn scan_raw_constants(bytes: &[u8], out64: &mut Vec<u64>, out32: &mut Vec<u32>) {
    if bytes.len() >= 8 {
        for &c in RAW_CONSTS_64 {
            let le = c.to_le_bytes();
            let be = c.to_be_bytes();
            if bytes.windows(8).any(|w| w == le || w == be) {
                out64.push(c);
            }
        }
    }
    if bytes.len() >= 4 {
        for &c in RAW_CONSTS_32 {
            let le = c.to_le_bytes();
            let be = c.to_be_bytes();
            if bytes.windows(4).any(|w| w == le || w == be) {
                out32.push(c);
            }
        }
    }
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
}
