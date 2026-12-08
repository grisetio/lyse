//! `lyse-bench perf-synth --out <DIR>`: synthetic published `$LYSE_STATE` for
//! the G-READ gate (ARCHITECTURE.md 3.9, `tests/perf/queries.sql`,
//! `scripts/perf-gate.py`).
//!
//! The fixture follows the contract in the header of `queries.sql`, and it is
//! coherent for `lyse-cli`: handles hash the sample bytes they point at, `seg`
//! maps every probed address into `samples/<slice_sha256>`, rendered `fn/`
//! files carry the current generation, and attestations verify against
//! `trust.pub`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ed25519_dalek::{Signer, SigningKey};
use lyse_proto::attest::{
    ATTESTATION_SCHEMA_VERSION, AssumptionCode, AttestationPayload, BlockCoverage, DataModel,
    EvidenceZone, IsolationTier, TargetArchAbi, TargetTriple, Verdict,
};
use lyse_proto::claim::{ClaimValue, NoteClaimValue, NoteTag, compute_claim_hash};
use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::id::{
    BinarySha256, FnContentHash, FnHashAlg, FnId, JobId, JobKind, JobState, Sha256, SliceId,
    SliceSha256, job_key,
};
use lyse_proto::manifest::{FnFileHeader, FnRenderKind, MANIFEST_VERSION, Manifest, RenderEngine};
use lyse_proto::token::{
    Keyword, Layout, Operator, Punct, Radix, Token, lookup_mnemonic, lookup_register,
};
use lyse_render::{
    CallRow, CallTarget, ClaimSubject, ClaimsOverlay, DataModel as RenderDataModel, FnOrigin,
    FunctionRow, ImportRow, SegKind, SegPerms, SegmentRow, StrEncoding, StringRow, WorkspaceFacts,
    XrefKind, XrefRow, fn_file_name, idx_manifest_entries, render_function_asm, render_function_c,
    render_idx_files,
};
use rusqlite::{Connection, OpenFlags, params};

use crate::state::{
    CheckRow, ClaimRow, FACTS_DDL, JobRow, SnapshotBuilder, StateLayout, publish_claims,
    publish_jobs, write_fn_file, write_readonly,
};
use crate::util::{Result, err, make_tree_writable};
use crate::{bail, util};

// Fixture contract, mirrored from the header of tests/perf/queries.sql.
pub const SLICE_SEED: &[u8] = b"lyse-perf-synth-v1";
pub const SLICE_SHA256_HEX: &str =
    "48e9ed03e050e36cf2838c94b2febacffa95c016c2a285d7c53d1ba5fe4e79ca";
pub const FN_BASE: u64 = 0x1_0000_4000;
pub const FN_STRIDE: u64 = 0x80;
pub const STR_BASE: u64 = 0x1_0080_0000;
pub const STR_STRIDE: u64 = 0x40;
pub const IMP_BASE: u64 = 0x1_0090_0000;
pub const STUB_BASE: u64 = 0x1_0070_0000;
pub const PROBE_FN: u64 = FN_BASE + FN_STRIDE * 1232;
pub const GEN: u64 = 42;
pub const NEED_GEN: u64 = 40;

const IMAGE_BASE: u64 = 0x1_0000_0000;
const TEXT_SIZE: u64 = 0x70_0000;
const STUBS_SIZE: u64 = 0x10_0000;
const CSTR_SIZE: u64 = 0x10_0000;
const GOT_SIZE: u64 = 0x1_0000;
const BSS_SIZE: u64 = 0x4_0000;
const STR_LEN: usize = 24;
/// File offset of the area after the mapped segments that backs strings past
/// the `cstring` segment, and the names of imports, segments, and types.
const EXTRA_BASE: u64 = 0x91_0000;

/// Scale of the fixture. [`Scale::FULL`] is the `queries.sql` contract.
#[derive(Debug, Clone, Copy)]
pub struct Scale {
    pub fns: u64,
    pub strs: u64,
    pub imps: u64,
    pub types: u64,
    pub calls_per_fn: u64,
    pub xrefs_per_fn: u64,
}

impl Scale {
    pub const FULL: Self = Self {
        fns: 20_000,
        strs: 50_000,
        imps: 2_000,
        types: 5_000,
        calls_per_fn: 8,
        xrefs_per_fn: 5,
    };
}

/// Deterministic xorshift64* generator, so every run builds the same fixture.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }
}

pub fn slice_sha256() -> SliceSha256 {
    SliceSha256::digest(SLICE_SEED)
}

/// Summary of a generated fixture.
#[derive(Debug, Clone)]
pub struct SynthReport {
    pub out: PathBuf,
    pub fns: u64,
    pub calls: u64,
    pub xrefs: u64,
    pub strs: u64,
    pub imps: u64,
    pub types: u64,
    pub claims: u64,
    pub attestations: u64,
    pub fn_files: u64,
    pub idx_files: u64,
    pub sample_bytes: u64,
    pub queries: Vec<QueryCheck>,
    pub seconds: f64,
}

/// Parse options and run `perf-synth`.
pub fn cmd_perf_synth(args: &mut lexopt::Parser) -> Result<i32> {
    use lexopt::prelude::*;
    let mut out: Option<PathBuf> = None;
    let mut queries: Option<PathBuf> = None;
    let mut small = false;
    while let Some(arg) = args.next().map_err(|e| err(e.to_string()))? {
        match arg {
            Long("out") => out = Some(args.value().map_err(|e| err(e.to_string()))?.into()),
            Long("queries") => queries = Some(args.value().map_err(|e| err(e.to_string()))?.into()),
            Long("small") => small = true,
            Long("help") | Short('h') => {
                println!(
                    "usage: lyse-bench perf-synth --out <DIR> [--queries <queries.sql>] [--small]\n\n\
                     Writes a synthetic published LYSE_STATE that follows the fixture contract of\n\
                     tests/perf/queries.sql, then checks every statement: it must use indexes and return rows.\n\
                     Set LYSE_STATE=<DIR> and LYSE_TRUST_PUB=<DIR>/trust.pub, and select --ws 48e9ed03e050."
                );
                return Ok(0);
            }
            _ => return Err(err(arg.unexpected().to_string())),
        }
    }
    let out = out.ok_or_else(|| err("perf-synth: --out <DIR> is required"))?;
    let scale = if small {
        Scale {
            fns: 2_000,
            strs: 5_000,
            imps: 200,
            types: 500,
            ..Scale::FULL
        }
    } else {
        Scale::FULL
    };
    let queries_text = load_queries_text(queries.as_deref())?;
    let rep = synthesize(&out, scale, &queries_text)?;
    let failed: Vec<&QueryCheck> = rep
        .queries
        .iter()
        .filter(|q| !q.problems.is_empty())
        .collect();
    println!(
        "perf-synth: {} {} ({:.1}s)",
        if failed.is_empty() { "PASS" } else { "FAIL" },
        rep.out.display(),
        rep.seconds
    );
    println!(
        "  facts.db  fn {}  call {}  xref {}  str {}  imp {}  type {}",
        rep.fns, rep.calls, rep.xrefs, rep.strs, rep.imps, rep.types
    );
    println!(
        "  claims.db claims {}  signed attestations {}  |  fn/ files {}  idx/ files {}  sample {} bytes",
        rep.claims, rep.attestations, rep.fn_files, rep.idx_files, rep.sample_bytes
    );
    println!(
        "  queries.sql: {}/{} statements indexed and non-empty",
        rep.queries.len() - failed.len(),
        rep.queries.len()
    );
    for q in &rep.queries {
        if q.problems.is_empty() {
            println!("    ok   {:<22} {:>5} rows", q.name, q.rows);
        }
    }
    for q in failed {
        println!("    FAIL {:<22} {:>5} rows", q.name, q.rows);
        for p in &q.problems {
            println!("         error: {p}");
        }
        for d in &q.plan {
            println!("         plan:  {d}");
        }
    }
    println!(
        "  use: LYSE_STATE={} LYSE_TRUST_PUB={} lyse --ws {} ...",
        rep.out.display(),
        rep.out.join("trust.pub").display(),
        &SLICE_SHA256_HEX[..12]
    );
    Ok(if rep.queries.iter().all(|q| q.problems.is_empty()) {
        0
    } else {
        1
    })
}

/// Read `queries.sql` from `path`, or from the repository, or fall back to the
/// copy compiled into this binary.
pub fn load_queries_text(path: Option<&Path>) -> Result<String> {
    if let Some(p) = path {
        return fs::read_to_string(p).map_err(|e| err(format!("cannot read {}: {e}", p.display())));
    }
    let p = util::repo_root().join("tests/perf/queries.sql");
    Ok(fs::read_to_string(p)
        .unwrap_or_else(|_| include_str!("../../../tests/perf/queries.sql").to_string()))
}

/// Build the fixture in a temporary sibling directory and swap it into `out`.
pub fn synthesize(out: &Path, scale: Scale, queries_text: &str) -> Result<SynthReport> {
    let start = Instant::now();
    if slice_sha256().to_string() != SLICE_SHA256_HEX {
        bail!("slice_sha256 constant does not match SHA-256(\"lyse-perf-synth-v1\")");
    }
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let name = out
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| err("--out needs a directory name"))?;
    let build = parent.join(format!(".{name}.build-{}", std::process::id()));
    if build.exists() {
        make_tree_writable(&build);
        fs::remove_dir_all(&build)?;
    }
    let mut rep = build_state(&build, scale)?;
    rep.queries = check_queries(&build, queries_text)?;
    if out.exists() {
        make_tree_writable(out);
        fs::remove_dir_all(out)?;
    }
    fs::rename(&build, out)?;
    rep.out = out.canonicalize().unwrap_or_else(|_| out.to_path_buf());
    rep.seconds = start.elapsed().as_secs_f64();
    Ok(rep)
}

struct Names {
    bytes: Vec<u8>,
}

impl Names {
    /// Append `raw` to the extra area and return a `fo:` symbol handle and its offset.
    fn add(&mut self, raw: &[u8]) -> (Handle, u64) {
        let off = EXTRA_BASE + self.bytes.len() as u64;
        self.bytes.extend_from_slice(raw);
        self.bytes.push(0);
        (
            Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::FileOff(off), raw),
            off,
        )
    }
}

fn fn_va(i: u64) -> u64 {
    FN_BASE + FN_STRIDE * i
}

fn fn_bytes(i: u64) -> Vec<u8> {
    // AArch64: stp x29, x30, [sp, #-16]!; mov x29, sp; nops with a varying
    // immediate move; ldp x29, x30, [sp], #16; ret.
    let mut words: Vec<u32> = vec![0xa9bf_7bfd, 0x9100_03fd];
    while words.len() < (FN_STRIDE / 4) as usize - 2 {
        let k = words.len() as u32;
        words.push(0xd280_0000 | ((((i as u32).wrapping_add(k)) & 0xffff) << 5));
    }
    words.push(0xa8c1_7bfd);
    words.push(0xd65f_03c0);
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn str_bytes(i: u64) -> [u8; STR_LEN] {
    let mut b = [b' '; STR_LEN];
    let s = format!("perf string {i:06} ok");
    b[..s.len()].copy_from_slice(s.as_bytes());
    b[STR_LEN - 1] = 0;
    b
}

fn str_file_off(i: u64) -> u64 {
    let va = STR_BASE + STR_STRIDE * i;
    if va + STR_STRIDE <= STR_BASE + CSTR_SIZE {
        va - IMAGE_BASE
    } else {
        // Beyond the mapped cstring segment: backed by the extra area.
        let first_extra = CSTR_SIZE / STR_STRIDE;
        EXTRA_BASE + 0x40_0000 + STR_STRIDE * (i - first_extra)
    }
}

/// Build every file of the state tree under `root`.
pub fn build_state(root: &Path, scale: Scale) -> Result<SynthReport> {
    let layout = StateLayout::new(root);
    layout.create_skeleton()?;
    let slice = slice_sha256();
    let slice_hex = slice.to_string();
    let ws = layout.create_workspace(&slice)?;
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);

    // ---- sample bytes ----------------------------------------------------
    let first_extra_str = CSTR_SIZE / STR_STRIDE;
    let extra_strs = scale.strs.saturating_sub(first_extra_str);
    let sample_len = EXTRA_BASE + 0x40_0000 + STR_STRIDE * extra_strs;
    let mut sample = vec![0u8; sample_len as usize];
    let mut fn_hashes = Vec::with_capacity(scale.fns as usize);
    for i in 0..scale.fns {
        let off = (fn_va(i) - IMAGE_BASE) as usize;
        let b = fn_bytes(i);
        sample[off..off + b.len()].copy_from_slice(&b);
        fn_hashes.push(Sha256::digest(&b));
    }
    for i in 0..scale.imps {
        let off = (STUB_BASE + 12 * i - IMAGE_BASE) as usize;
        // adrp x16, 0; ldr x16, [x16]; br x16
        for (k, w) in [0x9000_0010u32, 0xf940_0210, 0xd61f_0200]
            .iter()
            .enumerate()
        {
            sample[off + 4 * k..off + 4 * k + 4].copy_from_slice(&w.to_le_bytes());
        }
    }
    let mut str_rows = Vec::with_capacity(scale.strs as usize);
    for i in 0..scale.strs {
        let va = STR_BASE + STR_STRIDE * i;
        let off = str_file_off(i);
        let b = str_bytes(i);
        sample[off as usize..off as usize + STR_LEN].copy_from_slice(&b);
        let h = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(va), &b);
        str_rows.push((va, off, h));
    }

    let mut names = Names { bytes: Vec::new() };
    // Function symbols: `fn.sym` names a `sym` row whose bytes are in the sample.
    let mut fn_names = Vec::with_capacity(scale.fns as usize);
    let mut sym_rows: Vec<(Handle, u64, u64, u64)> = Vec::with_capacity(scale.fns as usize);
    for i in 0..scale.fns {
        let raw = format!("_perf_fn_{i:05}");
        let off = EXTRA_BASE + names.bytes.len() as u64;
        names.bytes.extend_from_slice(raw.as_bytes());
        names.bytes.push(0);
        let h = Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::Va(fn_va(i)), raw.as_bytes());
        fn_names.push(h);
        sym_rows.push((h, fn_va(i), off, raw.len() as u64));
    }
    let (lib_handle, _) = names.add(b"/usr/lib/libSystem.B.dylib");
    let mut imp_rows = Vec::with_capacity(scale.imps as usize);
    for i in 0..scale.imps {
        let raw = format!("_perf_import_{i:04}");
        let (h, off) = names.add(raw.as_bytes());
        imp_rows.push((
            IMP_BASE + 8 * i,
            STUB_BASE + 12 * i,
            h,
            off,
            raw.len() as u64,
        ));
    }
    let seg_names: Vec<Handle> = [
        "__TEXT,__text",
        "__TEXT,__stubs",
        "__TEXT,__cstring",
        "__DATA_CONST,__got",
        "__DATA,__bss",
    ]
    .iter()
    .map(|n| names.add(n.as_bytes()).0)
    .collect();
    let mut type_rows = Vec::with_capacity(scale.types as usize);
    for i in 0..scale.types {
        let (h, _) = names.add(format!("perf_type_{i}").as_bytes());
        type_rows.push((i, 8 * (i % 64 + 1), h));
    }
    if EXTRA_BASE as usize + names.bytes.len() > (EXTRA_BASE + 0x40_0000) as usize {
        bail!("perf-synth: name area overflow");
    }
    sample[EXTRA_BASE as usize..EXTRA_BASE as usize + names.bytes.len()]
        .copy_from_slice(&names.bytes);
    layout.write_sample(&slice, &sample)?;

    // ---- facts.db --------------------------------------------------------
    let segs = [
        (IMAGE_BASE, TEXT_SIZE, 0u64, TEXT_SIZE, "r-x", SegKind::Text),
        (
            STUB_BASE,
            STUBS_SIZE,
            STUB_BASE - IMAGE_BASE,
            STUBS_SIZE,
            "r-x",
            SegKind::Stubs,
        ),
        (
            STR_BASE,
            CSTR_SIZE,
            STR_BASE - IMAGE_BASE,
            CSTR_SIZE,
            "r--",
            SegKind::Rodata,
        ),
        (
            IMP_BASE,
            GOT_SIZE,
            IMP_BASE - IMAGE_BASE,
            GOT_SIZE,
            "rw-",
            SegKind::Got,
        ),
        (IMP_BASE + GOT_SIZE, BSS_SIZE, 0, 0, "rw-", SegKind::Bss),
    ];
    let fns: Vec<u64> = (0..scale.fns).map(fn_va).collect();
    let stubs: Vec<u64> = (0..scale.imps).map(|i| STUB_BASE + 12 * i).collect();
    let mut calls: Vec<(u64, u64, u64)> =
        Vec::with_capacity((scale.fns * scale.calls_per_fn) as usize + 40);
    for &va in &fns {
        for k in 0..scale.calls_per_fn {
            let target = if rng.chance(4, 5) || stubs.is_empty() {
                fns[rng.below(fns.len() as u64) as usize]
            } else {
                stubs[rng.below(stubs.len() as u64) as usize]
            };
            calls.push((va, va + 4 * (k + 1), target));
        }
    }
    let probe = if scale.fns > 1232 {
        PROBE_FN
    } else {
        fns[fns.len() / 2]
    };
    for k in 0..40u64 {
        let caller = fns[rng.below(fns.len() as u64) as usize];
        calls.push((caller, caller + 0x40 + 4 * (k % 8), probe));
    }
    let mut xrefs: Vec<(u64, u64, u64)> =
        Vec::with_capacity((scale.fns * scale.xrefs_per_fn) as usize + 20);
    for &va in &fns {
        for k in 0..scale.xrefs_per_fn {
            let s = str_rows[rng.below(str_rows.len() as u64) as usize].0;
            xrefs.push((va + 0x40 + 4 * k, s, va));
        }
    }
    let probe_str = STR_BASE + 0x1000;
    for k in 0..20u64 {
        xrefs.push((probe + 0x60 + 4 * (k % 4), probe_str, probe));
    }

    let facts_path = ws.join("facts.db");
    let b = SnapshotBuilder::create(&facts_path, FACTS_DDL)?;
    {
        let tx = b.conn.unchecked_transaction()?;
        tx.execute("INSERT INTO meta VALUES ('gen', ?1)", params![GEN as i64])?;
        tx.execute(
            "INSERT INTO meta VALUES ('slice_sha256', ?1)",
            params![slice_hex],
        )?;
        tx.execute(
            "INSERT INTO meta VALUES ('binary_sha256', ?1)",
            params![slice_hex],
        )?;
        tx.execute("INSERT INTO meta VALUES ('slice_id', '-')", [])?;
        tx.execute("INSERT INTO meta VALUES ('isa', 'aarch64')", [])?;
        tx.execute("INSERT INTO meta VALUES ('format', 'macho-arm64')", [])?;
        {
            let mut st = tx.prepare("INSERT INTO seg VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)")?;
            for (i, s) in segs.iter().enumerate() {
                st.execute(params![
                    s.0 as i64,
                    s.1 as i64,
                    s.2 as i64,
                    s.3 as i64,
                    s.4,
                    s.5.as_str(),
                    seg_names[i].to_string()
                ])?;
            }
            // `fn.sym` carries the symbol handle, resolvable through the `sym` table.
            let mut st = tx.prepare(
                "INSERT INTO fn VALUES (?1, ?2, ?3, ?4, 4, 1, ?5, ?6, ?7, 'lyse-disasm', ?8)",
            )?;
            for (i, &va) in fns.iter().enumerate() {
                st.execute(params![
                    va as i64,
                    FN_STRIDE as i64,
                    fn_names[i].to_string(),
                    i.is_multiple_of(5) as i64,
                    &fn_hashes[i].0[..],
                    NEED_GEN as i64,
                    NEED_GEN as i64,
                    fn_names[i].to_string()
                ])?;
            }
            let mut st = tx.prepare("INSERT INTO sym VALUES (?1, ?2, ?3, ?4, NULL)")?;
            for (h, va, off, len) in &sym_rows {
                st.execute(params![h.to_string(), *va as i64, *off as i64, *len as i64])?;
            }
            let mut st = tx.prepare("INSERT INTO call VALUES (?1, ?2, ?3, 'call')")?;
            for c in &calls {
                st.execute(params![c.0 as i64, c.1 as i64, c.2 as i64])?;
            }
            let mut st = tx.prepare("INSERT INTO xref VALUES (?1, ?2, ?3, 'read')")?;
            for x in &xrefs {
                st.execute(params![x.0 as i64, x.1 as i64, x.2 as i64])?;
            }
            let mut st = tx.prepare("INSERT INTO str VALUES (?1, ?2, ?3, 'ascii', ?4)")?;
            for (va, off, h) in &str_rows {
                st.execute(params![
                    *va as i64,
                    *off as i64,
                    STR_LEN as i64,
                    h.to_string()
                ])?;
            }
            let mut st = tx.prepare("INSERT INTO imp VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")?;
            for (k, (slot, stub, h, off, len)) in imp_rows.iter().enumerate() {
                st.execute(params![
                    *slot as i64,
                    *stub as i64,
                    lib_handle.to_string(),
                    h.to_string(),
                    k as i64,
                    *off as i64,
                    *len as i64
                ])?;
            }
            let mut st = tx.prepare("INSERT INTO type VALUES (?1, 'struct', ?2, ?3)")?;
            for (id, size, h) in &type_rows {
                st.execute(params![*id as i64, *size as i64, h.to_string()])?;
            }
        }
        tx.commit()?;
    }

    // ---- claims and attestations -----------------------------------------
    let signing = SigningKey::from_bytes(&lyse_trust::crypto::random_bytes::<32>()?);
    let vk = signing.verifying_key();
    lyse_trust::crypto::write_trust_pub(&layout.trust_pub(), &vk)?;
    let key_id = Sha256::digest(vk.as_bytes()).key_id();
    let mut overlay = ClaimsOverlay::new(RenderDataModel::Lp64);
    let mut claims = Vec::new();
    let mut checks = Vec::new();
    let mut seq = 0i64;
    let mut attestations_made = 0u64;
    let bin = BinarySha256(slice.0);
    for (i, &va) in fns.iter().enumerate() {
        let i = i as u64;
        let fn_hash_hex = fn_hashes[i as usize].to_hex();
        if i.is_multiple_of(4) {
            let values = [
                ClaimValue::Name(format!("fn_{i:05}")),
                ClaimValue::Sig(format!("int fn_{i:05}(int a)")),
                ClaimValue::Note(NoteClaimValue {
                    tag: NoteTag::Behavior,
                    text: format!("perf synth note {i}"),
                }),
            ];
            for v in values {
                seq += 1;
                let (kind, value, tier) = match &v {
                    ClaimValue::Name(s) => ("name", s.clone(), "guess"),
                    ClaimValue::Sig(s) => ("sig", s.clone(), "evidenced"),
                    ClaimValue::Note(n) => {
                        ("note", format!("{}:{}", n.tag.as_str(), n.text), "guess")
                    }
                    _ => unreachable!(),
                };
                overlay
                    .set_winner(ClaimSubject::Function(va), &v)
                    .map_err(|e| err(format!("overlay: {e}")))?;
                claims.push(ClaimRow {
                    id: seq,
                    slice_sha256: slice_hex.clone(),
                    binary_sha256: slice_hex.clone(),
                    slice_id: "-".into(),
                    entry_va: va,
                    kind: kind.into(),
                    value,
                    tier: tier.into(),
                    rev: 1,
                    retracted: false,
                    contradicted: false,
                    fn_hash_alg: None,
                    fn_content_hash: None,
                    assumptions_count: 0,
                    isolation_tier: None,
                    created_seq: seq,
                    impl_source: None,
                });
                if kind == "sig" {
                    checks.push(CheckRow {
                        id: checks.len() as i64 + 1,
                        claim_id: seq,
                        mode: "mech".into(),
                        verdict: "pass".into(),
                        created_seq: seq,
                        ..CheckRow::default()
                    });
                }
            }
        } else if i % 100 == 2 {
            // An `impl` claim raised to Verified by a signed `equiv` pass.
            seq += 1;
            let value = ClaimValue::Impl(lyse_proto::claim::ImplClaimValue {
                source: format!("int f(int a) {{ return a + {i}; }}"),
                stub_spec: Vec::new(),
                input_domain: Vec::new(),
            });
            let fn_id = FnId {
                binary_sha256: bin,
                slice_id: SliceId::Thin,
                entry_va: va,
            };
            let mut nonce = [0u8; 32];
            nonce[..8].copy_from_slice(&i.to_le_bytes());
            nonce[8..16].copy_from_slice(b"perfsynt");
            let payload = AttestationPayload {
                schema_version: ATTESTATION_SCHEMA_VERSION,
                key_id,
                nonce,
                binary_sha256: bin,
                slice_id: SliceId::Thin,
                entry_va: va,
                fn_content_hash: FnContentHash {
                    alg: FnHashAlg::LyseFnHashV1,
                    hash: fn_hashes[i as usize],
                },
                claim_hash: compute_claim_hash(&fn_id, &slice, 1, &value),
                verifier_image_hash: Sha256::digest(b"perf-synth verifier image"),
                sleigh_spec_hash: Sha256::digest(b"lyse-sleigh-specs-v1"),
                check_spec_hash: Sha256::digest(b"perf-synth check spec"),
                stub_spec_hash: Sha256::ZERO,
                input_domain_hash: Sha256::ZERO,
                seed_commitment: Sha256::digest(&nonce),
                target_arch_abi: TargetArchAbi {
                    triple: TargetTriple::Arm64AppleDarwin,
                    data_model: DataModel::Lp64,
                },
                isolation_tier: IsolationTier::MicrovmStrict,
                evidence_zones: vec![EvidenceZone::Zone2B],
                coverage: BlockCoverage {
                    hit_blocks: 4,
                    total_blocks: 4,
                },
                assumptions: vec![
                    AssumptionCode::BoundedCorpus,
                    AssumptionCode::NoFloatingPoint,
                    AssumptionCode::NoSimd,
                ],
                verdict: Verdict::Pass,
            };
            let bytes = payload
                .encode_signing_bytes()
                .map_err(|e| err(format!("attestation encode: {e}")))?;
            let sig = signing.sign(&bytes);
            let source = match &value {
                ClaimValue::Impl(v) => v.source.clone(),
                _ => unreachable!(),
            };
            let sha12 = &Sha256::digest(source.as_bytes()).to_hex()[..12];
            let handle = format!("impl@{seq}#{sha12}");
            claims.push(ClaimRow {
                id: seq,
                slice_sha256: slice_hex.clone(),
                binary_sha256: slice_hex.clone(),
                slice_id: "-".into(),
                entry_va: va,
                kind: "impl".into(),
                value: handle,
                tier: "verified".into(),
                rev: 1,
                retracted: false,
                contradicted: false,
                fn_hash_alg: Some("lyse-fnhash-v1".into()),
                fn_content_hash: Some(fn_hash_hex),
                assumptions_count: 3,
                isolation_tier: Some("microvm-strict".into()),
                created_seq: seq,
                impl_source: Some(source),
            });
            checks.push(CheckRow {
                id: checks.len() as i64 + 1,
                claim_id: seq,
                mode: "equiv".into(),
                verdict: "pass".into(),
                att_id: Some(format!("{}", attestations_made + 1)),
                payload: Some(bytes),
                signature: Some(sig.to_bytes().to_vec()),
                isolation_tier: Some("microvm-strict".into()),
                fn_hash_alg: Some("lyse-fnhash-v1".into()),
                fn_content_hash: Some(fn_hashes[i as usize].to_hex()),
                assumptions_count: Some(3),
                created_seq: seq,
                ..CheckRow::default()
            });
            attestations_made += 1;
        }
    }
    let attestations = attestations_made;

    // ---- fn/ files (rendered before facts.db and MANIFEST, INV-GEN-1) -----
    let fn_dir = ws.join("fn");
    let mut fn_files = 0u64;
    let probe_imp = imp_rows.first().map(|r| r.2);
    for (i, &va) in fns.iter().enumerate() {
        let callees: Vec<u64> = calls
            .iter()
            .skip(i * scale.calls_per_fn as usize)
            .take(scale.calls_per_fn as usize)
            .map(|c| c.2)
            .collect();
        let strs: Vec<Handle> = xrefs
            .iter()
            .skip(i * scale.xrefs_per_fn as usize)
            .take(scale.xrefs_per_fn as usize)
            .filter_map(|x| {
                str_rows
                    .get(((x.1 - STR_BASE) / STR_STRIDE) as usize)
                    .map(|r| r.2)
            })
            .collect();
        let asm_hdr = FnFileHeader {
            generation: GEN,
            entry_va: va,
            kind: FnRenderKind::Asm,
            engine: RenderEngine::LyseDisasm,
        };
        let asm = render_function_asm(&asm_hdr, &asm_tokens(va, &callees, &strs), &overlay)
            .map_err(|e| err(format!("render asm: {e}")))?;
        write_fn_file(&fn_dir, &fn_file_name(va, FnRenderKind::Asm), &asm)?;
        let c_hdr = FnFileHeader {
            generation: GEN,
            entry_va: va,
            kind: FnRenderKind::C,
            engine: RenderEngine::Kuna,
        };
        let c = render_function_c(&c_hdr, &c_tokens(va, &callees, &strs, probe_imp), &overlay)
            .map_err(|e| err(format!("render c: {e}")))?;
        write_fn_file(&fn_dir, &fn_file_name(va, FnRenderKind::C), &c)?;
        fn_files += 2;
    }

    // ---- idx/ files -----------------------------------------------------------
    // Derived columns follow `lysed`: a call into an import stub is an import call,
    // `in_deg` counts non-indirect calls by callee, `strs` distinct referenced strings.
    let stub_imp: HashMap<u64, usize> =
        imp_rows.iter().enumerate().map(|(k, r)| (r.1, k)).collect();
    let mut in_deg: HashMap<u64, u32> = HashMap::new();
    let mut out_deg: HashMap<u64, u32> = HashMap::new();
    let mut imp_callers: Vec<HashSet<u64>> = vec![HashSet::new(); imp_rows.len()];
    for c in &calls {
        *out_deg.entry(c.0).or_default() += 1;
        *in_deg.entry(c.2).or_default() += 1;
        if let Some(&k) = stub_imp.get(&c.2) {
            imp_callers[k].insert(c.0);
        }
    }
    let mut str_xrefs: HashMap<u64, (u32, u64)> = HashMap::new();
    let mut fn_strs: HashSet<(u64, u64)> = HashSet::new();
    for x in &xrefs {
        let e = str_xrefs.entry(x.1).or_insert((0, x.2));
        e.0 += 1;
        e.1 = e.1.min(x.2);
        fn_strs.insert((x.2, x.1));
    }
    let mut strs_per_fn: HashMap<u64, u32> = HashMap::new();
    for (f, _) in &fn_strs {
        *strs_per_fn.entry(*f).or_default() += 1;
    }
    let facts_rows = WorkspaceFacts {
        functions: fns
            .iter()
            .enumerate()
            .map(|(i, &va)| FunctionRow {
                entry_va: va,
                size: FN_STRIDE,
                origin: if i.is_multiple_of(5) {
                    FnOrigin::Lib
                } else {
                    FnOrigin::App
                },
                lib_match: None,
                sym: Some(fn_names[i]),
                sym_safe_token: None,
                blocks: 4,
                in_deg: in_deg.get(&va).copied().unwrap_or(0),
                out_deg: out_deg.get(&va).copied().unwrap_or(0),
                strs: strs_per_fn.get(&va).copied().unwrap_or(0),
                flags: 0,
                content_hash: Some(FnContentHash {
                    alg: FnHashAlg::LyseFnHashV1,
                    hash: fn_hashes[i],
                }),
            })
            .collect(),
        imports: imp_rows
            .iter()
            .enumerate()
            .map(|(k, r)| ImportRow {
                slot_va: r.0,
                stub_va: Some(r.1),
                sym: r.2,
                safe_token: None,
                callers: imp_callers[k].len() as u32,
            })
            .collect(),
        strings: str_rows
            .iter()
            .map(|r| {
                let (xref_cnt, first_fn) = str_xrefs
                    .get(&r.0)
                    .map_or((0, None), |&(n, f)| (n, Some(f)));
                StringRow {
                    handle: r.2,
                    len: STR_LEN as u64,
                    encoding: StrEncoding::Ascii,
                    xref_cnt,
                    first_fn,
                }
            })
            .collect(),
        segments: segs
            .iter()
            .enumerate()
            .map(|(i, s)| SegmentRow {
                va: s.0,
                size: s.1,
                file_off: s.2,
                file_size: s.3,
                perms: SegPerms {
                    r: true,
                    w: s.4.contains('w'),
                    x: s.4.contains('x'),
                },
                kind: s.5,
                name: Some(seg_names[i]),
            })
            .collect(),
        calls: calls
            .iter()
            .map(|c| CallRow {
                caller_va: c.0,
                site_va: c.1,
                target: match stub_imp.get(&c.2) {
                    Some(&k) => CallTarget::Import {
                        sym: imp_rows[k].2,
                        safe_token: None,
                    },
                    None => CallTarget::Direct(c.2),
                },
            })
            .collect(),
        xrefs: xrefs
            .iter()
            .map(|x| XrefRow {
                from_va: x.0,
                to_va: x.1,
                fn_va: Some(x.2),
                kind: XrefKind::Read,
            })
            .collect(),
    };
    let idx =
        render_idx_files(&facts_rows, &overlay).map_err(|e| err(format!("render idx: {e}")))?;
    for f in &idx {
        write_readonly(&ws.join("idx").join(f.name), f.contents.as_bytes())?;
    }

    // ---- publish facts.db, claims.db, jobs.db, caps, MANIFEST ---------------
    b.publish()?;
    publish_claims(&layout, &claims, &checks)?;
    let now = util::now_ms() as i64;
    let mut jobs = Vec::new();
    for (k, kind) in [JobKind::IndexT0T1, JobKind::DecompT2, JobKind::DecompT3]
        .into_iter()
        .enumerate()
    {
        let id = JobId::from_parts(now as u64 - 60_000 + k as u64, [k as u8 + 1; 10])
            .map_err(|e| err(format!("job id: {e}")))?;
        jobs.push(JobRow {
            job_id: id.to_string(),
            job_key: job_key(kind, Some(&slice), &[k as u8]).to_hex(),
            kind: kind.as_str().into(),
            slice_sha256: Some(slice_hex.clone()),
            state: JobState::Done.as_str().into(),
            error_code: None,
            created_ms: now - 60_000,
            updated_ms: now - 30_000,
        });
    }
    publish_jobs(&layout, &jobs)?;
    layout.write_caps()?;
    let app = fns.len() as u64 - fns.len().div_ceil(5) as u64;
    let manifest = Manifest {
        manifest_version: MANIFEST_VERSION,
        slice_sha256: slice,
        generation: GEN,
        claims_seq: seq as u64,
        tier: IsolationTier::MicrovmStrict,
        app_fns: app,
        lib_fns: fns.len() as u64 - app,
        pseudocode_fns: app,
        asm_fns: app,
        idx_files: idx_manifest_entries(&idx, GEN),
    };
    layout.write_manifest(&ws, &manifest)?;

    Ok(SynthReport {
        out: root.to_path_buf(),
        fns: fns.len() as u64,
        calls: calls.len() as u64,
        xrefs: xrefs.len() as u64,
        strs: str_rows.len() as u64,
        imps: imp_rows.len() as u64,
        types: type_rows.len() as u64,
        claims: claims.len() as u64,
        attestations,
        fn_files,
        idx_files: idx.len() as u64,
        sample_bytes: sample.len() as u64,
        queries: Vec::new(),
        seconds: 0.0,
    })
}

fn mnem(name: &str) -> Token {
    Token::Mnemonic(lookup_mnemonic(name).unwrap_or(0))
}

fn reg(name: &str) -> Token {
    Token::Register(lookup_register(name).unwrap_or(0))
}

fn num(v: u64, radix: Radix) -> Token {
    Token::Number {
        value: v,
        width: 64,
        radix,
    }
}

/// Synthetic AArch64 listing: prologue, calls, string loads, epilogue.
pub fn asm_tokens(va: u64, callees: &[u64], strs: &[Handle]) -> Vec<Token> {
    use Layout::{Indent, Newline, Space};
    let sp = Token::Punct(Punct::Comma);
    let mut t = vec![Token::Layout(Indent)];
    let line = |t: &mut Vec<Token>, parts: Vec<Token>| {
        for (k, p) in parts.into_iter().enumerate() {
            if k > 0 && p != Token::Punct(Punct::Comma) {
                t.push(Token::Layout(Space));
            }
            t.push(p);
        }
        t.push(Token::Layout(Newline));
    };
    line(&mut t, vec![mnem("stp"), reg("x29"), sp, reg("x30")]);
    line(&mut t, vec![mnem("mov"), reg("x29"), sp, reg("sp")]);
    for (k, s) in strs.iter().enumerate() {
        line(&mut t, vec![mnem("adrp"), reg("x0"), sp, Token::StrRef(*s)]);
        line(
            &mut t,
            vec![
                mnem("add"),
                reg("x0"),
                sp,
                reg("x0"),
                sp,
                num(k as u64 * 8, Radix::Hex),
            ],
        );
    }
    for c in callees {
        line(&mut t, vec![mnem("bl"), Token::FnRef(*c)]);
    }
    line(&mut t, vec![mnem("ldp"), reg("x29"), sp, reg("x30")]);
    line(&mut t, vec![mnem("ret")]);
    let _ = va;
    t
}

/// Synthetic pseudocode: `int sub_x(int v0) { int v1; v1 = callee(v0) + n; ... return v1; }`.
pub fn c_tokens(va: u64, callees: &[u64], strs: &[Handle], imp: Option<Handle>) -> Vec<Token> {
    use Layout::{Dedent, Indent, Newline, Space};
    let mut t = vec![
        Token::Keyword(Keyword::Int),
        Token::Layout(Space),
        Token::FnRef(va),
        Token::Punct(Punct::LParen),
        Token::Keyword(Keyword::Int),
        Token::Layout(Space),
        Token::Local(0),
        Token::Punct(Punct::RParen),
        Token::Layout(Newline),
        Token::Punct(Punct::LBrace),
        Token::Layout(Newline),
        Token::Layout(Indent),
        Token::Keyword(Keyword::Int),
        Token::Layout(Space),
        Token::Local(1),
        Token::Punct(Punct::Semi),
        Token::Layout(Newline),
    ];
    for (k, c) in callees.iter().take(3).enumerate() {
        t.extend([
            Token::Local(1),
            Token::Layout(Space),
            Token::Operator(if k == 0 {
                Operator::Assign
            } else {
                Operator::AddAssign
            }),
            Token::Layout(Space),
            Token::FnRef(*c),
            Token::Punct(Punct::LParen),
            Token::Local(0),
            Token::Punct(Punct::RParen),
            Token::Layout(Space),
            Token::Operator(Operator::Add),
            Token::Layout(Space),
            num(0x10 + k as u64, Radix::Hex),
            Token::Punct(Punct::Semi),
            Token::Layout(Newline),
        ]);
    }
    if let (Some(imp), Some(s)) = (imp, strs.first()) {
        t.extend([
            Token::SymRef(imp),
            Token::Punct(Punct::LParen),
            Token::StrRef(*s),
            Token::Punct(Punct::RParen),
            Token::Punct(Punct::Semi),
            Token::Layout(Newline),
        ]);
    }
    t.extend([
        Token::Keyword(Keyword::Return),
        Token::Layout(Space),
        Token::Local(1),
        Token::Punct(Punct::Semi),
        Token::Layout(Newline),
        Token::Layout(Dedent),
        Token::Punct(Punct::RBrace),
        Token::Layout(Newline),
    ]);
    t
}

// ---------------------------------------------------------------------------
// queries.sql
// ---------------------------------------------------------------------------

/// One statement of `tests/perf/queries.sql`.
#[derive(Debug, Clone)]
pub struct Query {
    pub name: String,
    pub sql: String,
    pub scan_ok: bool,
}

/// Parse `queries.sql` with the same rules as `scripts/perf-gate.py`.
pub fn parse_queries(text: &str) -> Result<Vec<Query>> {
    let mut out = Vec::new();
    let mut cur: Option<Query> = None;
    let mut body: Vec<String> = Vec::new();
    for (lineno, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("--")
            && let Some(name) = rest.trim().strip_prefix("name:")
        {
            if cur.is_some() {
                bail!(
                    "queries.sql:{}: `-- name:` before the previous statement ended",
                    lineno + 1
                );
            }
            cur = Some(Query {
                name: name.trim().to_string(),
                sql: String::new(),
                scan_ok: false,
            });
            body.clear();
            continue;
        }
        let Some(q) = cur.as_mut() else {
            continue;
        };
        if line.starts_with("--") {
            if let Some(p) = line.trim_start_matches('-').trim().strip_prefix("plan:")
                && p.contains("scan-ok")
            {
                q.scan_ok = true;
            }
            continue;
        }
        body.push(line.to_string());
        if line.trim_end().ends_with(';') {
            let joined = body.join(" ");
            let sql = joined.split_whitespace().collect::<Vec<_>>().join(" ");
            q.sql = sql.trim_end_matches(';').trim().to_string();
            out.push(cur.take().expect("current statement"));
        }
    }
    if let Some(q) = cur {
        bail!("queries.sql: statement {} does not end with ';'", q.name);
    }
    Ok(out)
}

/// Result of checking one statement against the fixture.
#[derive(Debug, Clone)]
pub struct QueryCheck {
    pub name: String,
    pub rows: usize,
    pub plan: Vec<String>,
    pub problems: Vec<String>,
}

/// Open the fixture like `lyse q` does and check each statement: it prepares,
/// uses no full table scan (unless marked `scan-ok`), and returns rows.
pub fn check_queries(state: &Path, queries_text: &str) -> Result<Vec<QueryCheck>> {
    let queries = parse_queries(queries_text)?;
    let layout = StateLayout::new(state);
    let facts = layout.ws(&slice_sha256()).join("facts.db");
    let conn = Connection::open_with_flags(
        format!("file:{}?mode=ro&immutable=1", facts.display()),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    conn.execute(
        "ATTACH DATABASE ?1 AS claims",
        [format!(
            "file:{}?mode=ro&immutable=1",
            layout.claims_db().display()
        )],
    )?;
    let mut out = Vec::new();
    for q in queries {
        let mut chk = QueryCheck {
            name: q.name.clone(),
            rows: 0,
            plan: Vec::new(),
            problems: Vec::new(),
        };
        match conn.prepare(&format!("EXPLAIN QUERY PLAN {}", q.sql)) {
            Err(e) => chk.problems.push(format!("does not prepare: {e}")),
            Ok(mut st) => {
                let rows = st.query_map([], |r| r.get::<_, String>(3));
                match rows {
                    Ok(rows) => {
                        for d in rows.flatten() {
                            if !q.scan_ok && is_full_scan(&d) {
                                chk.problems.push(format!("full table scan: {d}"));
                            }
                            chk.plan.push(d);
                        }
                    }
                    Err(e) => chk.problems.push(format!("plan failed: {e}")),
                }
            }
        }
        if chk.problems.is_empty() {
            match conn.prepare(&q.sql) {
                Ok(mut st) => {
                    let mut rows = st.query([])?;
                    while rows.next()?.is_some() {
                        chk.rows += 1;
                    }
                }
                Err(e) => chk.problems.push(format!("does not run: {e}")),
            }
            if chk.rows == 0 {
                chk.problems.push(
                    "returns no rows on the synthetic snapshot (probe constants out of sync?)"
                        .into(),
                );
            }
        }
        out.push(chk);
    }
    Ok(out)
}

/// `SCAN t` or `SCAN t AS a` is a full table scan; `SCAN t USING INDEX`, a CTE
/// named `up`, and `SCAN CONSTANT ROW` are not (same rule as perf-gate.py).
pub fn is_full_scan(detail: &str) -> bool {
    let Some(rest) = detail.strip_prefix("SCAN ") else {
        return false;
    };
    let parts: Vec<&str> = rest.split(' ').collect();
    let table = parts[0];
    let plain = parts.len() == 1 || (parts.len() == 3 && parts[1] == "AS");
    plain && table != "up" && table != "CONSTANT"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slice_constant_matches_contract() {
        assert_eq!(slice_sha256().to_string(), SLICE_SHA256_HEX);
        assert_eq!(PROBE_FN, 0x1_0002_A800);
    }

    #[test]
    fn full_scan_rule_matches_perf_gate() {
        assert!(is_full_scan("SCAN fn"));
        assert!(is_full_scan("SCAN call AS c"));
        assert!(!is_full_scan("SCAN fn USING INDEX fn_lib"));
        assert!(!is_full_scan("SCAN up"));
        assert!(!is_full_scan("SCAN CONSTANT ROW"));
        assert!(!is_full_scan(
            "SEARCH fn USING INTEGER PRIMARY KEY (rowid=?)"
        ));
    }

    #[test]
    fn parses_repository_queries() {
        let qs = parse_queries(&load_queries_text(None).unwrap()).unwrap();
        assert!(qs.len() >= 16);
        assert!(qs.iter().any(|q| q.name == "claims_for_fn"));
        assert!(
            qs.iter()
                .all(|q| !q.sql.ends_with(';') && !q.sql.is_empty())
        );
    }

    #[test]
    fn full_scale_fixture_satisfies_every_query() {
        let dir = util::TempDir::new("perf-test").unwrap();
        let out = dir.path().join("state");
        let rep = synthesize(&out, Scale::FULL, &load_queries_text(None).unwrap()).unwrap();
        for q in &rep.queries {
            assert!(
                q.problems.is_empty(),
                "{}: {:?} {:?}",
                q.name,
                q.problems,
                q.plan
            );
        }
        assert_eq!(rep.fns, 20_000);
        assert!(rep.calls >= 160_000);
        assert_eq!(rep.strs, 50_000);
        assert_eq!(rep.imps, 2_000);
        // Published snapshots are read-only rollback-journal files without side files.
        let ws = StateLayout::new(&out).ws(&slice_sha256());
        for db in [
            ws.join("facts.db"),
            out.join("trust-pub/claims.db"),
            out.join("pub/jobs.db"),
        ] {
            let meta = fs::metadata(&db).unwrap();
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(meta.permissions().mode() & 0o777, 0o444, "{}", db.display());
            let hdr = fs::read(&db).unwrap();
            assert_eq!((hdr[18], hdr[19]), (1, 1));
            assert!(!Path::new(&format!("{}-wal", db.display())).exists());
        }
        // The probe function is rendered at the current generation.
        let asm = fs::read_to_string(ws.join("fn/0x10002a800.asm")).unwrap();
        assert!(asm.starts_with("// lyse gen=42 fn=0x10002a800 kind=asm engine=lyse-disasm\n"));
        // INV-CLM-3: no tier words in rendered files.
        for f in ["fn/0x10002a800.c", "idx/functions.tsv"] {
            let text = fs::read_to_string(ws.join(f)).unwrap();
            assert!(!lyse_render::contains_tier_word(&text), "{f}");
        }
        // INV-DB-5 holds for the synthetic facts.db too.
        let (_, bad) = crate::scan::db5_violations(&ws.join("facts.db")).unwrap();
        assert!(bad.is_empty(), "{:?}", &bad[..bad.len().min(5)]);
        // INV-CLM-1: `claim.value` holds only safe handles for `impl`, raw source lives in `claim_impl`.
        let cdb = crate::trustenv::open_ro(&out.join("trust-pub/claims.db")).unwrap();
        let impl_vals: Vec<(i64, String)> = {
            let mut st = cdb
                .prepare("SELECT id, value FROM claim WHERE kind = 'impl'")
                .unwrap();
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        assert!(!impl_vals.is_empty());
        for (cid, val) in &impl_vals {
            assert!(
                val.starts_with(&format!("impl@{cid}#")),
                "unexpected impl value {val}"
            );
            assert!(
                !val.contains("return"),
                "raw impl source in claim.value: {val}"
            );
            let src: String = cdb
                .query_row(
                    "SELECT source FROM claim_impl WHERE claim_id = ?1",
                    [cid],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(src.contains("int f(int a)"));
        }
    }
}
