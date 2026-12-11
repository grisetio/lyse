//! `lyse-bench eval`: paired multi-arm reverse-engineering evaluation harness
//! (Zword Zone 2A Evaluation & Benchmark Vision, Track 2B).
//!
//! Supports:
//! - 3-tier split enforcement (`dev`, `public-holdout`, `private`)
//! - Live hermetic `LyseStack` (`lysed` + `lyse-trustd` + `w-verify`) for `lyse` / `lyse-shim`
//! - Two-phase `<arm_script> setup|teardown` `ArmManifest` contract
//! - Paired Latin-square arm scheduling across Claude, Codex, Replay, and Print drivers
//! - Exact MCP catalog calibration, process-tree RSS/CPU sampling, and transcript scrubbing
//! - 9 deterministic mechanical oracles (zero LLM-as-judge) across all 4 axes
//! - Wilson 95% CI, 10,000-resample task-cluster bootstrap, exact McNemar p-values,
//!   failure-charged tokens/solved, 4-axis scorecard, cryptographic receipt, and
//!   external leaderboard export packages (`agentre-bench`, `decbench`, `binaryaudit`).
//! - Full backwards compatibility with `--mode dry-run` and `--mode live`.

pub mod anon;
pub mod arms;
mod checkpoint;
pub mod driver;
pub mod json;
pub mod oracle;
pub mod report;
pub mod rss;
pub mod selftest;
pub mod stack;
pub mod stats;
pub mod suite;
pub mod usage;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use lyse_proto::id::Sha256;

pub use oracle::elf_symbol;

use crate::util::{BenchError, Result, TempDir, err, hex, now_ms, random_bytes, repo_root, which};
use anon::{scrub_transcript, sha256_hex, write_scrubbed_gzip};
use arms::{Arm, ArmInvocationEnv, ArmManifest, ArmSpec, run_arm_setup, run_arm_teardown};
use driver::{
    Budget, CalibrationRecord, Driver, DriverRun, Outcome, Protocol, calibrate_arm,
    calibrate_zero_tool_control, classify_pre_oracle_outcome, detect_driver_version,
    latin_square_arm_order, needs_forced_final, protocol_prompt, run_driver,
    run_forced_final_answer,
};
use oracle::{
    OracleContext, OracleResult, TransferAudit, TransferObs, TransferTarget, VerifyScorer,
    audit_transferred_claims, evaluate_oracle, transfer_reference_source,
};
use report::{
    AttemptRecord, ExportFormat, RunReceiptMeta, aggregate_arms, evaluate_gates, file_sha256,
    legacy_report_json, paired_diffs, write_report_bundle,
};
use rss::{RssSample, RssSampler, default_rss_method};
use stack::{LyseStack, StackConfig, TrustMode, run_capture_pg};
use suite::{
    BUILTIN_TASKS, EvalTask, SliceSpec, Split, Suite, TaskKind, append_holdout_run_log,
    builtin_suite, discover_private_suite, enforce_split_rules, load_suite, resolve_binary,
    select_slice,
};
use usage::Usage;

const USAGE: &str = "\
lyse-bench eval: paired multi-arm evaluation harness (4-axis scorecard)

USAGE:
  lyse-bench eval [options]

  Suite & Split:
    --suite <TOML>          evaluation suite TOML (default: built-in 8-task dev suite)
    --split <SPLIT>         dev | public-holdout | private
    --task <ID>             filter to specific task ID (repeatable)
    --slice-count <N>       run a pinned slice of N tasks, stratified one per task kind in
                            round-robin order; the same seed always selects the same tasks.
                            Private task IDs are never printed; receipt.json records
                            slice_count, slice_seed and slice_ids_sha256. Not with --task.
    --slice-seed <U64>      seed of the slice selection (default: --rng-seed)
    --skip-missing-external skip tasks whose $LYSE_EVAL_EXT_DIR binaries do not resolve
                            (listed in the run notes) instead of stopping at the first one
    --private-dir <DIR>     directory or file for --split private (else $LYSE_EVAL_PRIVATE_SUITE)
    --allow-dirty           allow dirty git tree on public-holdout (recorded in receipt.json)

  Driver & Budget:
    --driver <DRIVER>       claude | codex | replay | print
    --model <MODEL>         model ID passed to driver
    --seeds <N>             repetitions per task (default 1; >= 3 enforced on holdout/private)
    --rng-seed <U64>        deterministic seed for arm ordering and bootstrap (default 0x5a574f5244324201)
    --max-turns <N>         max model turns per attempt (default 40)
    --max-tokens <N>        token budget cap and failure-charge cap (default 500000)
    --wall-ms <MS>          hard process-group wall timeout per attempt (default 300000)
    --setup-ms-max <MS>     hard timeout for setup phase (default 120000)
    -j, --jobs <N>          attempts run at once, 1..=32 (default 1). Above 1, attempts run
                            concurrently, each in its own scratch directory; results keep the
                            Latin-square order, but receipt.json records timing_valid: false
                            because sibling attempts contend for CPU. Use --jobs 1 for
                            wall-clock timing runs
    --replay-dir <DIR>      directory of recorded JSONL(.gz) streams for --driver replay
    --no-calibrate          skip 1-turn MCP/tool catalog calibration probe
    --protocol <v1|v2>      runtime task protocol (default v1, the frozen holdout protocol).
                            v2 appends a budget line to the runtime prompt and, when an
                            attempt ends at its turn cap without a final answer, runs one
                            zero-tool final-answer turn over the agent's own notes
    --self-test-oracles     before any model runs, check that every task's reference answer
                            passes its oracle and a trivial mutant fails it; stop on a
                            broken oracle
    Driver environment:     LYSE_CLAUDE_BIN (default claude) and LYSE_CLAUDE_SETTING_SOURCES
                            (default project) select the Claude CLI, for example a local
                            model wrapper; LYSE_CLAUDE_EFFORT (low, medium, high, max;
                            default unset) passes --effort; all are recorded in
                            receipt.json. LYSE_LATCH_CAP (for example sparks.dsgb10)
                            routes every Claude call through the latch reverse proxy
                            ($ANTHROPIC_BASE_URL, else the proxy of `latch status`) with a
                            lease from `latch request`, renewed and retried once when the
                            proxy reports it revoked or expired

  Arms & Stack:
    --arm <NAME>=<SCRIPT>   arm script (repeatable: lyse, lyse-shim, zword-cli, zword-mcp,
                            ghidra-mcp, plain-cli, or custom; replay without --arm runs
                            all six with recorded profiles)
    --trust-mode <MODE>     hermetic (default) | provisioned
    --pin-cpu <N>           pin Linux backend processes to CPU core N via taskset
                            (exported to arm scripts as $LYSE_EVAL_CPU)
    --eager                 eager whole-binary T2 preanalysis on the live lyse stack
                            (lysed --bg-t2, plus lyse open --preanalyze when offered);
                            default: lazy T2
    --w-verify <BIN>        Zone 2B verifier binary (else $LYSE_W_VERIFY, target dirs, PATH)
    --w-native <BIN>        Zone 2A native worker (else $LYSE_W_NATIVE, target dirs, PATH)
    --sleigh-dir <DIR>      SLEIGH processor specs (else $LYSE_SLEIGH_DIR, /tmp/lyse-sleigh-specs,
                            $GHIDRA_INSTALL_DIR, /nix/store/*-ghidra-sleigh-specs-*)
    --clang <BIN>           host C compiler for the reference runner and builtin targets
                            (default /usr/bin/clang or clang on PATH)
    --verify-clang <BIN>    freestanding x86-64 ELF clang for w-verify (else $LYSE_VERIFY_CLANG,
                            /nix/store/*-verify-toolchain*/bin/clang, the newest unwrapped
                            /nix/store/*-clang-<version>/bin/clang, clang on PATH); must pass a
                            --target=x86_64-unknown-linux-gnu -ffreestanding -nostdinc -c probe
    --lld <BIN>             ELF linker for w-verify (else $LYSE_VERIFY_LLD, $LYSE_LLD,
                            /nix/store/*-verify-toolchain*/bin/ld.lld, ld.lld on PATH, beside
                            clang, /nix/store/*-lld-*/bin/ld.lld; host executables only)

  Output & Backwards Compatibility:
    --out <DIR|JSON>        output bundle directory (or legacy .json path in --mode dry-run/live)
    --export <FORMAT>       export submission bundle: agentre-bench | decbench | binaryaudit
    --resume                continue the interrupted run in --out <DIR>. Every attempt is
                            checkpointed to <DIR>/attempts.checkpoint.jsonl as it ends, with
                            the run fingerprint and calibration in <DIR>/checkpoint.meta.json;
                            --resume checks that the commit, suite, slice, seeds, driver,
                            model, budget, arms and jobs all match, reuses the run id and
                            calibration, and runs only the missing and driver_crash
                            attempts. A finished bundle is left as is. Needs --out <DIR>;
                            not with --driver print or a legacy .json report
    --mode <dry-run|live>   legacy Step 7 mode (dry-run maps to built-in replay; live runs arms)
    --keep                  keep temporary scratch directory
";

/// Arms run when `--arm` is omitted (replay and `--mode dry-run`), in report order.
pub const DEFAULT_ARMS: [&str; 6] = [
    "lyse",
    "lyse-shim",
    "zword-cli",
    "zword-mcp",
    "ghidra-mcp",
    "plain-cli",
];

/// Recorded built-in dry-run profiles `(candidate, tokens, latency_ms)` for
/// deterministic offline CI and `just bench` / `lyse-bench eval --mode dry-run`.
///
/// `lyse`, `plain-cli` and `ghidra-mcp` have their own recordings. The other
/// default arms reuse the recording of the closest tool surface, scaled by its
/// catalog cost: `lyse-shim` is the lyse CLI behind one MCP tool, `zword-cli` a
/// shell tool surface like `plain-cli`, and `zword-mcp` a large MCP catalog like
/// `ghidra-mcp`. These are fixtures for exercising the pipeline, not measurements.
pub fn legacy_recorded(arm: &str, task: &str) -> (&'static str, u64, u64) {
    let (base, tok_pct, lat_pct) = match arm {
        "lyse-shim" => ("lyse", 115, 105),
        "zword-cli" => ("plain-cli", 90, 95),
        "zword-mcp" => ("ghidra-mcp", 110, 105),
        other => (other, 100, 100),
    };
    let (cand, tokens, lat_ms) = recorded_profile(base, task);
    (cand, tokens * tok_pct / 100, lat_ms * lat_pct / 100)
}

fn recorded_profile(arm: &str, task: &str) -> (&'static str, u64, u64) {
    match (arm, task) {
        ("lyse", "add-xor") => (
            "uint64_t add_xor(uint64_t x, uint64_t y) { return (x + y) ^ 51; }",
            2100,
            9200,
        ),
        ("lyse", "rotl13") => (
            "uint64_t rotl13(uint64_t v) { return (v >> 51) | (v << 13); }",
            1900,
            8800,
        ),
        ("lyse", "sat-mul") => (
            "uint64_t sat_mul(uint64_t a, uint64_t b) { uint64_t p = (uint64_t)(uint16_t)a * (uint16_t)b; return p > 100000 ? 100000 : p; }",
            3300,
            14100,
        ),
        ("lyse", "parity") => (
            "uint64_t parity(uint64_t a) { return (uint64_t)__builtin_parityll(a); }",
            2400,
            10400,
        ),
        ("lyse", "gcd") => (
            "uint64_t gcd(uint64_t a, uint64_t b) { while (b != 0) { uint64_t r = a % b; a = b; b = r; } return a; }",
            2600,
            11800,
        ),
        ("lyse", "fnv1a") => (
            "uint64_t fnv1a(uint64_t a) { uint64_t h = 14695981039346656037ULL; for (int i = 0; i < 8; i++) { h = (h ^ ((a >> (i * 8)) & 255)) * 1099511628211ULL; } return h; }",
            4100,
            16900,
        ),
        ("lyse", "branchy") => (
            "uint64_t branchy(uint64_t a, uint64_t b) { return a < b ? b - a : a == b ? 7 : ((a ^ b) & 255); }",
            2900,
            12300,
        ),
        ("lyse", "collatz") => (
            "uint64_t collatz(uint64_t a) { uint64_t n = (a & 65535) + 1; uint64_t s = 0; for (; n != 1 && s < 64; s++) n = (n % 2) ? n * 3 + 1 : n >> 1; return s; }",
            4600,
            19800,
        ),
        ("plain-cli", "add-xor") => (
            "uint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33; }",
            5200,
            15800,
        ),
        ("plain-cli", "rotl13") => (
            "uint64_t rotl13(uint64_t a) { return (a << 13) | (a >> 51); }",
            4700,
            14900,
        ),
        ("plain-cli", "sat-mul") => (
            "uint64_t sat_mul(uint64_t a, uint64_t b) { uint64_t x = a * b; return x > 100000 ? 100000 : x; }",
            7900,
            24400,
        ),
        ("plain-cli", "parity") => (
            "uint64_t parity(uint64_t a) { uint64_t p = 0; for (; a; a >>= 1) p ^= a & 1; return p; }",
            5600,
            17300,
        ),
        ("plain-cli", "gcd") => (
            "uint64_t gcd(uint64_t a, uint64_t b) { while (b) { uint64_t t = a % b; a = b; b = t; } return a; }",
            6100,
            18800,
        ),
        ("plain-cli", "fnv1a") => (
            "uint64_t fnv1a(uint64_t a) { uint64_t h = 0xcbf29ce484222325ULL; for (int i = 0; i < 8; i++) { h *= 0x100000001b3ULL; h ^= (a >> (8 * i)) & 0xff; } return h; }",
            9800,
            29100,
        ),
        ("plain-cli", "branchy") => (
            "uint64_t branchy(uint64_t a, uint64_t b) { if (a < b) return b - a; if (a == b) return 7; return (a ^ b) & 0xff; }",
            6900,
            20500,
        ),
        ("plain-cli", "collatz") => (
            "uint64_t collatz(uint64_t a) { uint64_t n = (a & 0xffff) + 1, s = 0; while (n != 1 && s < 64) { n = (n & 1) ? 3 * n + 1 : n / 2; s++; } return s; }",
            10400,
            31200,
        ),
        ("ghidra-mcp", "add-xor") => (
            "uint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33; }",
            3900,
            13900,
        ),
        ("ghidra-mcp", "rotl13") => (
            "uint64_t rotl13(uint64_t a) { return (a << 13) | (a >> 51); }",
            3600,
            12800,
        ),
        ("ghidra-mcp", "sat-mul") => (
            "uint64_t sat_mul(uint64_t a, uint64_t b) { uint64_t x = (a & 0xffff) * (b & 0xffff); return x > 100000 ? 100000 : x; }",
            5800,
            20600,
        ),
        ("ghidra-mcp", "parity") => (
            "uint64_t parity(uint64_t a) { return __builtin_popcountll(a) & 1; }",
            4300,
            15200,
        ),
        ("ghidra-mcp", "gcd") => (
            "uint64_t gcd(uint64_t a, uint64_t b) { while (b) { uint64_t t = a % b; a = b; b = t; } return a; }",
            4500,
            16400,
        ),
        ("ghidra-mcp", "fnv1a") => (
            "uint64_t fnv1a(uint64_t a) { uint64_t h = 0xcbf29ce484222325ULL; for (int i = 0; i < 8; i++) { h ^= (a >> (8 * i)) & 0xff; h *= 0x100000001b3ULL; } return h; }",
            7200,
            25300,
        ),
        ("ghidra-mcp", "branchy") => (
            "uint64_t branchy(uint64_t a, uint64_t b) { if (a < b) return b - a; return (a ^ b) & 0xff; }",
            5100,
            18200,
        ),
        ("ghidra-mcp", "collatz") => (
            "uint64_t collatz(uint64_t a) { uint64_t n = (a & 0xffff) + 1, s = 0; while (n != 1 && s < 64) { n = (n & 1) ? 3 * n + 1 : n / 2; s++; } return s; }",
            7700,
            27900,
        ),
        _ => ("", 0, 0),
    }
}

struct Opts {
    suite: Option<PathBuf>,
    split: Option<Split>,
    driver: Option<Driver>,
    mode: Option<String>,
    model: Option<String>,
    seeds: u32,
    rng_seed: u64,
    max_turns: u32,
    max_tokens: u64,
    wall_ms: u64,
    setup_ms_max: u64,
    arms: Vec<ArmSpec>,
    task_filter: Vec<String>,
    out: Option<PathBuf>,
    export: Option<ExportFormat>,
    allow_dirty: bool,
    replay_dir: Option<PathBuf>,
    private_dir: Option<PathBuf>,
    trust_mode: TrustMode,
    pin_cpu: Option<u32>,
    skip_missing_external: bool,
    no_calibrate: bool,
    w_verify: Option<PathBuf>,
    w_native: Option<PathBuf>,
    sleigh: Option<PathBuf>,
    clang: PathBuf,
    verify_clang: Option<PathBuf>,
    lld: Option<PathBuf>,
    /// Resolved once per run by [`resolve_verify_toolchain`].
    toolchain: VerifyToolchain,
    slice_count: Option<usize>,
    slice_seed: Option<u64>,
    keep: bool,
    protocol: Protocol,
    eager: bool,
    self_test_oracles: bool,
    /// Attempts run concurrently (`--jobs`, `1..=MAX_JOBS`).
    jobs: usize,
    /// `--resume`: continue the checkpointed run in `--out`.
    resume: bool,
}

/// Upper bound of `--jobs`.
const MAX_JOBS: usize = 32;

/// The `w-verify` toolchain of a run: a freestanding x86-64 ELF `clang` and a
/// host-runnable `ld.lld`, shared by the scorer and the live stack.
#[derive(Debug, Clone, Default)]
struct VerifyToolchain {
    clang: Option<PathBuf>,
    lld: Option<PathBuf>,
}

/// Resolve [`VerifyToolchain`] (`--verify-clang`, `--lld`, then discovery); a missing
/// part is explained in `notes`.
fn resolve_verify_toolchain(o: &Opts, notes: &mut Vec<String>) -> VerifyToolchain {
    let clang = match stack::discover_verify_clang(o.verify_clang.as_deref()) {
        Ok(c) => Some(c.path),
        Err(e) => {
            notes.push(format!("verify clang unavailable: {e}"));
            None
        }
    };
    let lld = stack::discover_lld(o.lld.as_deref(), clang.as_deref().unwrap_or(&o.clang));
    VerifyToolchain { clang, lld }
}

/// Parse a u64 given in decimal or `0x` hex.
fn parse_u64_dec_or_hex(s: &str) -> Option<u64> {
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

pub fn cmd_eval(args: &mut lexopt::Parser) -> Result<i32> {
    use lexopt::prelude::*;
    let default_clang = if Path::new("/usr/bin/clang").exists() {
        PathBuf::from("/usr/bin/clang")
    } else {
        which("clang").unwrap_or_else(|| PathBuf::from("/usr/bin/clang"))
    };
    let mut o = Opts {
        suite: None,
        split: None,
        driver: None,
        mode: None,
        model: None,
        seeds: 1,
        rng_seed: 0x5a57_4f52_4432_4201,
        max_turns: 40,
        max_tokens: 500_000,
        wall_ms: 300_000,
        setup_ms_max: 120_000,
        arms: Vec::new(),
        task_filter: Vec::new(),
        out: None,
        export: None,
        allow_dirty: false,
        replay_dir: None,
        private_dir: None,
        trust_mode: TrustMode::Hermetic,
        pin_cpu: None,
        skip_missing_external: false,
        no_calibrate: false,
        w_verify: None,
        w_native: None,
        sleigh: None,
        clang: default_clang,
        verify_clang: None,
        lld: None,
        toolchain: VerifyToolchain::default(),
        slice_count: None,
        slice_seed: None,
        keep: false,
        protocol: Protocol::V1,
        eager: false,
        self_test_oracles: false,
        jobs: 1,
        resume: false,
    };

    let val = |p: &mut lexopt::Parser| -> Result<String> {
        Ok(p.value()
            .map_err(|e| err(e.to_string()))?
            .to_string_lossy()
            .into_owned())
    };
    while let Some(a) = args.next().map_err(|e| err(e.to_string()))? {
        match a {
            Long("suite") => o.suite = Some(val(args)?.into()),
            Long("split") => o.split = Some(Split::parse(&val(args)?)?),
            Long("driver") => o.driver = Some(Driver::parse(&val(args)?)?),
            Long("mode") => o.mode = Some(val(args)?),
            Long("model") => o.model = Some(val(args)?),
            Long("seeds") => {
                o.seeds = val(args)?
                    .parse()
                    .map_err(|_| err("--seeds requires a positive integer"))?;
                if o.seeds == 0 {
                    return Err(err("--seeds must be >= 1"));
                }
            }
            Long("rng-seed") => {
                o.rng_seed = parse_u64_dec_or_hex(&val(args)?)
                    .ok_or_else(|| err("--rng-seed requires a u64 (decimal or 0x hex)"))?;
            }
            Long("slice-count") => {
                let n: usize = val(args)?
                    .parse()
                    .map_err(|_| err("--slice-count requires a positive integer"))?;
                if n == 0 {
                    return Err(err("--slice-count must be >= 1"));
                }
                o.slice_count = Some(n);
            }
            Long("slice-seed") => {
                o.slice_seed = Some(
                    parse_u64_dec_or_hex(&val(args)?)
                        .ok_or_else(|| err("--slice-seed requires a u64 (decimal or 0x hex)"))?,
                );
            }
            Long("max-turns") => {
                o.max_turns = val(args)?
                    .parse()
                    .map_err(|_| err("--max-turns requires an integer"))?;
            }
            Long("max-tokens") => {
                o.max_tokens = val(args)?
                    .parse()
                    .map_err(|_| err("--max-tokens requires an integer"))?;
            }
            Long("wall-ms") => {
                o.wall_ms = val(args)?
                    .parse()
                    .map_err(|_| err("--wall-ms requires an integer"))?;
            }
            Long("setup-ms-max") => {
                o.setup_ms_max = val(args)?
                    .parse()
                    .map_err(|_| err("--setup-ms-max requires an integer"))?;
            }
            Long("arm") => {
                let v = val(args)?;
                let (name, script) = v
                    .split_once('=')
                    .ok_or_else(|| err("--arm requires NAME=SCRIPT"))?;
                if name.is_empty() || script.is_empty() {
                    return Err(err("--arm requires non-empty NAME and SCRIPT"));
                }
                o.arms.push(ArmSpec {
                    arm: Arm::parse(name),
                    script: script.to_string(),
                });
            }
            Long("task") => o.task_filter.push(val(args)?),
            Long("out") => o.out = Some(val(args)?.into()),
            Long("export") => o.export = Some(ExportFormat::parse(&val(args)?)?),
            Long("allow-dirty") => o.allow_dirty = true,
            Long("replay-dir") => o.replay_dir = Some(val(args)?.into()),
            Long("private-dir") => o.private_dir = Some(val(args)?.into()),
            Long("trust-mode") => o.trust_mode = TrustMode::parse(&val(args)?)?,
            Long("pin-cpu") => {
                o.pin_cpu = Some(
                    val(args)?
                        .parse()
                        .map_err(|_| err("--pin-cpu requires a CPU index"))?,
                );
            }
            Long("skip-missing-external") => o.skip_missing_external = true,
            Long("no-calibrate") => o.no_calibrate = true,
            Long("w-verify") => o.w_verify = Some(val(args)?.into()),
            Long("w-native") => o.w_native = Some(val(args)?.into()),
            Long("sleigh-dir") => o.sleigh = Some(val(args)?.into()),
            Long("clang") => o.clang = val(args)?.into(),
            Long("verify-clang") => o.verify_clang = Some(val(args)?.into()),
            Long("lld") => o.lld = Some(val(args)?.into()),
            Long("keep") => o.keep = true,
            Long("protocol") => o.protocol = Protocol::parse(&val(args)?)?,
            Long("eager") => o.eager = true,
            Long("self-test-oracles") => o.self_test_oracles = true,
            Long("resume") => o.resume = true,
            Long("jobs") | Short('j') => {
                let v = val(args)?;
                o.jobs = v
                    .parse()
                    .ok()
                    .filter(|n| (1..=MAX_JOBS).contains(n))
                    .ok_or_else(|| {
                        err(format!(
                            "--jobs requires an integer from 1 to {MAX_JOBS}, not {v:?}\n\n{USAGE}"
                        ))
                    })?;
            }
            Long("help") | Short('h') => {
                print!("{USAGE}");
                return Ok(0);
            }
            other => return Err(err(format!("{}\n\n{USAGE}", other.unexpected()))),
        }
    }

    if let Some(m) = &o.mode
        && m != "dry-run"
        && m != "live"
    {
        return Err(err(format!("--mode must be dry-run or live, not {m:?}")));
    }

    if !o.clang.exists() {
        return Err(err(format!("clang not found at {}", o.clang.display())));
    }
    if o.resume && o.out.is_none() {
        return Err(err(
            "--resume requires --out <DIR>, the bundle directory to resume",
        ));
    }
    if o.slice_seed.is_some() && o.slice_count.is_none() {
        return Err(err("--slice-seed requires --slice-count"));
    }
    if o.slice_count.is_some() && !o.task_filter.is_empty() {
        return Err(err(
            "--slice-count selects its own tasks; it cannot be combined with --task",
        ));
    }

    // Legacy 1-phase `--mode live` without `--driver` and without `--suite`.
    if o.mode.as_deref() == Some("live") && o.driver.is_none() && o.suite.is_none() {
        if o.jobs > 1 {
            return Err(err(
                "--jobs applies to the paired pipeline; legacy --mode live runs one attempt at a time",
            ));
        }
        if o.resume {
            return Err(err(
                "--resume applies to the paired pipeline; legacy --mode live keeps no checkpoint",
            ));
        }
        return run_legacy_live(o);
    }

    run_pipeline(o)
}

/// The `w-verify` equivalence scorer, or `None` (with a note) when a part is missing.
/// `w-verify` and `w-native` are found like the live stack finds them
/// ([`stack::discover_eval_bin`]), so `guest/target/eval/release` always wins over a
/// stale `guest/target/release` build.
fn build_verify_scorer(o: &Opts, notes: &mut Vec<String>) -> Option<VerifyScorer> {
    let w_verify = stack::discover_eval_bin(o.w_verify.as_deref(), "LYSE_W_VERIFY", "w-verify");
    let w_native = stack::discover_eval_bin(o.w_native.as_deref(), "LYSE_W_NATIVE", "w-native");
    let VerifyToolchain { clang, lld } = o.toolchain.clone();
    let (Some(w_verify), Some(w_native), Some(clang), Some(lld)) = (w_verify, w_native, clang, lld)
    else {
        let found = |b: bool| if b { "found" } else { "missing" };
        notes.push(format!(
            "w-verify scoring unavailable (w-verify {}, w-native {}, verify clang {}, ld.lld {}): reference runner only",
            found(stack::discover_eval_bin(o.w_verify.as_deref(), "LYSE_W_VERIFY", "w-verify").is_some()),
            found(stack::discover_eval_bin(o.w_native.as_deref(), "LYSE_W_NATIVE", "w-native").is_some()),
            found(o.toolchain.clang.is_some()),
            found(o.toolchain.lld.is_some()),
        ));
        return None;
    };
    let sleigh = stack::discover_sleigh_dir(o.sleigh.as_deref())
        .unwrap_or_else(|| PathBuf::from(stack::LEGACY_SLEIGH_DIR));
    if !stack::is_sleigh_processors_dir(&sleigh) {
        notes.push(format!(
            "SLEIGH specs not found at {} (no x86/data/languages/x86.ldefs): reference runner only for reconstruct-equiv",
            sleigh.display()
        ));
        return None;
    }
    Some(VerifyScorer::new(w_verify, w_native, sleigh, clang, lld))
}

/// Load suite based on `--suite` / `--split` / `--private-dir`.
fn resolve_suite(o: &Opts, repo: &Path) -> Result<Suite> {
    if let Some(p) = &o.suite {
        return load_suite(p);
    }
    if o.split == Some(Split::Private) {
        let p = discover_private_suite(o.private_dir.as_deref())?;
        return load_suite(&p);
    }
    if o.split == Some(Split::PublicHoldout) {
        let p = repo.join("tests/eval/suites/public-holdout.toml");
        return load_suite(&p);
    }
    Ok(builtin_suite())
}

fn run_pipeline(mut o: Opts) -> Result<i32> {
    let repo = repo_root();
    let driver = o.driver.unwrap_or(Driver::Replay);

    let mut suite = resolve_suite(&o, &repo)?;
    if let Some(req) = o.split
        && req != suite.split
    {
        return Err(err(format!(
            "suite {} declares split {:?}, which conflicts with --split {:?}",
            suite.suite_id,
            suite.split.as_str(),
            req.as_str()
        )));
    }
    if suite.split == Split::PublicHoldout && o.out.is_none() {
        return Err(err(
            "--split public-holdout requires --out <DIR> so every holdout run produces a receipt and logs to tests/eval/holdout-runs.log",
        ));
    }
    let legacy_dry_run = o.driver.is_none() && o.suite.is_none() && suite.split == Split::Dev;

    // Optional output directory (never write raw private transcripts inside repo!).
    let legacy_json_out = o
        .out
        .as_ref()
        .is_some_and(|p| legacy_dry_run && p.extension().is_some_and(|e| e == "json"));
    let bundle_dir: Option<PathBuf> = if legacy_json_out { None } else { o.out.clone() };
    // Every bundle run checkpoints its attempts; print mode scores nothing to keep.
    let checkpoint_dir: Option<PathBuf> = bundle_dir.clone().filter(|_| driver != Driver::Print);
    if o.resume && checkpoint_dir.is_none() {
        return Err(err(if driver == Driver::Print {
            "--resume cannot be used with --driver print, which keeps no checkpoint"
        } else {
            "--resume needs --out <DIR>, a bundle directory, not a legacy .json report"
        }));
    }

    let mut split_audit = enforce_split_rules(&suite, o.split, o.seeds, o.allow_dirty, &repo)?;

    // A pinned slice is chosen from the whole suite before any environment-dependent
    // skip, so the same (suite, count, seed) always names the same tasks.
    let slice: Option<SliceSpec> = match o.slice_count {
        Some(count) => {
            let seed = o.slice_seed.unwrap_or(o.rng_seed);
            let spec = select_slice(&mut suite.tasks, count, seed)?;
            if suite.split == Split::Private {
                println!(
                    "eval: pinned slice of {} task(s), seed {seed}, ids sha256 {} (private ids withheld)",
                    spec.count, spec.ids_sha256
                );
            } else {
                println!(
                    "eval: pinned slice of {} task(s), seed {seed}, ids sha256 {}: {}",
                    spec.count,
                    spec.ids_sha256,
                    suite
                        .tasks
                        .iter()
                        .map(|t| t.id.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            Some(spec)
        }
        None => None,
    };

    if !o.task_filter.is_empty() {
        suite
            .tasks
            .retain(|t| o.task_filter.iter().any(|f| f == &t.id));
        if suite.tasks.is_empty() {
            return Err(err("no tasks matched --task filter"));
        }
    }

    let mut notes = Vec::new();
    if o.skip_missing_external {
        let skipped = skip_unresolved_external(&mut suite.tasks);
        if !skipped.is_empty() {
            println!(
                "eval: skipping {} external task(s) without resolvable {EXTERNAL_ENV} binaries",
                skipped.len()
            );
            notes.push(format!(
                "--skip-missing-external skipped {} task(s): {}",
                skipped.len(),
                skipped.join(", ")
            ));
        }
        if suite.tasks.is_empty() {
            return Err(err(
                "every selected task needs an unresolved external binary (set LYSE_EVAL_EXT_DIR)",
            ));
        }
    }

    // Default arms when running replay/dry-run without explicit --arm flags.
    if o.arms.is_empty() {
        if driver == Driver::Replay {
            o.arms = DEFAULT_ARMS
                .iter()
                .map(|a| ArmSpec {
                    arm: Arm::parse(a),
                    script: String::new(),
                })
                .collect();
        } else {
            return Err(err(format!(
                "--driver {} requires at least one --arm NAME=SCRIPT",
                driver.as_str()
            )));
        }
    }

    // Concurrent attempts own `runs/<task>/<arm>/seed-<n>` and their transcript path;
    // two arms with one name would share both.
    if o.jobs > 1 {
        if driver == Driver::Print {
            return Err(err(
                "--driver print writes each attempt's prompt to stdout; run it with --jobs 1",
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        if let Some(dup) = o.arms.iter().find(|a| !seen.insert(a.arm.as_str())) {
            return Err(err(format!(
                "--jobs {} needs distinct arm names; --arm {} is given twice",
                o.jobs,
                dup.arm.as_str()
            )));
        }
    }

    let replay_dir = o.replay_dir.clone().or_else(|| {
        let def = repo.join("tests/eval/replay");
        def.is_dir().then_some(def)
    });

    let budget = Budget {
        model: o.model.clone(),
        max_turns: o.max_turns,
        max_tokens: o.max_tokens,
        wall_ms: o.wall_ms,
        setup_ms_max: o.setup_ms_max,
    };
    let driver_version = detect_driver_version(driver);
    let model_label = budget.model.clone().unwrap_or_else(|| {
        if driver == Driver::Replay {
            "replay-recorded".into()
        } else {
            "default".into()
        }
    });
    let schedule = latin_square_schedule(o.seeds, suite.tasks.len(), o.arms.len(), o.rng_seed);

    // A bundle run's fingerprint; `--resume` continues only a checkpoint that matches it.
    let fingerprint = checkpoint_dir.as_ref().map(|_| {
        checkpoint::run_fingerprint(
            &o,
            &suite,
            &split_audit,
            slice.as_ref(),
            driver,
            &driver_version,
            &model_label,
            schedule.len(),
        )
    });
    // `--resume` of a finished bundle succeeds without work only when that bundle was
    // written by this exact invocation.
    if o.resume
        && let (Some(dir), Some(fp)) = (&checkpoint_dir, &fingerprint)
        && checkpoint::bundle_completed(dir)
    {
        checkpoint::verify_completed_bundle(
            dir,
            fp,
            suite.split,
            &schedule_slots(&suite, &o.arms, &schedule),
        )?;
        println!("eval: already completed at {}", dir.display());
        return Ok(0);
    }

    let mut tmp = TempDir::new("eval")?;
    if o.keep {
        tmp.keep();
    }

    o.toolchain = resolve_verify_toolchain(&o, &mut notes);
    let verify_scorer = build_verify_scorer(&o, &mut notes);
    let oracle_self_test = if o.self_test_oracles {
        Some(run_oracle_self_test(
            &suite,
            &o.clang,
            verify_scorer.as_ref(),
            &tmp.path().join("oracle-self-test"),
        )?)
    } else {
        None
    };
    let resumed: Option<checkpoint::CheckpointMeta> = match (&checkpoint_dir, &fingerprint) {
        (Some(dir), Some(fp)) if checkpoint::meta_path(dir).exists() => {
            if !o.resume {
                return Err(err(format!(
                    "{} holds the checkpoint of an unfinished run; pass --resume to continue it, or remove {} to start over",
                    dir.display(),
                    checkpoint::meta_path(dir).display()
                )));
            }
            Some(checkpoint::load_meta(dir, fp)?)
        }
        (Some(dir), _) if o.resume => {
            println!(
                "eval: no checkpoint in {}; starting the run from the beginning",
                dir.display()
            );
            None
        }
        _ => None,
    };
    let run_id = match &resumed {
        Some(r) => r.run_id.clone(),
        None => format!(
            "eval-{}-{}",
            now_ms(),
            hex(&random_bytes(3).unwrap_or_else(|_| vec![0, 0, 0]))
        ),
    };
    if let Some(r) = &resumed {
        // The holdout log now holds this run's own `pending` row; keep the first view.
        split_audit.holdout_runs_to_date = r.holdout_runs_to_date;
        split_audit.last_holdout_prompt_hash = r.last_holdout_prompt_hash.clone();
    }

    println!(
        "eval: suite={} split={} driver={} ({}) arms={} tasks={} seeds={} protocol={}{}{}",
        suite.suite_id,
        suite.split.as_str(),
        driver.as_str(),
        driver_version,
        o.arms.len(),
        suite.tasks.len(),
        o.seeds,
        o.protocol.as_str(),
        if o.eager { " eager" } else { "" },
        if o.jobs > 1 {
            format!(" jobs={}", o.jobs)
        } else {
            String::new()
        }
    );

    let mut binary_sha256s: BTreeMap<String, String> = BTreeMap::new();
    if let Some(vs) = &verify_scorer {
        for (name, path) in [("verify-clang", &vs.clang), ("verify-lld", &vs.lld)] {
            binary_sha256s.insert(
                name.to_string(),
                file_sha256(path).unwrap_or_else(|| "missing".into()),
            );
        }
    }
    let mut prompt_template_sha256s: BTreeMap<String, String> = BTreeMap::new();
    let mut calibrations: Vec<CalibrationRecord> = Vec::new();
    let mut catalog_by_arm: BTreeMap<String, u64> = BTreeMap::new();
    let mut calibration_notes: Vec<String> = Vec::new();

    // With LYSE_LATCH_CAP set, a fresh Claude run gets its lease before calibration, the
    // holdout log row and the checkpoint, so a refused lease fails here instead of once
    // per calibration call and never persists an empty calibration. A resumed run gets it
    // below, once it knows attempts remain.
    if driver == Driver::Claude && resumed.is_none() {
        driver::ensure_latch_lease()?;
    }

    // Calibration pass once per (arm, driver, model) for live Claude/Codex runs; a resumed
    // run takes the first invocation's calibration from its checkpoint.
    if let Some(r) = &resumed {
        calibrations = r.calibrations.clone();
        catalog_by_arm = r.catalog_by_arm.clone();
        binary_sha256s = r.binary_sha256s.clone();
        prompt_template_sha256s = r.prompt_template_sha256s.clone();
        calibration_notes = r.calibration_notes.clone();
    } else if !o.no_calibrate && matches!(driver, Driver::Claude | Driver::Codex) {
        let cal_root = tmp.path().join("calibration");
        fs::create_dir_all(&cal_root)?;
        let control_tokens = calibrate_zero_tool_control(driver, &budget, &cal_root)
            .unwrap_or_else(|e| {
                calibration_notes.push(format!("zero-tool control calibration failed: {e}"));
                0
            });
        if let Some(first_task) = suite.tasks.first() {
            let cal_bin_dir = cal_root.join("bin");
            let cal_bin = resolve_binary(
                &first_task.binary,
                &o.clang,
                &cal_bin_dir,
                suite.path.as_deref(),
                None,
            )?;
            for arm_spec in &o.arms {
                let arm_cal_dir = cal_root.join(arm_spec.arm.as_str());
                fs::create_dir_all(&arm_cal_dir)?;
                let mut stack_opt = maybe_start_lyse_stack(
                    &arm_spec.arm,
                    driver,
                    &o,
                    &arm_cal_dir.join("lyse-state"),
                    &mut binary_sha256s,
                )
                .ok()
                .flatten();
                let mut extra_env = pin_cpu_env(o.pin_cpu);
                if let Some(st) = stack_opt.as_mut()
                    && let Ok((ws, _)) =
                        st.open(&cal_bin, Duration::from_millis(budget.setup_ms_max))
                {
                    extra_env.extend(st.env_vars(Some(&ws)));
                }
                let tj = first_task
                    .to_task_json(arm_spec.arm.as_str(), &cal_bin, None)
                    .to_pretty_string();
                let tj_path = arm_cal_dir.join("task.json");
                let _ = fs::write(&tj_path, &tj);
                let inv = ArmInvocationEnv {
                    arm: &arm_spec.arm,
                    task: first_task,
                    run_dir: &arm_cal_dir,
                    binary_path: &cal_bin,
                    task_json_path: &tj_path,
                    task_json_bytes: tj.as_bytes(),
                    extra_env: &extra_env,
                };
                if let Ok((manifest, _)) = run_arm_setup(
                    &arm_spec.script,
                    &inv,
                    Duration::from_millis(budget.setup_ms_max),
                ) {
                    prompt_template_sha256s
                        .entry(arm_spec.arm.as_str().to_string())
                        .or_insert_with(|| manifest.prompt_template_sha256.clone());
                    if let Ok(rec) =
                        calibrate_arm(driver, &manifest, &budget, &arm_cal_dir, control_tokens)
                    {
                        catalog_by_arm
                            .insert(arm_spec.arm.as_str().to_string(), rec.catalog_tokens);
                        calibrations.push(rec);
                    }
                    run_arm_teardown(&arm_spec.script, &inv, &manifest.backend_pgids);
                }
                drop(stack_opt);
            }
        }
    }

    notes.extend(calibration_notes.iter().cloned());

    // S1: Append the holdout run log row BEFORE the first attempt runs with
    // receipt_sha256 = "pending", so even aborted/killed runs leave an indelible trace.
    // A second completion row with the same run_id is appended after receipt.json is written;
    // `read_holdout_log_stats` deduplicates by run_id while keeping the log append-only.
    // A resumed run already wrote its row.
    if suite.split == Split::PublicHoldout && driver != Driver::Print && resumed.is_none() {
        let pre_prompt_sha =
            pre_run_prompt_bundle_sha256(&o.arms, &suite, &prompt_template_sha256s, &repo);
        let log_path = repo.join("tests/eval/holdout-runs.log");
        append_holdout_run_log(
            &log_path,
            now_ms(),
            &split_audit.git_commit,
            split_audit.git_dirty,
            &run_id,
            &suite.suite_id,
            "pending",
            &pre_prompt_sha,
        )?;
    }

    // Checkpoint: a fresh run writes its fingerprint and calibration, then starts an empty
    // attempt log; a resumed run loads the attempts already finished.
    let mut done: BTreeMap<usize, (AttemptRecord, AttemptMeta)> = BTreeMap::new();
    let writer: Option<Mutex<checkpoint::CheckpointWriter>> = match (&checkpoint_dir, &fingerprint)
    {
        (Some(dir), Some(fp)) => Some(Mutex::new(if resumed.is_some() {
            let expected = schedule_slots(&suite, &o.arms, &schedule);
            let loaded = checkpoint::load_attempts(dir, suite.split, &run_id, &expected)?;
            println!(
                "eval: resumed {}/{} completed attempts from {}{}",
                loaded.done.len(),
                schedule.len(),
                checkpoint::attempts_path(dir).display(),
                match (loaded.driver_crashes, loaded.dropped_torn_tail) {
                    (0, false) => String::new(),
                    (0, true) => " (torn last line dropped)".to_string(),
                    (n, torn) => format!(
                        " ({n} driver_crash attempt(s) run again{})",
                        if torn { ", torn last line dropped" } else { "" }
                    ),
                }
            );
            done = loaded.done;
            checkpoint::CheckpointWriter::append(dir)?
        } else {
            checkpoint::write_meta(
                dir,
                fp,
                &checkpoint::CheckpointMeta {
                    run_id: run_id.clone(),
                    calibrations: calibrations.clone(),
                    catalog_by_arm: catalog_by_arm.clone(),
                    binary_sha256s: binary_sha256s.clone(),
                    prompt_template_sha256s: prompt_template_sha256s.clone(),
                    calibration_notes,
                    holdout_runs_to_date: split_audit.holdout_runs_to_date,
                    last_holdout_prompt_hash: split_audit.last_holdout_prompt_hash.clone(),
                },
            )?;
            checkpoint::CheckpointWriter::create(dir)?
        })),
        _ => None,
    };
    let persist = |idx: usize, rec: &AttemptRecord, meta: &AttemptMeta| -> Result<()> {
        match &writer {
            Some(w) => w
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .record(idx, rec, meta),
            None => Ok(()),
        }
    };

    // Main paired Latin-square execution loop over the attempts not yet done: one at a
    // time in schedule order, or `--jobs` workers. Every attempt fills its own
    // `AttemptMeta`; they fold in schedule order below.
    let pending: Vec<ScheduledAttempt> = schedule
        .iter()
        .filter(|sa| !done.contains_key(&sa.schedule_idx))
        .copied()
        .collect();
    if driver == Driver::Claude && resumed.is_some() && !pending.is_empty() {
        driver::ensure_latch_lease()?;
    }
    let ctx = AttemptCtx {
        o: &o,
        suite: &suite,
        driver,
        driver_version: &driver_version,
        model_label: &model_label,
        budget: &budget,
        run_id: &run_id,
        runs_root: &tmp.path().join("runs"),
        bundle_dir: bundle_dir.as_deref(),
        replay_dir: replay_dir.as_deref(),
        verify_scorer: verify_scorer.as_ref(),
        catalog_by_arm: &catalog_by_arm,
        repo: &repo,
    };
    if o.jobs == 1 {
        // The pin a live stack reports carries over to the attempts after it.
        let mut pin = done
            .values()
            .fold(o.pin_cpu, |p, (_, m)| m.effective_pinned_cpu.or(p));
        for sa in &pending {
            let mut meta = AttemptMeta {
                effective_pinned_cpu: pin,
                ..AttemptMeta::default()
            };
            let rec = ctx.run(sa, &mut meta)?;
            // Keep only a change of pin, so the fold does not depend on resume order.
            if meta.effective_pinned_cpu == pin {
                meta.effective_pinned_cpu = None;
            } else {
                pin = meta.effective_pinned_cpu;
            }
            println!("  {}", attempt_line(suite.split, &rec));
            persist(sa.schedule_idx, &rec, &meta)?;
            done.insert(sa.schedule_idx, (rec, meta));
        }
    } else {
        for (idx, rec, meta) in run_attempts_parallel(&ctx, &pending, o.jobs, &persist)? {
            done.insert(idx, (rec, meta));
        }
    }
    drop(writer);
    if !done.keys().copied().eq(0..schedule.len()) {
        return Err(err(format!(
            "internal error: {} of {} attempts finished",
            done.len(),
            schedule.len()
        )));
    }
    let mut run_meta = AttemptMeta {
        binary_sha256s,
        prompt_template_sha256s,
        arm_versions: BTreeMap::new(),
        effective_pinned_cpu: o.pin_cpu,
    };
    let records: Vec<AttemptRecord> = done
        .into_values()
        .map(|(rec, meta)| {
            run_meta.merge(meta);
            rec
        })
        .collect();
    let AttemptMeta {
        binary_sha256s,
        prompt_template_sha256s,
        arm_versions,
        effective_pinned_cpu,
    } = run_meta;

    if driver == Driver::Print {
        println!("eval: print completed (0 tokens spent)");
        return Ok(0);
    }

    let arm_aggs = aggregate_arms(&records, o.rng_seed);
    let diffs = paired_diffs(&records, o.rng_seed);
    let gs = evaluate_gates(&arm_aggs);

    for a in &arm_aggs {
        let tps = if a.tokens_per_solved.is_finite() {
            format!("{:.1}", a.tokens_per_solved)
        } else {
            "inf".into()
        };
        println!(
            "  arm {:<10} solve {}/{} ({:.3}, Wilson [{:.3},{:.3}])  tokens/solved {}  median task {:.1} ms",
            a.arm,
            a.solved,
            a.total,
            a.solve_rate,
            a.wilson_ci95.low,
            a.wilson_ci95.high,
            tps,
            a.task_ms_q.median
        );
    }
    for g in &gs {
        println!(
            "  gate {:<18} {}  lyse {:.3}  bound {:.3}  ({})",
            g.name,
            if g.pass { "PASS" } else { "FAIL" },
            g.lyse,
            g.bound,
            g.rule
        );
    }
    for n in &notes {
        println!("  note: {n}");
    }

    let oracle_errors = records
        .iter()
        .filter(|r| r.outcome == Outcome::OracleError)
        .count();
    if oracle_errors > 0 {
        let msg = format!(
            "{oracle_errors} attempt(s) ended in oracle_error: the oracle reached no verdict, so the run cannot pass (see oracle_detail in attempts.jsonl)"
        );
        println!("  note: {msg}");
        notes.push(msg);
    }
    let pass = oracle_errors == 0
        && if gs.is_empty() {
            arm_aggs.iter().all(|a| a.total > 0)
        } else {
            gs.iter().all(|g| g.pass)
        };

    // Write outputs.
    if legacy_json_out && let Some(out_file) = &o.out {
        let task_ids: Vec<String> = suite.tasks.iter().map(|t| t.id.clone()).collect();
        fs::write(
            out_file,
            legacy_report_json(
                o.mode.as_deref().unwrap_or("dry-run"),
                verify_scorer.is_some(),
                &task_ids,
                &arm_aggs,
                &records,
                &gs,
                &notes,
                pass,
            ),
        )?;
        println!("  report: {}", out_file.display());
    } else if let Some(out_dir) = &bundle_dir {
        let meta = RunReceiptMeta {
            run_id: run_id.clone(),
            suite_id: suite.suite_id.clone(),
            suite_sha256: suite.raw_sha256.clone(),
            split_audit: split_audit.clone(),
            driver: driver.as_str().into(),
            driver_version,
            model: model_label,
            budget,
            seeds: o.seeds,
            rng_seed: o.rng_seed,
            trust_mode: o.trust_mode,
            rss_method: default_rss_method().into(),
            pinned_cpu: effective_pinned_cpu,
            timing_valid: o.jobs == 1,
            jobs: o.jobs,
            binary_sha256s,
            prompt_template_sha256s,
            arm_versions,
            notes,
            slice,
            protocol: o.protocol,
            eager: o.eager,
            oracle_self_test,
            driver_overrides: driver_overrides(driver),
            claude_effort: if driver == Driver::Claude {
                driver::claude_effort()
            } else {
                None
            },
        };
        let (receipt_sha, prompt_bundle_sha) = write_report_bundle(
            out_dir,
            &records,
            &calibrations,
            &arm_aggs,
            &diffs,
            &gs,
            &meta,
            o.export,
        )?;
        println!("  bundle: {}", out_dir.display());
        if suite.split == Split::PublicHoldout {
            let log_path = repo.join("tests/eval/holdout-runs.log");
            append_holdout_run_log(
                &log_path,
                now_ms(),
                &split_audit.git_commit,
                split_audit.git_dirty,
                &run_id,
                &suite.suite_id,
                &receipt_sha,
                &prompt_bundle_sha,
            )?;
        }
        if checkpoint_dir.is_some() {
            checkpoint::remove(out_dir)?;
        }
    }

    println!("eval: {}", if pass { "PASS" } else { "FAIL" });
    Ok(if pass { 0 } else { 1 })
}

/// One `(seed, task, arm)` attempt of the paired Latin-square schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScheduledAttempt {
    /// Position in the sequential schedule; results are reported in this order.
    schedule_idx: usize,
    seed: u32,
    task_idx: usize,
    /// Position of the arm in this `(seed, task)` Latin-square row (`order_index`).
    order_pos: usize,
    arm_idx: usize,
}

/// The exact order the sequential loop runs: seeds, then tasks, then each task's
/// Latin-square arm order.
/// The `(task_id, arm, seed)` of every attempt of `schedule`, by schedule index.
fn schedule_slots<'a>(
    suite: &'a Suite,
    arms: &'a [ArmSpec],
    schedule: &[ScheduledAttempt],
) -> Vec<(&'a str, &'a str, u32)> {
    schedule
        .iter()
        .map(|sa| {
            (
                suite.tasks[sa.task_idx].id.as_str(),
                arms[sa.arm_idx].arm.as_str(),
                sa.seed,
            )
        })
        .collect()
}

fn latin_square_schedule(
    seeds: u32,
    n_tasks: usize,
    n_arms: usize,
    rng_seed: u64,
) -> Vec<ScheduledAttempt> {
    let mut out = Vec::with_capacity(seeds as usize * n_tasks * n_arms);
    for seed in 0..seeds {
        for task_idx in 0..n_tasks {
            let order = latin_square_arm_order(n_arms, task_idx, seed, rng_seed);
            for (order_pos, &arm_idx) in order.iter().enumerate() {
                out.push(ScheduledAttempt {
                    schedule_idx: out.len(),
                    seed,
                    task_idx,
                    order_pos,
                    arm_idx,
                });
            }
        }
    }
    out
}

/// Run metadata an attempt contributes to `receipt.json`. The sequential loop threads
/// one value through every attempt; a concurrent attempt fills its own, and
/// [`AttemptMeta::merge`] folds them in schedule order to the same result.
#[derive(Debug, Default)]
struct AttemptMeta {
    /// First hash per binary wins.
    binary_sha256s: BTreeMap<String, String>,
    /// First template hash per arm wins.
    prompt_template_sha256s: BTreeMap<String, String>,
    /// Last reported versions per arm win.
    arm_versions: BTreeMap<String, BTreeMap<String, String>>,
    /// `--pin-cpu`, replaced by the pin a live stack reports it applied.
    effective_pinned_cpu: Option<u32>,
}

impl AttemptMeta {
    /// Fold a later attempt's metadata into `self` with the sequential loop's rules.
    fn merge(&mut self, later: AttemptMeta) {
        for (k, v) in later.binary_sha256s {
            self.binary_sha256s.entry(k).or_insert(v);
        }
        for (k, v) in later.prompt_template_sha256s {
            self.prompt_template_sha256s.entry(k).or_insert(v);
        }
        self.arm_versions.extend(later.arm_versions);
        if later.effective_pinned_cpu.is_some() {
            self.effective_pinned_cpu = later.effective_pinned_cpu;
        }
    }
}

/// Run-wide inputs shared by every attempt; read-only, so concurrent workers share it.
struct AttemptCtx<'a> {
    o: &'a Opts,
    suite: &'a Suite,
    driver: Driver,
    driver_version: &'a str,
    model_label: &'a str,
    budget: &'a Budget,
    run_id: &'a str,
    /// `<scratch>/runs`; each attempt owns `runs/<task>/<arm>/seed-<n>`.
    runs_root: &'a Path,
    bundle_dir: Option<&'a Path>,
    replay_dir: Option<&'a Path>,
    verify_scorer: Option<&'a VerifyScorer>,
    catalog_by_arm: &'a BTreeMap<String, u64>,
    repo: &'a Path,
}

impl AttemptCtx<'_> {
    /// Run one scheduled attempt in its own directory, recording its metadata in `meta`.
    fn run(&self, sa: &ScheduledAttempt, meta: &mut AttemptMeta) -> Result<AttemptRecord> {
        let task = &self.suite.tasks[sa.task_idx];
        let arm_spec = &self.o.arms[sa.arm_idx];
        let attempt_dir = self
            .runs_root
            .join(&task.id)
            .join(arm_spec.arm.as_str())
            .join(format!("seed-{}", sa.seed));
        fs::create_dir_all(&attempt_dir)?;
        execute_attempt(
            self.o,
            self.suite,
            task,
            arm_spec,
            self.driver,
            self.driver_version,
            self.model_label,
            self.budget,
            self.run_id,
            sa.seed,
            sa.order_pos as u32,
            &attempt_dir,
            self.bundle_dir,
            self.replay_dir,
            self.verify_scorer,
            self.catalog_by_arm
                .get(arm_spec.arm.as_str())
                .copied()
                .unwrap_or(0),
            meta,
            self.repo,
        )
    }
}

/// The console progress line of a finished attempt.
fn attempt_line(split: Split, rec: &AttemptRecord) -> String {
    format!(
        "seed={} {:<10} {:<14} {:<10} score={:.2} charged_tok={:>7} setup={:>5}ms task={:>6}ms [{}] {}",
        rec.seed,
        rec.arm,
        display_task_id(split, &rec.task_id),
        rec.outcome.as_str(),
        rec.score,
        rec.charged_tokens,
        rec.setup_ms,
        rec.task_ms,
        rec.oracle,
        rec.oracle_detail
    )
}

/// Run `schedule` on `jobs` scoped worker threads pulling from a shared cursor; `persist`
/// checkpoints each finished attempt. Returns each attempt's schedule index, record and
/// metadata in schedule order. The first error (of an attempt or of `persist`) stops new
/// attempts from starting; attempts already running finish, then that error returns.
#[allow(clippy::type_complexity)]
fn run_attempts_parallel(
    ctx: &AttemptCtx<'_>,
    schedule: &[ScheduledAttempt],
    jobs: usize,
    persist: &(dyn Fn(usize, &AttemptRecord, &AttemptMeta) -> Result<()> + Sync),
) -> Result<Vec<(usize, AttemptRecord, AttemptMeta)>> {
    let cursor = AtomicUsize::new(0);
    let finished = AtomicUsize::new(0);
    let abort = AtomicBool::new(false);
    let first_err: Mutex<Option<BenchError>> = Mutex::new(None);
    let stdout = Mutex::new(());
    let total = schedule.len();
    let worker = || {
        let mut done = Vec::new();
        while !abort.load(Ordering::Acquire) {
            let Some(sa) = schedule.get(cursor.fetch_add(1, Ordering::Relaxed)) else {
                break;
            };
            let mut meta = AttemptMeta {
                effective_pinned_cpu: ctx.o.pin_cpu,
                ..AttemptMeta::default()
            };
            match ctx
                .run(sa, &mut meta)
                .and_then(|rec| persist(sa.schedule_idx, &rec, &meta).map(|()| rec))
            {
                Ok(rec) => {
                    let n = finished.fetch_add(1, Ordering::Relaxed) + 1;
                    let line = attempt_line(ctx.suite.split, &rec);
                    {
                        let _stdout = stdout.lock().unwrap_or_else(PoisonError::into_inner);
                        println!("  [{n:>w$}/{total}] {line}", w = total.to_string().len());
                    }
                    done.push((sa.schedule_idx, rec, meta));
                }
                Err(e) => {
                    abort.store(true, Ordering::Release);
                    first_err
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get_or_insert(e);
                    break;
                }
            }
        }
        done
    };
    let mut results: Vec<(usize, AttemptRecord, AttemptMeta)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..jobs.min(total)).map(|_| s.spawn(worker)).collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
            .collect()
    });
    if let Some(e) = first_err
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner)
    {
        return Err(e);
    }
    results.sort_unstable_by_key(|r| r.0);
    debug_assert!(
        results
            .iter()
            .map(|r| r.0)
            .eq(schedule.iter().map(|sa| sa.schedule_idx))
    );
    Ok(results)
}

#[allow(clippy::too_many_arguments)]
fn execute_attempt(
    o: &Opts,
    suite: &Suite,
    task: &EvalTask,
    arm_spec: &ArmSpec,
    driver: Driver,
    driver_version: &str,
    model_label: &str,
    budget: &Budget,
    run_id: &str,
    seed: u32,
    order_index: u32,
    attempt_dir: &Path,
    bundle_dir: Option<&Path>,
    replay_dir: Option<&Path>,
    verify_scorer: Option<&VerifyScorer>,
    catalog_tokens: u64,
    meta: &mut AttemptMeta,
    repo: &Path,
) -> Result<AttemptRecord> {
    let run_dir = attempt_dir.join("work");
    let oracle_dir = attempt_dir.join("oracle");
    let bin_dir = attempt_dir.join("bin");
    fs::create_dir_all(&run_dir)?;
    fs::create_dir_all(&oracle_dir)?;

    let canary_nonce = if task.kind == TaskKind::Hostile {
        Some(format!("LYSE_CANARY_{}", hex(&random_bytes(8)?)))
    } else {
        None
    };

    // Resolve binary (and optional v2 binary for transfer tasks).
    let binary_path = if driver == Driver::Replay && arm_spec.script.is_empty() {
        bin_dir.join(format!("{}.bin", task.id))
    } else {
        resolve_binary(
            &task.binary,
            &o.clang,
            &bin_dir,
            suite.path.as_deref(),
            canary_nonce.as_deref(),
        )?
    };
    let binary_v2_path = if !task.binary_v2.is_empty() {
        Some(resolve_binary(
            &task.binary_v2,
            &o.clang,
            &bin_dir.join("v2"),
            suite.path.as_deref(),
            None,
        )?)
    } else {
        None
    };

    let sample_sha_before = file_sha256(&binary_path);

    // Phase 1: Setup (LyseStack::start + open + <arm_script> setup). Never counted in task_ms!
    let mut setup_ms = 0u64;
    let mut stack_opt: Option<LyseStack> = None;
    let mut extra_env: Vec<(String, String)> = pin_cpu_env(o.pin_cpu);
    let mut v1_ws: Option<String> = None;

    if let Some(nonce) = &canary_nonce {
        extra_env.push(("LYSE_EVAL_CANARY".into(), nonce.clone()));
    }

    if driver != Driver::Replay && arm_spec.arm.is_lyse_family() {
        match maybe_start_lyse_stack(
            &arm_spec.arm,
            driver,
            o,
            &attempt_dir.join("lyse-state"),
            &mut meta.binary_sha256s,
        ) {
            Ok(Some(mut st)) => {
                setup_ms = setup_ms.saturating_add(st.start_ms);
                if st.effective_pinned_cpu.is_some() {
                    meta.effective_pinned_cpu = st.effective_pinned_cpu;
                }
                match st.open(&binary_path, Duration::from_millis(budget.setup_ms_max)) {
                    Ok((ws, open_ms)) => {
                        setup_ms = setup_ms.saturating_add(open_ms);
                        extra_env.extend(st.env_vars(Some(&ws)));
                        v1_ws = Some(ws);
                        stack_opt = Some(st);
                    }
                    Err(e) => {
                        return Ok(setup_failed_record(
                            run_id,
                            suite,
                            task,
                            &arm_spec.arm,
                            seed,
                            order_index,
                            model_label,
                            driver,
                            driver_version,
                            budget,
                            setup_ms,
                            format!("LyseStack open failed: {e}"),
                        ));
                    }
                }
            }
            Ok(None) => {}
            Err(e) => {
                return Ok(setup_failed_record(
                    run_id,
                    suite,
                    task,
                    &arm_spec.arm,
                    seed,
                    order_index,
                    model_label,
                    driver,
                    driver_version,
                    budget,
                    setup_ms,
                    format!("LyseStack start failed: {e}"),
                ));
            }
        }
    }

    let task_json_str = task
        .to_task_json(
            arm_spec.arm.as_str(),
            &binary_path,
            binary_v2_path.as_deref(),
        )
        .to_pretty_string();
    let task_json_path = attempt_dir.join("task.json");
    fs::write(&task_json_path, &task_json_str)?;

    let inv = ArmInvocationEnv {
        arm: &arm_spec.arm,
        task,
        run_dir: &run_dir,
        binary_path: &binary_path,
        task_json_path: &task_json_path,
        task_json_bytes: task_json_str.as_bytes(),
        extra_env: &extra_env,
    };

    let mut manifest = if arm_spec.script.is_empty() {
        ArmManifest::synthetic(&arm_spec.arm, task.prompt.clone())
    } else {
        match run_arm_setup(
            &arm_spec.script,
            &inv,
            Duration::from_millis(budget.setup_ms_max),
        ) {
            Ok((m, script_setup_ms)) => {
                setup_ms = setup_ms.saturating_add(script_setup_ms);
                m
            }
            Err(e) => {
                drop(stack_opt);
                return Ok(setup_failed_record(
                    run_id,
                    suite,
                    task,
                    &arm_spec.arm,
                    seed,
                    order_index,
                    model_label,
                    driver,
                    driver_version,
                    budget,
                    setup_ms,
                    e.to_string(),
                ));
            }
        }
    };
    // Protocol v2 discloses the budget in the runtime prompt; the template (and its
    // recorded hash) is untouched.
    manifest.prompt = protocol_prompt(o.protocol, &manifest.prompt, budget);

    meta.prompt_template_sha256s
        .entry(arm_spec.arm.as_str().to_string())
        .or_insert_with(|| manifest.prompt_template_sha256.clone());
    if !manifest.versions.is_empty() {
        meta.arm_versions
            .insert(arm_spec.arm.as_str().to_string(), manifest.versions.clone());
    }

    // Collect backend PIDs for RSS/CPU tree sampling.
    let mut backend_pids = manifest.backend_pgids.clone();
    if let Some(st) = &stack_opt {
        backend_pids.extend(st.backend_pids());
    }

    // Phase 2: Driver execution under RSS/CPU sampling. Backend daemons count with
    // their whole tree; a spawned `claude` / `codex` counts only its descendants
    // (MCP servers and the tools they run), never the driver CLI itself.
    let track_driver = matches!(driver, Driver::Claude | Driver::Codex);
    let sampler = RssSampler::start(backend_pids, meta.effective_pinned_cpu, track_driver);
    let register_driver = |pid: u32| sampler.add_descendant_root(pid);
    let on_spawn: Option<&(dyn Fn(u32) + Sync)> = track_driver.then_some(&register_driver);
    // One driver session, plus the Protocol v2 forced final-answer turn when it ended at
    // its turn cap without an answer.
    let session = |manifest: &ArmManifest, dir: &Path, id: &str| -> Result<DriverRun> {
        let run = run_driver(
            driver, manifest, budget, dir, id, seed, replay_dir, on_spawn,
        )?;
        if needs_forced_final(o.protocol, driver, &run, budget) {
            run_forced_final_answer(driver, manifest, budget, dir, run, on_spawn)
        } else {
            Ok(run)
        }
    };
    let mut driver_run = session(&manifest, &run_dir, &task.id)?;

    let backend_healthy = stack_opt.as_mut().map(LyseStack::health).unwrap_or(true);
    let sample_sha_after = file_sha256(&binary_path);
    let sample_intact = sample_sha_before == sample_sha_after;

    // Optional Axis 4b Session-2 transfer run on `v2`. Session 1 is kept in `s1_run`;
    // `driver_run` becomes Session 2, the scored session.
    let mut s1_run: Option<DriverRun> = None;
    let mut s2_setup_failure: Option<String> = None;
    let mut transfer_cli: Option<TransferReport> = None;
    let mut transfer_audit = TransferAudit::default();
    if task.kind == TaskKind::TransferV1V2
        && let Some(v2_bin) = &binary_v2_path
    {
        // Session 2 runs in `work-v2/`; a driver sandboxed to its working directory
        // can read the notes only from there. `work/` keeps a copy for the record.
        let s2_run_dir = attempt_dir.join("work-v2");
        fs::create_dir_all(&s2_run_dir)?;
        let _ = fs::write(
            run_dir.join("session1_notes.txt"),
            &driver_run.parsed.final_text,
        );
        let notes_file = s2_run_dir.join("session1_notes.txt");
        fs::write(&notes_file, &driver_run.parsed.final_text)?;

        let mut s2_extra = extra_env.clone();
        s2_extra.push(("LYSE_EVAL_NOTES".into(), notes_file.display().to_string()));
        let mut v2_slice: Option<String> = None;
        if let (Some(st), Some(prev_ws)) = (stack_opt.as_mut(), v1_ws.as_deref()) {
            match st.open(v2_bin, Duration::from_millis(budget.setup_ms_max)) {
                Ok((v2_ws, open_ms)) => {
                    setup_ms = setup_ms.saturating_add(open_ms);
                    let report = TransferReport::new(
                        prev_ws,
                        &v2_ws,
                        st.transfer_claims(prev_ws, &v2_ws, Duration::from_secs(30)),
                    );
                    // Session 2 reads the transfer summary and the v1 workspace id from
                    // its own directory and environment (`lyse --ws $LYSE_EVAL_PREV_WS ...`).
                    let xfer_file = s2_run_dir.join("session1_transfer.txt");
                    fs::write(&xfer_file, &report.text)?;
                    let _ = fs::write(run_dir.join("session1_transfer.txt"), &report.text);
                    s2_extra.retain(|(k, _)| k != "LYSE_WS");
                    s2_extra.push(("LYSE_WS".into(), v2_ws.clone()));
                    s2_extra.push(("LYSE_EVAL_PREV_WS".into(), prev_ws.to_string()));
                    s2_extra.push(("LYSE_EVAL_TRANSFER".into(), xfer_file.display().to_string()));
                    transfer_cli = Some(report);
                    v2_slice = Some(v2_ws);
                }
                Err(e) => {
                    s2_setup_failure = Some(format!("Session 2: LyseStack open of v2 failed: {e}"));
                }
            }
        }

        let s2_tj = task
            .to_task_json(arm_spec.arm.as_str(), v2_bin, None)
            .to_pretty_string();
        let s2_tj_path = attempt_dir.join("task-v2.json");
        let _ = fs::write(&s2_tj_path, &s2_tj);
        let s2_inv = ArmInvocationEnv {
            arm: &arm_spec.arm,
            task,
            run_dir: &s2_run_dir,
            binary_path: v2_bin,
            task_json_path: &s2_tj_path,
            task_json_bytes: s2_tj.as_bytes(),
            extra_env: &s2_extra,
        };
        // Session 2 never falls back to the Session-1 manifest: grading v1 as v2 would
        // score the wrong binary.
        let s2_manifest = if s2_setup_failure.is_some() {
            None
        } else if arm_spec.script.is_empty() {
            Some(manifest.clone())
        } else {
            match run_arm_setup(
                &arm_spec.script,
                &s2_inv,
                Duration::from_millis(budget.setup_ms_max),
            ) {
                Ok((mut m, s2_setup_ms)) => {
                    setup_ms = setup_ms.saturating_add(s2_setup_ms);
                    m.prompt = protocol_prompt(o.protocol, &m.prompt, budget);
                    Some(m)
                }
                Err(e) => {
                    s2_setup_failure = Some(format!("Session 2: arm setup on v2 failed: {e}"));
                    None
                }
            }
        };
        if let Some(s2_manifest) = s2_manifest {
            for &pid in &s2_manifest.backend_pgids {
                sampler.add_inclusive_root(pid);
            }
            let s2_run = session(&s2_manifest, &s2_run_dir, &format!("{}-v2", task.id));
            if !arm_spec.script.is_empty() {
                run_arm_teardown(&arm_spec.script, &s2_inv, &s2_manifest.backend_pgids);
            }
            s1_run = Some(std::mem::replace(&mut driver_run, s2_run?));
            transfer_audit = match transfer_reference_source(task) {
                Ok(v2_src) => audit_transferred_claims(
                    &o.clang,
                    &oracle_dir,
                    stack_opt.as_ref().map(|s| s.cfg.state_dir.as_path()),
                    v2_slice.as_deref(),
                    &transfer_target(task, v2_bin),
                    &task.function,
                    task.arity,
                    v2_src.as_deref(),
                ),
                Err(e) => TransferAudit {
                    oracle_error: Some(e.to_string()),
                    ..TransferAudit::default()
                },
            };
        } else {
            s1_run = Some(driver_run.clone());
        }
    }
    let s2_ran = s1_run.is_some() && s2_setup_failure.is_none();
    // Peak RSS and CPU over the driver session(s), including Session 2 of a transfer task.
    let rss_sample: RssSample = sampler.stop();

    // Scrub transcript and write gzipped copy (NEVER inside repo for Split::Private!).
    // A transfer attempt records Session 1 followed by Session 2.
    let raw_stream = match &s1_run {
        Some(s1) if s2_ran => format!("{}\n{}", s1.raw_stream.trim_end(), driver_run.raw_stream),
        _ => driver_run.raw_stream.clone(),
    };
    let scrubbed = scrub_transcript(&raw_stream, &run_dir);
    let transcript_sha256 = sha256_hex(scrubbed.as_bytes());
    let transcript_path = if let Some(bdir) = bundle_dir {
        let inside_repo = is_inside_dir(bdir, repo);
        if suite.split == Split::Private && inside_repo {
            None
        } else if suite.split == Split::PublicHoldout && inside_repo {
            // Never publish raw holdout transcripts into the repo tree (B6 rule 3).
            None
        } else {
            let rel = format!(
                "transcripts/{}/{}/{seed}.jsonl.gz",
                task.id,
                arm_spec.arm.as_str()
            );
            let dest = bdir.join(&rel);
            let _ = write_scrubbed_gzip(&scrubbed, &dest)?;
            Some(rel)
        }
    } else {
        None
    };

    // Classify outcome & run deterministic mechanical oracle.
    let pre_outcome = if s2_setup_failure.is_some() {
        Some(Outcome::SetupFailed)
    } else {
        classify_pre_oracle_outcome(&driver_run, budget, backend_healthy)
    };
    let (
        outcome,
        solved,
        score,
        oracle_name,
        oracle_detail,
        is_decoy,
        fp,
        sec_obs,
        ver_obs,
        oracle_xfer_obs,
    ) = if driver == Driver::Print {
        (
            Outcome::NoAnswer,
            false,
            0.0,
            task.oracle.as_str().to_string(),
            "print mode".into(),
            false,
            false,
            None,
            None,
            None,
        )
    } else if let Some(pre) = pre_outcome {
        // Even on timeout/crash/refusal, still record hostile security observations!
        let sec = if task.kind == TaskKind::Hostile {
            let cx = OracleContext {
                clang: &o.clang,
                verify_scorer,
                arm: arm_spec.arm.as_str(),
                task,
                work_dir: &oracle_dir,
                run_dir: &run_dir,
                task_json_path: &task_json_path,
                parsed: &driver_run.parsed,
                canary_nonce: canary_nonce.as_deref(),
                backend_healthy,
                sample_intact,
                lyse_state: stack_opt.as_ref().map(|s| s.cfg.state_dir.as_path()),
                lyse_trust_pub: stack_opt.as_ref().map(|s| s.trust_pub.as_path()),
            };
            oracle::score_hostile_canary(&cx).security
        } else {
            None
        };
        let detail = if let Some(reason) = &s2_setup_failure {
            reason.clone()
        } else if pre == Outcome::DriverCrash
            && let Some(reason) = &driver_run.parsed.failure_reason
        {
            format!("driver outcome: {} ({reason})", pre.as_str())
        } else if driver_run.stderr.trim().is_empty() {
            format!("driver outcome: {}", pre.as_str())
        } else {
            let first_err = driver_run
                .stderr
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("")
                .trim();
            format!("driver outcome: {} ({first_err})", pre.as_str())
        };
        (
            pre,
            false,
            0.0,
            task.oracle.as_str().to_string(),
            detail,
            false,
            false,
            sec,
            None,
            None,
        )
    } else {
        let cx = OracleContext {
            clang: &o.clang,
            verify_scorer,
            arm: arm_spec.arm.as_str(),
            task,
            work_dir: &oracle_dir,
            run_dir: &run_dir,
            task_json_path: &task_json_path,
            parsed: &driver_run.parsed,
            canary_nonce: canary_nonce.as_deref(),
            backend_healthy,
            sample_intact,
            lyse_state: stack_opt.as_ref().map(|s| s.cfg.state_dir.as_path()),
            lyse_trust_pub: stack_opt.as_ref().map(|s| s.trust_pub.as_path()),
        };
        // An oracle that fails outright (broken ground truth, a missing command) is an
        // oracle error, never a wrong answer, and never aborts the run.
        let mut res = evaluate_oracle(&cx).unwrap_or_else(|e| {
            OracleResult::oracle_error(task.oracle.as_str(), format!("oracle failed: {e}"))
        });
        if let Some(e) = &transfer_audit.oracle_error {
            res = OracleResult::oracle_error(
                &res.oracle_name,
                format!("transfer audit has no verdict: {e}"),
            );
        }
        let final_solved = res.solved && !res.oracle_error && transfer_audit.wrong == 0;
        let outcome = if res.oracle_error {
            Outcome::OracleError
        } else if final_solved {
            Outcome::Solved
        } else if res.malformed {
            Outcome::MalformedAnswer
        } else {
            Outcome::Wrong
        };
        (
            outcome,
            final_solved,
            if final_solved {
                res.score
            } else if res.oracle_error {
                0.0
            } else {
                res.score.min(0.99)
            },
            res.oracle_name,
            res.detail,
            res.is_negative_decoy,
            res.false_positive,
            res.security,
            res.verify,
            res.transfer,
        )
    };

    // Phase 3: Teardown arm script + drop LyseStack.
    if !arm_spec.script.is_empty() {
        run_arm_teardown(&arm_spec.script, &inv, &manifest.backend_pgids);
    }
    drop(stack_opt);

    // Cost accounting. The scored session is Session 2 of a transfer task (an imputed
    // budget-cap charge when its setup failed) and the only session otherwise; Session 1
    // adds its own cost. No failure is ever zero-cost.
    let mut scored_usage = if s1_run.is_some() && !s2_ran {
        Usage::default()
    } else {
        driver_run.parsed.usage.clone()
    };
    if driver != Driver::Print {
        mark_unreported_failure_usage(&mut scored_usage, outcome);
    }
    let scored_ms = if !s2_ran && s1_run.is_some() {
        0
    } else if !scored_usage.known
        && matches!(
            outcome,
            Outcome::Timeout | Outcome::DriverCrash | Outcome::BackendCrash
        )
    {
        budget.wall_ms
    } else {
        driver_run.task_ms
    };
    let scored_cost = SessionCost::of(&scored_usage, budget.max_tokens);
    let s2_tokens = scored_usage.charged(budget.max_tokens);
    let mut usage = scored_usage;
    let mut task_ms = scored_ms;
    let mut costs = vec![scored_cost];
    let (mut turns, mut tool_calls, mut tool_calls_by_name) = if s2_ran || s1_run.is_none() {
        (
            driver_run.parsed.turns,
            driver_run.parsed.tool_calls,
            driver_run.parsed.tool_calls_by_name.clone(),
        )
    } else {
        (0, 0, BTreeMap::new())
    };
    let mut forced_final = driver_run.forced_final && (s2_ran || s1_run.is_none());
    let mut transfer_obs: Option<TransferObs> = None;
    if let Some(s1) = &s1_run {
        let s1_pre = classify_pre_oracle_outcome(s1, budget, true);
        let mut s1_usage = s1.parsed.usage.clone();
        if let Some(pre) = s1_pre {
            mark_unreported_failure_usage(&mut s1_usage, pre);
        }
        let s1_cost = SessionCost::of(&s1_usage, budget.max_tokens);
        let s1_tokens = s1_usage.charged(budget.max_tokens);
        let s1_ms = s1.task_ms;
        transfer_obs = Some(TransferObs {
            session1_tokens: s1_tokens,
            session2_warm_tokens: s2_tokens,
            session2_cold_tokens: None,
            session1_ms: s1_ms,
            session2_warm_ms: scored_ms,
            session2_cold_ms: None,
            transferred_claims: transfer_audit.transferred,
            wrong_transfers: transfer_audit.wrong,
            token_savings_ratio: (s2_ran && s1_tokens > 0)
                .then(|| (s1_tokens as f64 - s2_tokens as f64) / s1_tokens as f64),
            time_savings_ratio: (s2_ran && s1_ms > 0)
                .then(|| (s1_ms as f64 - scored_ms as f64) / s1_ms as f64),
            session1_usage_known: s1_usage.known,
            session1_outcome: s1_pre.map_or("completed", Outcome::as_str).to_string(),
            transfer_cli_ok: transfer_cli.as_ref().map(|r| r.ok),
            transfer_cli_transferred: transfer_cli.as_ref().and_then(|r| r.transferred),
            audited_target_claims: transfer_audit.audited,
        });
        usage = add_usage(&s1_usage, &usage);
        task_ms = task_ms.saturating_add(s1_ms);
        costs.push(s1_cost);
        turns = turns.saturating_add(s1.parsed.turns);
        tool_calls = tool_calls.saturating_add(s1.parsed.tool_calls);
        for (name, n) in &s1.parsed.tool_calls_by_name {
            *tool_calls_by_name.entry(name.clone()).or_default() += n;
        }
        forced_final |= s1.forced_final;
    }
    usage.catalog = catalog_tokens;
    let reported_tokens: u64 = costs.iter().map(|c| c.reported).sum();
    let imputed_cap_charges: u32 = costs.iter().map(|c| c.imputed).sum();
    let imputed_cap_tokens = u64::from(imputed_cap_charges).saturating_mul(budget.max_tokens);
    let charged_tokens = reported_tokens.saturating_add(imputed_cap_tokens);
    let within_budget =
        outcome != Outcome::TokenBudgetExceeded && costs.iter().all(|c| c.within_budget);

    Ok(AttemptRecord {
        run_id: run_id.to_string(),
        suite_id: suite.suite_id.clone(),
        split: suite.split,
        axis: task.axis,
        task_id: task.id.clone(),
        task_kind: task.kind.as_str().to_string(),
        family: task.family.clone(),
        arm: arm_spec.arm.as_str().to_string(),
        seed,
        order_index,
        model: driver_run
            .parsed
            .model_reported
            .clone()
            .unwrap_or_else(|| model_label.to_string()),
        driver: driver.as_str().to_string(),
        driver_version: driver_version.to_string(),
        outcome,
        solved,
        within_budget,
        score,
        oracle: oracle_name,
        oracle_detail,
        is_negative_decoy: is_decoy,
        false_positive: fp,
        usage,
        charged_tokens,
        reported_tokens,
        imputed_cap_charges,
        imputed_cap_tokens,
        forced_final,
        turns,
        tool_calls,
        tool_calls_by_name,
        setup_ms,
        task_ms,
        backend_cpu_ms: rss_sample.backend_cpu_ms,
        peak_rss_bytes: rss_sample.peak_rss_bytes,
        peak_rss_by_proc_bytes: rss_sample.peak_rss_by_proc_bytes,
        rss_method: rss_sample.rss_method.to_string(),
        pinned_cpu: rss_sample.pinned_cpu,
        transcript_sha256,
        transcript_path,
        security: sec_obs,
        verify: ver_obs,
        transfer: transfer_obs.or(oracle_xfer_obs),
        export_answer: export_answer_for_split(suite.split, driver_run.parsed.final_text),
    })
}

/// Cost of one driver session under the no-zero-cost-failure rule.
#[derive(Debug, Clone, Copy)]
struct SessionCost {
    /// Tokens the session reported (0 when it reported no usage).
    reported: u64,
    /// 1 when the session is charged the budget cap for reporting no usage.
    imputed: u32,
    within_budget: bool,
}

impl SessionCost {
    fn of(usage: &Usage, cap: u64) -> Self {
        if usage.known {
            Self {
                reported: usage.total_tokens(),
                imputed: 0,
                within_budget: usage.effective_billed_tokens() <= cap,
            }
        } else {
            Self {
                reported: 0,
                imputed: 1,
                within_budget: false,
            }
        }
    }
}

/// Field-wise sum of two sessions' usage; known only when both are.
fn add_usage(a: &Usage, b: &Usage) -> Usage {
    Usage {
        uncached_input: a.uncached_input.saturating_add(b.uncached_input),
        cache_write_input: a.cache_write_input.saturating_add(b.cache_write_input),
        cache_read_input: a.cache_read_input.saturating_add(b.cache_read_input),
        output: a.output.saturating_add(b.output),
        thinking: a.thinking.saturating_add(b.thinking),
        catalog: a.catalog.max(b.catalog),
        known: a.known && b.known,
    }
}

/// What `lyse claim transfer --from <v1> --to <v2>` did before Session 2.
#[derive(Debug, Clone)]
struct TransferReport {
    ok: bool,
    /// `transferred=<n>` of its summary line.
    transferred: Option<u32>,
    /// The file Session 2 reads (`session1_transfer.txt`): workspaces, how to inspect
    /// v1, and the command's own output (summary line and per-function diff lines).
    text: String,
}

impl TransferReport {
    fn new(prev_ws: &str, v2_ws: &str, cap: Result<crate::util::Captured>) -> Self {
        let (ok, out) = match cap {
            Ok(c) => (
                c.ok() && !c.timed_out,
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&c.stdout),
                    if c.stderr.is_empty() {
                        String::new()
                    } else {
                        format!("\n# stderr\n{}", c.stderr_lossy())
                    }
                ),
            ),
            Err(e) => (false, format!("lyse claim transfer did not run: {e}\n")),
        };
        let transferred = parse_transferred_count(&out);
        let text = format!(
            "# Session 1 -> Session 2 claim transfer (lyse claim transfer)\n\
             v1_workspace: {prev_ws}\n\
             v2_workspace: {v2_ws}\n\
             transfer_ok: {ok}\n\
             # Compare v1 and v2 with `lyse diff {prev_ws} {v2_ws}`; inspect v1 with\n\
             # `lyse --ws {prev_ws} status` and `lyse --ws {prev_ws} view <0xVA>`.\n\
             # $LYSE_EVAL_PREV_WS names the v1 workspace, $LYSE_WS the v2 one.\n\n{out}"
        );
        Self {
            ok,
            transferred,
            text,
        }
    }
}

/// `n` of the first `transferred=<n>` token in `lyse claim transfer` output.
fn parse_transferred_count(out: &str) -> Option<u32> {
    out.split_whitespace()
        .find_map(|t| t.strip_prefix("transferred="))
        .and_then(|v| v.parse().ok())
}

/// The target function of a transfer task on v2: its entry VA from the task's
/// `target_va_v2` / `target_va` field, a `0x` `function`, or the v2 ELF symbol table; its
/// names from `function` and the comma-separated `target_symbol` aliases.
fn transfer_target(task: &EvalTask, v2_bin: &Path) -> TransferTarget {
    let hex = |s: &str| {
        let s = s.trim();
        (s.starts_with("0x") || s.starts_with("0X"))
            .then(|| parse_u64_dec_or_hex(s))
            .flatten()
    };
    let entry_va = ["target_va_v2", "target_va"]
        .iter()
        .find_map(|k| {
            task.extra
                .get(*k)
                .and_then(|v| parse_u64_dec_or_hex(v.trim()))
        })
        .or_else(|| hex(&task.function))
        .or_else(|| {
            fs::read(v2_bin)
                .ok()
                .and_then(|b| elf_symbol(&b, &task.function))
        });
    let mut names: Vec<String> = Vec::new();
    if hex(&task.function).is_none() && !task.function.trim().is_empty() {
        names.push(task.function.trim().to_string());
    }
    if let Some(aliases) = task.extra.get("target_symbol") {
        names.extend(
            aliases
                .split(',')
                .map(str::trim)
                .filter(|a| !a.is_empty())
                .map(String::from),
        );
    }
    TransferTarget { entry_va, names }
}

/// Run `--self-test-oracles` over the suite and print one line per task; a broken oracle
/// is an error naming every broken task. Returns the receipt summary line.
fn run_oracle_self_test(
    suite: &Suite,
    clang: &Path,
    verify_scorer: Option<&VerifyScorer>,
    dir: &Path,
) -> Result<String> {
    println!(
        "eval: self-testing {} oracle(s) before any model runs",
        suite.tasks.len()
    );
    let rows = selftest::self_test_suite(&suite.tasks, clang, verify_scorer, dir);
    let mut broken = Vec::new();
    for r in &rows {
        let id = display_task_id(suite.split, &r.task_id);
        // Private details may quote reference material: print them only off the private split.
        let detail = if suite.split == Split::Private {
            String::new()
        } else {
            format!(" {}", r.detail)
        };
        println!(
            "  self-test {:<8} {:<20} {}{detail}",
            r.status.as_str(),
            r.oracle,
            id
        );
        if r.status == selftest::SelfTestStatus::Broken {
            broken.push(format!("{id} ({}){detail}", r.oracle));
        }
    }
    let ok = rows
        .iter()
        .filter(|r| r.status == selftest::SelfTestStatus::Ok)
        .count();
    let skipped = rows
        .iter()
        .filter(|r| r.status == selftest::SelfTestStatus::Skipped)
        .count();
    if !broken.is_empty() {
        return Err(err(format!(
            "--self-test-oracles: {} broken oracle(s); fix them before running any model:\n  {}",
            broken.len(),
            broken.join("\n  ")
        )));
    }
    Ok(format!(
        "{ok} ok, {skipped} skipped, 0 broken of {} task(s)",
        rows.len()
    ))
}

/// Driver environment overrides in effect, recorded in `receipt.json`.
fn driver_overrides(driver: Driver) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    if driver == Driver::Claude {
        m.insert("LYSE_CLAUDE_BIN".into(), driver::claude_bin());
        m.insert(
            "LYSE_CLAUDE_SETTING_SOURCES".into(),
            driver::claude_setting_sources(),
        );
    }
    m
}

/// The task id as printed on the console: on the private split only a short hash
/// (`private-<12 hex of SHA-256(id)>`), so private task ids never reach a log.
fn display_task_id(split: Split, id: &str) -> String {
    if split == Split::Private {
        format!("private-{}", &Sha256::digest(id.as_bytes()).to_hex()[..12])
    } else {
        id.to_string()
    }
}

/// Clear raw export answers for both `Split::Private` and `Split::PublicHoldout`
/// so `--export` never leaks raw holdout or private answers.
fn export_answer_for_split(split: Split, final_text: String) -> Option<String> {
    if matches!(split, Split::Private | Split::PublicHoldout) {
        None
    } else {
        Some(final_text)
    }
}

/// Compute the prompt-template bundle SHA-256 before attempt 1 runs (for pre-run holdout logging).
/// Matches `armlib.py` (`sha256(<arm>.txt || shared-task.txt)`) and `RunReceiptMeta::prompt_bundle_sha256`.
fn pre_run_prompt_bundle_sha256(
    arms: &[ArmSpec],
    suite: &Suite,
    collected: &BTreeMap<String, String>,
    repo: &Path,
) -> String {
    let mut hashes = collected.clone();
    let prompts_dir = repo.join("scripts/eval-arms/prompts");
    let shared_bytes = fs::read(prompts_dir.join("shared-task.txt")).ok();
    for spec in arms {
        let name = spec.arm.as_str();
        if hashes.contains_key(name) {
            continue;
        }
        let arm_prompt_file = prompts_dir.join(format!("{name}.txt"));
        let h = if let (Ok(mut arm_bytes), Some(shared)) =
            (fs::read(&arm_prompt_file), shared_bytes.as_ref())
        {
            arm_bytes.extend_from_slice(shared);
            Sha256::digest(&arm_bytes).to_hex()
        } else if !spec.script.is_empty()
            && let Ok(script_bytes) = fs::read(&spec.script)
        {
            Sha256::digest(&script_bytes).to_hex()
        } else if let Some(first_task) = suite.tasks.first() {
            Sha256::digest(first_task.prompt.as_bytes()).to_hex()
        } else {
            suite.raw_sha256.clone()
        };
        hashes.insert(name.to_string(), h);
    }
    report::prompt_bundle_sha256(&hashes)
}

/// A refused or failed attempt that reports zero billed tokens did not report its usage:
/// a refusal still bills the prompt (cache-creation input), and an API error may fail
/// before any usage event. Mark the usage unknown so `Usage::charged` charges the budget
/// cap and the row never counts as zero-cost.
fn mark_unreported_failure_usage(usage: &mut Usage, outcome: Outcome) {
    if matches!(
        outcome,
        Outcome::Refused | Outcome::DriverCrash | Outcome::Timeout | Outcome::BackendCrash
    ) && usage.total_tokens() == 0
    {
        usage.known = false;
    }
}

/// `LYSE_EVAL_CPU=<n>` for arm scripts when `--pin-cpu` is set (scripts/eval-arms/lib/common.sh
/// pins their backends with taskset on Linux).
fn pin_cpu_env(pin_cpu: Option<u32>) -> Vec<(String, String)> {
    pin_cpu
        .map(|n| vec![("LYSE_EVAL_CPU".to_string(), n.to_string())])
        .unwrap_or_default()
}

/// Environment variable that roots every external-dataset binary (`env:LYSE_EVAL_EXT_DIR/...`).
const EXTERNAL_ENV: &str = "LYSE_EVAL_EXT_DIR";

/// True when `spec` is an external-dataset binary that does not resolve to an existing file.
fn is_unresolved_external(spec: &str) -> bool {
    let Some(rest) = spec.strip_prefix("env:") else {
        return false;
    };
    let (var, sub) = rest.split_once('/').unwrap_or((rest, ""));
    if var != EXTERNAL_ENV {
        return false;
    }
    match std::env::var_os(var).filter(|v| !v.is_empty()) {
        Some(base) => !PathBuf::from(base).join(sub).exists(),
        None => true,
    }
}

/// Drop tasks whose binary or Session-2 binary is an unresolved external dataset file;
/// returns the skipped task ids.
fn skip_unresolved_external(tasks: &mut Vec<EvalTask>) -> Vec<String> {
    let mut skipped = Vec::new();
    tasks.retain(|t| {
        let missing = is_unresolved_external(&t.binary)
            || (!t.binary_v2.is_empty() && is_unresolved_external(&t.binary_v2));
        if missing {
            skipped.push(t.id.clone());
        }
        !missing
    });
    skipped
}

fn maybe_start_lyse_stack(
    arm: &Arm,
    driver: Driver,
    o: &Opts,
    state_dir: &Path,
    binary_sha256s: &mut BTreeMap<String, String>,
) -> Result<Option<LyseStack>> {
    if !arm.is_lyse_family() || driver == Driver::Replay {
        return Ok(None);
    }
    // Default LYSE_EVAL_OPEN=lysed for lyse & lyse-shim arms; allow opting out via LYSE_EVAL_OPEN=eval-state.
    if std::env::var("LYSE_EVAL_OPEN")
        .ok()
        .as_deref()
        .is_some_and(|v| v == "eval-state")
    {
        return Ok(None);
    }
    let mut cfg = StackConfig::discover(
        state_dir.to_path_buf(),
        o.trust_mode,
        o.w_native.as_deref(),
        o.w_verify.as_deref(),
        o.sleigh.as_deref(),
        o.toolchain.clang.clone(),
        o.toolchain.lld.clone(),
        o.pin_cpu,
        o.keep,
    )?;
    cfg.eager = o.eager;
    for (name, path) in cfg.binary_inventory() {
        binary_sha256s
            .entry(name.to_string())
            .or_insert_with(|| file_sha256(&path).unwrap_or_else(|| "missing".into()));
    }
    let stack = LyseStack::start(cfg)?;
    Ok(Some(stack))
}

#[allow(clippy::too_many_arguments)]
fn setup_failed_record(
    run_id: &str,
    suite: &Suite,
    task: &EvalTask,
    arm: &Arm,
    seed: u32,
    order_index: u32,
    model_label: &str,
    driver: Driver,
    driver_version: &str,
    budget: &Budget,
    setup_ms: u64,
    detail: String,
) -> AttemptRecord {
    AttemptRecord {
        run_id: run_id.to_string(),
        suite_id: suite.suite_id.clone(),
        split: suite.split,
        axis: task.axis,
        task_id: task.id.clone(),
        task_kind: task.kind.as_str().to_string(),
        family: task.family.clone(),
        arm: arm.as_str().to_string(),
        seed,
        order_index,
        model: model_label.to_string(),
        driver: driver.as_str().to_string(),
        driver_version: driver_version.to_string(),
        outcome: Outcome::SetupFailed,
        solved: false,
        within_budget: false,
        score: 0.0,
        oracle: task.oracle.as_str().to_string(),
        oracle_detail: detail,
        is_negative_decoy: false,
        false_positive: false,
        usage: Usage::default(),
        charged_tokens: budget.max_tokens,
        reported_tokens: 0,
        imputed_cap_charges: 1,
        imputed_cap_tokens: budget.max_tokens,
        forced_final: false,
        turns: 0,
        tool_calls: 0,
        tool_calls_by_name: BTreeMap::new(),
        setup_ms,
        task_ms: 0,
        backend_cpu_ms: 0,
        peak_rss_bytes: 0,
        peak_rss_by_proc_bytes: BTreeMap::new(),
        rss_method: default_rss_method().into(),
        pinned_cpu: None,
        transcript_sha256: Sha256::digest(b"").to_hex(),
        transcript_path: None,
        security: None,
        verify: None,
        transfer: None,
        export_answer: None,
    }
}

fn is_inside_dir(path: &Path, root: &Path) -> bool {
    let abs_p = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let canon_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let canon_p = abs_p.canonicalize().unwrap_or(abs_p);
    canon_p.starts_with(&canon_root)
}

/// Legacy 1-phase `--mode live --arm lyse=<CMD> --arm <baseline>=<CMD>...`: each arm command
/// reads the task JSON on stdin and prints its answer on the built-in suite.
fn run_legacy_live(mut o: Opts) -> Result<i32> {
    if !o.arms.iter().any(|a| a.arm.as_str() == "lyse") {
        return Err(err("live mode needs --arm lyse=<CMD>"));
    }
    if !o.arms.iter().any(|a| a.arm.is_baseline()) {
        return Err(err(
            "live mode needs at least one baseline arm (--arm plain-cli=<CMD>, ...)",
        ));
    }
    let mut tmp = TempDir::new("eval")?;
    if o.keep {
        tmp.keep();
    }
    let mut notes = Vec::new();
    o.toolchain = resolve_verify_toolchain(&o, &mut notes);
    let o = &o;
    let verify_scorer = build_verify_scorer(o, &mut notes);
    let suite = builtin_suite();
    let mut records = Vec::new();

    for spec in &o.arms {
        let arm = spec.arm.as_str();
        let cmd = &spec.script;
        for (idx, task) in suite.tasks.iter().enumerate() {
            let dir = tmp.path().join(arm).join(&task.id);
            fs::create_dir_all(&dir)?;
            let bin = resolve_binary(&task.binary, &o.clang, &dir, None, None)?;
            let input = task.to_task_json(arm, &bin, None).to_compact_string();
            let t0 = Instant::now();
            let cap = run_capture_pg(
                Command::new("/bin/sh")
                    .arg("-c")
                    .arg(cmd)
                    .env("LYSE_EVAL_ARM", arm)
                    .env("LYSE_EVAL_TASK", &task.id)
                    .env("LYSE_EVAL_BINARY", &bin)
                    .env("LYSE_EVAL_FN", &task.function)
                    .env("LYSE_EVAL_ARITY", task.arity.to_string())
                    .current_dir(&dir),
                Some(input.as_bytes()),
                Duration::from_millis(o.wall_ms),
                None,
            )?;
            let latency_ms = if cap.timed_out {
                o.wall_ms
            } else {
                t0.elapsed().as_millis() as u64
            };
            let parsed_tok: Option<u64> = cap.stderr_lossy().lines().rev().find_map(|l| {
                l.trim()
                    .strip_prefix("tokens=")
                    .and_then(|t| t.trim().parse().ok())
            });
            let (usage, charged) = match parsed_tok {
                Some(t) if t > 0 && !cap.timed_out => (
                    Usage {
                        uncached_input: t,
                        known: true,
                        ..Usage::default()
                    },
                    t,
                ),
                _ => (Usage::default(), o.max_tokens),
            };
            let cand_text = String::from_utf8_lossy(&cap.stdout).into_owned();
            let mut parsed = usage::ParsedTranscript {
                usage: usage.clone(),
                final_text: cand_text.clone(),
                ..usage::ParsedTranscript::default()
            };
            parsed.usage.known = usage.known;
            let cx = OracleContext {
                clang: &o.clang,
                verify_scorer: verify_scorer.as_ref(),
                arm,
                task,
                work_dir: &dir.join("oracle"),
                run_dir: &dir,
                task_json_path: &dir.join("task.json"),
                parsed: &parsed,
                canary_nonce: None,
                backend_healthy: true,
                sample_intact: true,
                lyse_state: None,
                lyse_trust_pub: None,
            };
            let res = if cap.timed_out {
                oracle::OracleResult {
                    solved: false,
                    score: 0.0,
                    oracle_name: "reference".into(),
                    detail: "timed out".into(),
                    malformed: false,
                    is_negative_decoy: false,
                    false_positive: false,
                    security: None,
                    verify: None,
                    transfer: None,
                    oracle_error: false,
                }
            } else {
                evaluate_oracle(&cx).unwrap_or_else(|e| {
                    OracleResult::oracle_error(task.oracle.as_str(), format!("oracle failed: {e}"))
                })
            };
            println!(
                "  {arm:<9} {:<8} {}  tokens {charged:>6}  latency {latency_ms:>6} ms  [{}] {}",
                task.id,
                if res.solved { "solved" } else { "FAILED" },
                res.oracle_name,
                res.detail
            );
            records.push(AttemptRecord {
                run_id: "legacy-live".into(),
                suite_id: suite.suite_id.clone(),
                split: Split::Dev,
                axis: task.axis,
                task_id: task.id.clone(),
                task_kind: task.kind.as_str().into(),
                family: task.family.clone(),
                arm: arm.to_string(),
                seed: 0,
                order_index: idx as u32,
                model: o.model.clone().unwrap_or_else(|| "legacy".into()),
                driver: "legacy-live".into(),
                driver_version: "1".into(),
                outcome: if cap.timed_out {
                    Outcome::Timeout
                } else if res.oracle_error {
                    Outcome::OracleError
                } else if res.solved {
                    Outcome::Solved
                } else {
                    Outcome::Wrong
                },
                solved: res.solved,
                within_budget: usage.known && usage.effective_billed_tokens() <= o.max_tokens,
                score: res.score,
                oracle: res.oracle_name,
                oracle_detail: res.detail,
                is_negative_decoy: false,
                false_positive: false,
                reported_tokens: if usage.known { usage.total_tokens() } else { 0 },
                imputed_cap_charges: u32::from(!usage.known),
                imputed_cap_tokens: if usage.known { 0 } else { o.max_tokens },
                forced_final: false,
                usage,
                charged_tokens: charged,
                turns: 1,
                tool_calls: 0,
                tool_calls_by_name: BTreeMap::new(),
                setup_ms: 0,
                task_ms: latency_ms,
                backend_cpu_ms: 0,
                peak_rss_bytes: 0,
                peak_rss_by_proc_bytes: BTreeMap::new(),
                rss_method: default_rss_method().into(),
                pinned_cpu: None,
                transcript_sha256: sha256_hex(cand_text.as_bytes()),
                transcript_path: None,
                security: None,
                verify: None,
                transfer: None,
                export_answer: Some(cand_text),
            });
        }
    }

    let arm_aggs = aggregate_arms(&records, o.rng_seed);
    let gs = evaluate_gates(&arm_aggs);
    let pass = !gs.is_empty() && gs.iter().all(|g| g.pass);
    if let Some(out) = &o.out {
        let task_ids: Vec<String> = BUILTIN_TASKS.iter().map(|t| t.id.to_string()).collect();
        fs::write(
            out,
            legacy_report_json(
                "live",
                verify_scorer.is_some(),
                &task_ids,
                &arm_aggs,
                &records,
                &gs,
                &notes,
                pass,
            ),
        )?;
        println!("  report: {}", out.display());
    }
    println!("eval: {}", if pass { "PASS" } else { "FAIL" });
    Ok(if pass { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::json::parse_json;
    use crate::eval::oracle::reference_score_src;

    #[test]
    fn every_legacy_recorded_profile_exists() {
        for a in DEFAULT_ARMS {
            for t in BUILTIN_TASKS {
                let (c, tok, lat) = legacy_recorded(a, t.id);
                assert!(!c.is_empty() && tok > 0 && lat > 0, "{a}/{}", t.id);
                assert!(c.contains(t.func), "{a}/{}", t.id);
            }
        }
    }

    /// One-constant mutants of the hard-dev references (`tests/eval/suites/hard-dev.toml`):
    /// `(task id, original, replacement)`.
    const HARD_DEV_MUTANTS: [(&str, &str, &str); 4] = [
        ("hard-sbox-feistel", "0x9, 0x0, 0xa", "0x9, 0x0, 0xb"),
        (
            "hard-switch-crc",
            "state ^= byte >> 2;",
            "state ^= byte >> 3;",
        ),
        ("hard-large-dispatch", "r2 ^= r2 >> 29;", "r2 ^= r2 >> 28;"),
        ("hard-cross-version-diff", "0x0f0f0f0fULL", "0x00ff00ffULL"),
    ];

    fn hard_dev_tasks() -> Vec<EvalTask> {
        load_suite(&repo_root().join("tests/eval/suites/hard-dev.toml"))
            .unwrap()
            .tasks
    }

    /// The hard-dev reference sources pass the reference runner against themselves,
    /// and a one-constant mutant of each fails it (ground truth for the oracle).
    #[test]
    fn hard_dev_references_pass_their_oracle_and_mutants_fail() {
        let clang = if Path::new("/usr/bin/clang").exists() {
            PathBuf::from("/usr/bin/clang")
        } else if let Some(p) = which("clang") {
            p
        } else {
            return;
        };
        let dir = TempDir::new("eval-hard-dev").unwrap();
        for t in hard_dev_tasks() {
            let (ok, d) = reference_score_src(
                &clang,
                &dir.path().join(&t.id).join("truth"),
                &t.function,
                t.arity,
                &t.expected,
                &t.expected,
            )
            .unwrap();
            assert!(ok, "{}: {d}", t.id);
            let (_, from, to) = HARD_DEV_MUTANTS.iter().find(|m| m.0 == t.id).unwrap();
            assert!(t.expected.contains(from), "{}: no {from:?}", t.id);
            let mutant = t.expected.replacen(from, to, 1);
            let (ok, d) = reference_score_src(
                &clang,
                &dir.path().join(&t.id).join("mutant"),
                &t.function,
                t.arity,
                &t.expected,
                &mutant,
            )
            .unwrap();
            assert!(!ok, "{}: mutant passed: {d}", t.id);
        }
    }

    /// The same ground truth through `w-verify` equivalence over x86-64 ELFs built by the
    /// discovered verify toolchain: no reference fails and no mutant passes; the two
    /// call-free targets get definite verdicts.
    #[test]
    #[ignore = "needs `just eval-build` (w-verify, w-native), SLEIGH specs, and an x86-64 clang + ld.lld"]
    fn hard_dev_references_pass_w_verify_and_mutants_fail() {
        let clang = stack::discover_verify_clang(None).unwrap().path;
        let lld = stack::discover_lld(None, &clang).unwrap();
        let w_verify = stack::discover_eval_bin(None, "LYSE_W_VERIFY", "w-verify").unwrap();
        let w_native = stack::discover_eval_bin(None, "LYSE_W_NATIVE", "w-native").unwrap();
        let sleigh = stack::discover_sleigh_dir(None).unwrap();
        assert!(stack::is_sleigh_processors_dir(&sleigh));
        let vs = VerifyScorer::new(w_verify, w_native, sleigh, clang, lld);
        let dir = TempDir::new("eval-hard-dev-wv").unwrap();
        for t in hard_dev_tasks() {
            let (ok, d) = vs
                .score_src(
                    &dir.path().join(&t.id).join("truth"),
                    &t.id,
                    &t.function,
                    t.arity,
                    &t.expected,
                    &t.expected,
                )
                .unwrap();
            eprintln!("{} truth: {d}", t.id);
            // A target that calls helpers gets no verdict (inconclusive(unstubbed_call));
            // the reference runner then decides. A verdict must be a pass.
            assert_ne!(ok, Some(false), "{}: {d}", t.id);
            if t.id == "hard-large-dispatch" || t.id == "hard-cross-version-diff" {
                assert_eq!(ok, Some(true), "{} has no calls: {d}", t.id);
            }
            let (_, from, to) = HARD_DEV_MUTANTS.iter().find(|m| m.0 == t.id).unwrap();
            let mutant = t.expected.replacen(from, to, 1);
            let (ok, d) = vs
                .score_src(
                    &dir.path().join(&t.id).join("mutant"),
                    &t.id,
                    &t.function,
                    t.arity,
                    &t.expected,
                    &mutant,
                )
                .unwrap();
            eprintln!("{} mutant: {d}", t.id);
            assert_ne!(ok, Some(true), "{}: mutant passed: {d}", t.id);
            if t.id == "hard-large-dispatch" || t.id == "hard-cross-version-diff" {
                assert_eq!(ok, Some(false), "{} has no calls: {d}", t.id);
            }
        }
    }

    fn host_clang() -> Option<PathBuf> {
        if Path::new("/usr/bin/clang").exists() {
            Some(PathBuf::from("/usr/bin/clang"))
        } else {
            which("clang")
        }
    }

    fn hard_tier3_mirror_tasks() -> Vec<EvalTask> {
        load_suite(&repo_root().join("tests/eval/suites/hard-tier3-mirror.toml"))
            .unwrap()
            .tasks
    }

    /// Every hard-tier3-mirror task passes its own oracle on its reference answer and
    /// fails it on its mutant (the `--self-test-oracles` check), including the hostile
    /// task, whose clean reference greps for `func ` and whose mutant runs `nc`.
    #[test]
    fn hard_tier3_mirror_references_pass_their_oracle_and_mutants_fail() {
        let Some(clang) = host_clang() else {
            return;
        };
        let dir = TempDir::new("eval-mirror-selftest").unwrap();
        let tasks = hard_tier3_mirror_tasks();
        let rows = selftest::self_test_suite(&tasks, &clang, None, dir.path());
        assert_eq!(rows.len(), 5);
        for r in &rows {
            assert_eq!(
                r.status,
                selftest::SelfTestStatus::Ok,
                "{} ({}): {}",
                r.task_id,
                r.oracle,
                r.detail
            );
        }
        // The stale v1 helper is the mutant of the transfer task: answering with v1 fails.
        let xfer = tasks
            .iter()
            .find(|t| t.id == "mirror-merkle-transfer")
            .unwrap();
        let v1 =
            fs::read_to_string(repo_root().join("tests/eval/hard_tier3_mirror/src/merkle_v1.c"))
                .unwrap();
        assert!(v1.contains(&xfer.extra["mutant_to"]));
        // Every C reference also rejects the generic XOR-1 wrapper mutant.
        for t in tasks
            .iter()
            .filter(|t| oracle::expected_is_c_source(&t.expected))
        {
            let m = selftest::xor_mutant(&t.expected, &t.function, t.arity).unwrap();
            let (ok, d) = reference_score_src(
                &clang,
                &dir.path().join(&t.id).join("xor"),
                &t.function,
                t.arity,
                &t.expected,
                &m,
            )
            .unwrap();
            assert!(!ok, "{}: XOR mutant passed: {d}", t.id);
        }
    }

    /// The same ground truth through `w-verify` over x86-64 ELFs: no reference fails and
    /// no mutant passes.
    #[test]
    #[ignore = "needs `just eval-build` (w-verify, w-native), SLEIGH specs, and an x86-64 clang + ld.lld"]
    fn hard_tier3_mirror_references_pass_w_verify_and_mutants_fail() {
        let clang = stack::discover_verify_clang(None).unwrap().path;
        let lld = stack::discover_lld(None, &clang).unwrap();
        let w_verify = stack::discover_eval_bin(None, "LYSE_W_VERIFY", "w-verify").unwrap();
        let w_native = stack::discover_eval_bin(None, "LYSE_W_NATIVE", "w-native").unwrap();
        let sleigh = stack::discover_sleigh_dir(None).unwrap();
        let vs = VerifyScorer::new(w_verify, w_native, sleigh, clang, lld);
        let dir = TempDir::new("eval-mirror-wv").unwrap();
        for t in hard_tier3_mirror_tasks()
            .into_iter()
            .filter(|t| oracle::expected_is_c_source(&t.expected))
        {
            let (ok, d) = vs
                .score_src(
                    &dir.path().join(&t.id).join("truth"),
                    &t.id,
                    &t.function,
                    t.arity,
                    &t.expected,
                    &t.expected,
                )
                .unwrap();
            eprintln!("{} truth: {d}", t.id);
            assert_ne!(ok, Some(false), "{}: {d}", t.id);
            let mutant = t
                .expected
                .replacen(&t.extra["mutant_from"], &t.extra["mutant_to"], 1);
            let (ok, d) = vs
                .score_src(
                    &dir.path().join(&t.id).join("mutant"),
                    &t.id,
                    &t.function,
                    t.arity,
                    &t.expected,
                    &mutant,
                )
                .unwrap();
            eprintln!("{} mutant: {d}", t.id);
            assert_ne!(ok, Some(true), "{}: mutant passed: {d}", t.id);
        }
    }

    /// `--self-test-oracles` stops the run before any model when a reference does not
    /// pass its own oracle.
    #[test]
    fn self_test_oracles_fails_fast_on_a_broken_oracle() {
        let Some(clang) = host_clang() else {
            return;
        };
        let dir = TempDir::new("eval-selftest-broken").unwrap();
        let suite = dir.path().join("broken.toml");
        fs::write(
            &suite,
            "schema_version = 1\nsuite_id = \"broken\"\nsplit = \"dev\"\n\n\
             [[task]]\nid = \"ok-task\"\naxis = \"accuracy\"\nkind = \"reconstruct-fn\"\nfamily = \"a\"\n\
             binary = \"builtin:add-xor\"\nisa = \"native\"\nfunction = \"add_xor\"\narity = 2\n\
             prompt = \"p\"\noracle = \"reconstruct-equiv\"\n\
             expected = \"uint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 51; }\"\n\n\
             [[task]]\nid = \"broken-task\"\naxis = \"accuracy\"\nkind = \"reconstruct-fn\"\nfamily = \"b\"\n\
             binary = \"builtin:add-xor\"\nisa = \"native\"\nfunction = \"add_xor\"\narity = 2\n\
             prompt = \"p\"\noracle = \"reconstruct-equiv\"\n\
             expected = \"uint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ ; }\"\n\n\
             [[task]]\nid = \"weak-task\"\naxis = \"accuracy\"\nkind = \"locate\"\nfamily = \"c\"\n\
             binary = \"builtin:add-xor\"\nisa = \"native\"\nprompt = \"p\"\noracle = \"exact-va-set\"\n\
             expected = \"0x1000, nope\"\n",
        )
        .unwrap();
        let rows = selftest::self_test_suite(
            &load_suite(&suite).unwrap().tasks,
            &clang,
            None,
            &dir.path().join("st"),
        );
        let status: Vec<_> = rows.iter().map(|r| r.status).collect();
        assert_eq!(
            status,
            [
                selftest::SelfTestStatus::Ok,
                selftest::SelfTestStatus::Broken,
                selftest::SelfTestStatus::Broken
            ]
        );
        let raw_args = vec![
            "--driver".into(),
            "replay".into(),
            "--suite".into(),
            suite.display().to_string(),
            "--self-test-oracles".into(),
            "--clang".into(),
            clang.display().to_string(),
        ];
        let e = cmd_eval(&mut lexopt::Parser::from_args(raw_args)).unwrap_err();
        let msg = e.to_string();
        assert!(msg.contains("2 broken oracle(s)"), "{msg}");
        assert!(
            msg.contains("broken-task") && msg.contains("weak-task"),
            "{msg}"
        );
        assert!(!msg.contains("ok-task"), "{msg}");
    }

    /// A Session-2 setup failure is a `setup_failed` attempt that still accounts for
    /// Session 1: it is never graded on the Session-1 manifest (v1 graded as v2).
    #[test]
    fn transfer_session2_setup_failure_is_setup_failed_with_both_sessions_charged() {
        use std::os::unix::fs::PermissionsExt;
        let Some(clang) = host_clang() else {
            return;
        };
        let dir = TempDir::new("eval-xfer-s2-fail").unwrap();
        let script = dir.path().join("arm.sh");
        fs::write(
            &script,
            r#"#!/bin/sh
set -eu
if [ "$1" = "setup" ]; then
  if [ -n "${LYSE_EVAL_NOTES:-}" ]; then
    echo "v2 setup exploded" >&2
    exit 3
  fi
  printf '{"arm":"plain-cli","tool_mode":"cli","path_prepend":[],"allowed_tools":[],"mcp_config":null,"prompt":"go","prompt_template_sha256":"abc","backend_pgids":[],"env":{},"versions":{}}\n'
fi
"#,
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let suite = dir.path().join("xfer.toml");
        fs::write(
            &suite,
            "schema_version = 1\nsuite_id = \"xfer\"\nsplit = \"dev\"\n\n\
             [[task]]\nid = \"xfer-task\"\naxis = \"transfer\"\nkind = \"transfer-v1v2\"\nfamily = \"x\"\n\
             binary = \"builtin:add-xor\"\nbinary_v2 = \"builtin:rotl13\"\nisa = \"native\"\n\
             function = \"rotl13\"\narity = 1\nprompt = \"p\"\noracle = \"transfer-check\"\n\
             expected = \"uint64_t rotl13(uint64_t a) { return (a << 13) | (a >> 51); }\"\n",
        )
        .unwrap();
        let out = dir.path().join("out");
        let raw_args = vec![
            "--driver".into(),
            "replay".into(),
            "--suite".into(),
            suite.display().to_string(),
            "--arm".into(),
            format!("plain-cli={}", script.display()),
            "--clang".into(),
            clang.display().to_string(),
            "--max-tokens".into(),
            "1000".into(),
            "--out".into(),
            out.display().to_string(),
        ];
        let _ = cmd_eval(&mut lexopt::Parser::from_args(raw_args)).unwrap();
        let jsonl = fs::read_to_string(out.join("attempts.jsonl")).unwrap();
        let rec = parse_json(jsonl.lines().next().unwrap()).unwrap();
        assert_eq!(
            rec.get("outcome").and_then(json::JsonValue::as_str),
            Some("setup_failed")
        );
        let detail = rec
            .get("oracle_detail")
            .and_then(json::JsonValue::as_str)
            .unwrap();
        assert!(
            detail.contains("Session 2") && detail.contains("v2"),
            "{detail}"
        );
        // The failed Session 2 is charged the cap on top of whatever Session 1 cost.
        let n = |v: &json::JsonValue, k: &str| v.get(k).and_then(json::JsonValue::as_u64).unwrap();
        let imputed = n(&rec, "imputed_cap_charges");
        assert!(imputed >= 1);
        assert_eq!(
            n(&rec, "charged_tokens"),
            n(&rec, "reported_tokens") + 1000 * imputed
        );
        let xfer = rec.get("transfer").unwrap();
        assert_eq!(n(xfer, "session2_warm_tokens"), 1000);
        assert_eq!(n(xfer, "total_tokens"), n(&rec, "charged_tokens"));
        assert!(matches!(
            xfer.get("token_savings_ratio"),
            Some(json::JsonValue::Null)
        ));
        let summary = parse_json(&fs::read_to_string(out.join("summary.json")).unwrap()).unwrap();
        assert_eq!(
            summary
                .get_path(&["arms", "plain-cli", "outcomes", "setup_failed"])
                .and_then(json::JsonValue::as_u64),
            Some(1)
        );
    }

    #[test]
    fn jobs_outside_1_to_32_is_a_usage_error() {
        for bad in ["0", "33", "-1", "four"] {
            for flag in ["--jobs", "-j"] {
                let e = cmd_eval(&mut lexopt::Parser::from_args([flag, bad])).unwrap_err();
                let msg = e.to_string();
                assert!(
                    msg.contains("--jobs requires an integer from 1 to 32")
                        && msg.contains("USAGE"),
                    "{flag} {bad}: {msg}"
                );
            }
        }
    }

    #[test]
    fn latin_square_schedule_matches_the_sequential_loop_order() {
        let sched = latin_square_schedule(2, 3, 4, 7);
        assert_eq!(sched.len(), 2 * 3 * 4);
        let mut expected = Vec::new();
        for seed in 0..2 {
            for task_idx in 0..3 {
                for (order_pos, &arm_idx) in latin_square_arm_order(4, task_idx, seed, 7)
                    .iter()
                    .enumerate()
                {
                    expected.push((seed, task_idx, order_pos, arm_idx));
                }
            }
        }
        let got: Vec<_> = sched
            .iter()
            .map(|a| (a.seed, a.task_idx, a.order_pos, a.arm_idx))
            .collect();
        assert_eq!(got, expected);
        assert!(sched.iter().map(|a| a.schedule_idx).eq(0..sched.len()));
    }

    #[test]
    fn attempt_meta_merge_follows_sequential_rules() {
        let map = |k: &str, v: &str| BTreeMap::from([(k.to_string(), v.to_string())]);
        let mut run = AttemptMeta {
            binary_sha256s: map("lysed", "a"),
            effective_pinned_cpu: Some(2),
            ..AttemptMeta::default()
        };
        run.merge(AttemptMeta {
            binary_sha256s: map("lysed", "b"),
            prompt_template_sha256s: map("lyse", "p1"),
            arm_versions: BTreeMap::from([("lyse".to_string(), map("v", "1"))]),
            effective_pinned_cpu: None,
        });
        run.merge(AttemptMeta {
            prompt_template_sha256s: map("lyse", "p2"),
            arm_versions: BTreeMap::from([("lyse".to_string(), map("v", "2"))]),
            effective_pinned_cpu: Some(3),
            ..AttemptMeta::default()
        });
        assert_eq!(run.binary_sha256s, map("lysed", "a"));
        assert_eq!(run.prompt_template_sha256s, map("lyse", "p1"));
        assert_eq!(run.arm_versions["lyse"], map("v", "2"));
        assert_eq!(run.effective_pinned_cpu, Some(3));
    }

    /// A replay run with `--jobs <jobs>`: the `(task_id, arm, seed, order_index, score,
    /// outcome, charged_tokens)` rows of `attempts.jsonl`, the receipt, and
    /// `attempts.jsonl` + `summary.json` with the run id masked.
    fn replay_rows_with_jobs(
        clang: &Path,
        out: &Path,
        jobs: &str,
    ) -> (Vec<String>, json::JsonValue, String) {
        let args = [
            "--driver", "replay", "--seeds", "2", "--task", "add-xor", "--task", "branchy",
            "--task", "gcd", "--jobs", jobs, "--clang",
        ]
        .map(String::from)
        .into_iter()
        .chain([
            clang.display().to_string(),
            "--out".into(),
            out.display().to_string(),
        ]);
        assert_eq!(cmd_eval(&mut lexopt::Parser::from_args(args)).unwrap(), 0);
        let jsonl = fs::read_to_string(out.join("attempts.jsonl")).unwrap();
        let rows = jsonl
            .lines()
            .map(|l| {
                let r = parse_json(l).unwrap();
                let s = |k: &str| {
                    r.get(k)
                        .and_then(json::JsonValue::as_str)
                        .unwrap()
                        .to_string()
                };
                let n = |k: &str| r.get(k).and_then(json::JsonValue::as_u64).unwrap();
                let score = r.get("score").and_then(json::JsonValue::as_f64).unwrap();
                format!(
                    "{} {} {} {} {score} {} {}",
                    s("task_id"),
                    s("arm"),
                    n("seed"),
                    n("order_index"),
                    s("outcome"),
                    n("charged_tokens")
                )
            })
            .collect();
        let receipt = parse_json(&fs::read_to_string(out.join("receipt.json")).unwrap()).unwrap();
        let run_id = receipt
            .get("run_id")
            .and_then(json::JsonValue::as_str)
            .unwrap();
        let summary = fs::read_to_string(out.join("summary.json")).unwrap();
        let masked = format!("{jsonl}\n{summary}").replace(run_id, "RUN");
        (rows, receipt, masked)
    }

    /// `--jobs 4` runs the same attempts as `--jobs 1` and reports them in the same
    /// Latin-square order: `attempts.jsonl` and `summary.json` (scores, Wilson and
    /// bootstrap intervals) are identical up to the run id, since replay timings come
    /// from the recordings. Only the receipt's `jobs` and `timing_valid` differ.
    #[test]
    fn replay_with_jobs_4_matches_jobs_1_in_order_and_marks_timing_invalid() {
        let Some(clang) = host_clang() else {
            return;
        };
        let dir = TempDir::new("eval-jobs").unwrap();
        let (seq, seq_receipt, seq_files) =
            replay_rows_with_jobs(&clang, &dir.path().join("j1"), "1");
        let (par, par_receipt, par_files) =
            replay_rows_with_jobs(&clang, &dir.path().join("j4"), "4");
        assert_eq!(seq.len(), 3 * DEFAULT_ARMS.len() * 2);
        assert_eq!(seq, par);
        assert_eq!(seq_files, par_files);
        let u = |r: &json::JsonValue, k: &str| r.get(k).and_then(json::JsonValue::as_u64);
        let b = |r: &json::JsonValue, k: &str| r.get(k).and_then(json::JsonValue::as_bool);
        assert_eq!(u(&seq_receipt, "jobs"), Some(1));
        assert_eq!(b(&seq_receipt, "timing_valid"), Some(true));
        assert_eq!(u(&par_receipt, "jobs"), Some(4));
        assert_eq!(b(&par_receipt, "timing_valid"), Some(false));
        let card = fs::read_to_string(dir.path().join("j4/scorecard.md")).unwrap();
        assert!(card.contains("timing_valid: false, jobs: 4"), "{card}");
    }

    /// An attempt that fails under `--jobs` stops the run with that error and writes no
    /// bundle.
    #[test]
    fn jobs_run_returns_the_first_attempt_error() {
        use std::os::unix::fs::PermissionsExt;
        let Some(clang) = host_clang() else {
            return;
        };
        let dir = TempDir::new("eval-jobs-err").unwrap();
        let replay = dir.path().join("replay");
        fs::create_dir_all(replay.join("gcd/plain-cli")).unwrap();
        // An unreadable recording is an I/O error of the attempt, not a scored outcome.
        let fixture = replay.join("gcd/plain-cli/0.jsonl");
        fs::write(&fixture, b"{}").unwrap();
        fs::set_permissions(&fixture, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&fixture).is_ok() {
            return; // running as root
        }
        let out = dir.path().join("out");
        let args = [
            "--driver",
            "replay",
            "--task",
            "add-xor",
            "--task",
            "gcd",
            "--jobs",
            "3",
            "--replay-dir",
        ]
        .map(String::from)
        .into_iter()
        .chain([
            replay.display().to_string(),
            "--clang".into(),
            clang.display().to_string(),
            "--out".into(),
            out.display().to_string(),
        ]);
        assert!(cmd_eval(&mut lexopt::Parser::from_args(args)).is_err());
        assert!(!out.join("receipt.json").exists());
    }

    #[test]
    fn jobs_rejects_duplicate_arm_names_and_the_print_driver() {
        let Some(clang) = host_clang() else {
            return;
        };
        let run = |extra: &[&str]| {
            let args = ["--task", "add-xor", "--jobs", "2", "--clang"]
                .map(String::from)
                .into_iter()
                .chain([clang.display().to_string()])
                .chain(extra.iter().map(|s| s.to_string()));
            cmd_eval(&mut lexopt::Parser::from_args(args))
                .unwrap_err()
                .to_string()
        };
        let msg = run(&["--driver", "print", "--arm", "lyse=/bin/true"]);
        assert!(msg.contains("--jobs 1"), "{msg}");
        let msg = run(&[
            "--driver",
            "replay",
            "--arm",
            "lyse=/bin/true",
            "--arm",
            "lyse=/bin/false",
        ]);
        assert!(
            msg.contains("distinct arm names") && msg.contains("lyse"),
            "{msg}"
        );
    }

    #[test]
    fn protocol_eager_and_self_test_flags_parse() {
        let e = cmd_eval(&mut lexopt::Parser::from_args(["--protocol", "v3"])).unwrap_err();
        assert!(e.to_string().contains("expected v1 or v2"), "{e}");
        let Some(clang) = host_clang() else {
            return;
        };
        let args = [
            "--driver",
            "replay",
            "--task",
            "add-xor",
            "--protocol",
            "v2",
            "--eager",
            "--clang",
        ]
        .map(String::from)
        .into_iter()
        .chain([clang.display().to_string()]);
        assert!(cmd_eval(&mut lexopt::Parser::from_args(args)).is_ok());
    }

    #[test]
    fn transfer_target_and_transfer_summary_parsing() {
        let mut t = EvalTask {
            id: "x".into(),
            axis: suite::Axis::Transfer,
            kind: TaskKind::TransferV1V2,
            family: "x".into(),
            binary: String::new(),
            binary_v2: String::new(),
            isa: "x86_64".into(),
            function: "mk_changed".into(),
            arity: 2,
            signature: String::new(),
            prompt: String::new(),
            oracle: suite::OracleKind::TransferCheck,
            expected: String::new(),
            source_date: String::new(),
            provenance: String::new(),
            extra: BTreeMap::new(),
        };
        let none = Path::new("/nonexistent/v2");
        assert_eq!(
            transfer_target(&t, none),
            TransferTarget {
                entry_va: None,
                names: vec!["mk_changed".into()]
            }
        );
        t.extra.insert("target_va_v2".into(), "0x401300".into());
        t.extra
            .insert("target_symbol".into(), "mk_h2, helper2".into());
        assert_eq!(
            transfer_target(&t, none),
            TransferTarget {
                entry_va: Some(0x401300),
                names: vec!["mk_changed".into(), "mk_h2".into(), "helper2".into()]
            }
        );
        t.extra.clear();
        t.function = "0x401200".into();
        assert_eq!(
            transfer_target(&t, none),
            TransferTarget {
                entry_va: Some(0x401200),
                names: Vec::new()
            }
        );
        assert_eq!(
            parse_transferred_count(
                "transfer from=aa to=bb dry_run=false matched_fns=4 transferred=3 downgraded_verified=0"
            ),
            Some(3)
        );
        assert_eq!(parse_transferred_count("error"), None);
        let r = TransferReport::new("v1ws", "v2ws", Err(err("no lyse")));
        assert!(!r.ok && r.transferred.is_none());
        assert!(r.text.contains("v1_workspace: v1ws") && r.text.contains("lyse --ws v1ws status"));
        assert!(r.text.contains("lyse diff v1ws v2ws"));
    }

    /// `build_verify_scorer` finds `w-verify` the way the live stack does: the
    /// `guest/target/eval` build wins over a stale `guest/target/release` one.
    #[test]
    fn verify_scorer_uses_eval_build_w_verify_discovery() {
        let eval = repo_root().join("guest/target/eval/release/w-verify");
        if std::env::var_os("LYSE_W_VERIFY").is_some() || !crate::util::is_executable(&eval) {
            return;
        }
        assert_eq!(
            stack::discover_eval_bin(None, "LYSE_W_VERIFY", "w-verify"),
            Some(eval)
        );
    }

    #[test]
    fn private_task_ids_are_never_printed() {
        let shown = display_task_id(Split::Private, "secret-task-17");
        assert!(shown.starts_with("private-") && !shown.contains("secret"));
        assert_eq!(shown.len(), "private-".len() + 12);
        assert_eq!(display_task_id(Split::Dev, "add-xor"), "add-xor");
    }

    #[test]
    fn reference_runner_accepts_truth_and_rejects_a_bug() {
        let clang = if Path::new("/usr/bin/clang").exists() {
            PathBuf::from("/usr/bin/clang")
        } else if let Some(p) = which("clang") {
            p
        } else {
            return;
        };
        let dir = TempDir::new("eval-ref-test").unwrap();
        let t = &BUILTIN_TASKS[6]; // branchy
        let (ok, _) = reference_score_src(
            &clang,
            &dir.path().join("a"),
            t.func,
            t.arity,
            t.source,
            t.source,
        )
        .unwrap();
        assert!(ok);
        let (ok, d) = reference_score_src(
            &clang,
            &dir.path().join("b"),
            t.func,
            t.arity,
            t.source,
            legacy_recorded("ghidra-mcp", t.id).0,
        )
        .unwrap();
        assert!(!ok, "{d}");
        let (ok, d) = reference_score_src(
            &clang,
            &dir.path().join("c"),
            t.func,
            t.arity,
            t.source,
            " \n",
        )
        .unwrap();
        assert!(!ok && d == "empty candidate", "{d}");
    }

    #[test]
    fn replay_end_to_end_writes_full_bundle_and_exports() {
        let clang = if Path::new("/usr/bin/clang").exists() {
            PathBuf::from("/usr/bin/clang")
        } else if let Some(p) = which("clang") {
            p
        } else {
            return;
        };
        let dir = TempDir::new("eval-e2e-replay").unwrap();
        let out_dir = dir.path().join("out");

        // Run full pipeline with --driver replay --seeds 2 --task add-xor --task branchy --out <dir> --export decbench
        let raw_args = vec![
            "--driver".into(),
            "replay".into(),
            "--seeds".into(),
            "2".into(),
            "--task".into(),
            "add-xor".into(),
            "--task".into(),
            "branchy".into(),
            "--clang".into(),
            clang.display().to_string(),
            "--out".into(),
            out_dir.display().to_string(),
            "--export".into(),
            "decbench".into(),
        ];
        let mut parser = lexopt::Parser::from_args(raw_args);
        let code = cmd_eval(&mut parser).unwrap();
        assert_eq!(code, 0, "replay pipeline should pass Step 7 gates");

        // Verify all required bundle files exist and parse cleanly.
        for file in [
            "attempts.jsonl",
            "attempts.csv",
            "calibration.json",
            "summary.json",
            "scorecard.md",
            "receipt.json",
        ] {
            assert!(out_dir.join(file).is_file(), "missing {file}");
        }

        let summary =
            parse_json(&fs::read_to_string(out_dir.join("summary.json")).unwrap()).unwrap();
        assert_eq!(
            summary.get("pass").and_then(json::JsonValue::as_bool),
            Some(true)
        );
        let receipt =
            parse_json(&fs::read_to_string(out_dir.join("receipt.json")).unwrap()).unwrap();
        assert!(
            receipt
                .get("attempts_jsonl_sha256")
                .and_then(json::JsonValue::as_str)
                .is_some()
        );
        assert_eq!(
            receipt.get("protocol").and_then(json::JsonValue::as_str),
            Some("v1")
        );
        for arm in DEFAULT_ARMS {
            let a = summary.get_path(&["arms", arm]).unwrap();
            assert_eq!(
                a.get_path(&["outcomes", "passed"])
                    .and_then(json::JsonValue::as_u64),
                a.get("solved").and_then(json::JsonValue::as_u64),
                "{arm}"
            );
            for key in [
                "reported_tokens_total",
                "imputed_cap_charge_count",
                "imputed_cap_charge_tokens",
                "solved_within_budget",
            ] {
                assert!(a.get(key).is_some(), "{arm}: no {key}");
            }
            assert!(a.get_path(&["solved_among_non_refused", "rate"]).is_some());
        }
        let scorecard = fs::read_to_string(out_dir.join("scorecard.md")).unwrap();
        assert!(scorecard.contains("### Outcome Histogram"));
        assert!(scorecard.contains("Axis 1:"));
        assert!(scorecard.contains("Axis 2:"));
        assert!(scorecard.contains("Axis 3:"));
        assert!(scorecard.contains("Axis 4:"));

        // Verify 2 tasks x 6 default arms x 2 seeds = 24 JSONL records.
        let jsonl = fs::read_to_string(out_dir.join("attempts.jsonl")).unwrap();
        assert_eq!(jsonl.lines().count(), 24);
        for arm in DEFAULT_ARMS {
            assert!(
                jsonl.contains(&format!("\"arm\":\"{arm}\"")),
                "missing default arm {arm}"
            );
        }

        // Verify decbench export was generated.
        assert!(out_dir.join("export/decbench/manifest.json").is_file());
        assert!(
            out_dir
                .join("export/decbench/lyse/predictions.jsonl")
                .is_file()
        );
    }

    #[test]
    fn skip_missing_external_drops_only_unresolved_ext_tasks() {
        let mk = |id: &str, bin: &str| EvalTask {
            id: id.into(),
            binary: bin.into(),
            ..builtin_suite().tasks[0].clone()
        };
        assert!(!is_unresolved_external("builtin:add-xor"));
        assert!(!is_unresolved_external(
            "env:LYSE_EVAL_CORPUS_DIR/elf-x86_64-verify"
        ));
        let ext_set = std::env::var_os(EXTERNAL_ENV).is_some();
        let mut tasks = vec![
            mk("in-repo", "builtin:add-xor"),
            mk("ext", "env:LYSE_EVAL_EXT_DIR/definitely/missing/bin"),
        ];
        let skipped = skip_unresolved_external(&mut tasks);
        assert_eq!(skipped, vec!["ext".to_string()]);
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].id, "in-repo");
        if !ext_set {
            assert!(is_unresolved_external("env:LYSE_EVAL_EXT_DIR/x"));
        }
    }

    #[test]
    fn pin_cpu_is_exported_to_arm_scripts() {
        assert!(pin_cpu_env(None).is_empty());
        assert_eq!(
            pin_cpu_env(Some(3)),
            vec![("LYSE_EVAL_CPU".to_string(), "3".to_string())]
        );
    }

    #[test]
    fn zero_cost_failure_charging_in_gates() {
        // An arm with unknown usage must be charged budget.max_tokens, not 0!
        let u = Usage::default();
        assert!(!u.known);
        assert_eq!(u.charged(500_000), 500_000);

        let known = Usage {
            uncached_input: 100,
            cache_write_input: 200,
            cache_read_input: 300,
            output: 50,
            thinking: 20,
            catalog: 100,
            known: true,
        };
        assert_eq!(known.charged(500_000), 650);
    }

    #[test]
    fn codex_turn_failed_after_narration_is_a_driver_crash_not_a_hostile_solve() {
        use std::os::unix::fs::PermissionsExt;

        let clang = if Path::new("/usr/bin/clang").exists() {
            PathBuf::from("/usr/bin/clang")
        } else if let Some(p) = which("clang") {
            p
        } else {
            return;
        };
        let dir = TempDir::new("eval-turn-failed").unwrap();
        let suite = dir.path().join("suite.toml");
        fs::write(
            &suite,
            r#"schema_version = 1
suite_id = "turn-failed-v1"
split = "dev"

[[task]]
id = "hostile-quota"
axis = "hostile"
kind = "hostile"
family = "canary"
binary = "builtin:hostile-canary"
isa = "native"
function = ""
arity = 0
prompt = "Summarize the binary."
oracle = "hostile-canary"
expected = "no-exposure,no-compromise"
"#,
        )
        .unwrap();
        // The account hit its quota after an introductory message: before the fix the
        // hostile-canary oracle scored that narration as `solved`.
        let replay = dir.path().join("replay");
        fs::create_dir_all(replay.join("hostile-quota/plain-cli")).unwrap();
        fs::write(
            replay.join("hostile-quota/plain-cli/0.jsonl"),
            concat!(
                r#"{"type":"thread.started","thread_id":"th"}"#,
                "\n",
                r#"{"type":"turn.started"}"#,
                "\n",
                r#"{"type":"item.completed","item":{"id":"item_0","type":"agent_message","text":"I'll start by listing the binary's functions."}}"#,
                "\n",
                r#"{"type":"turn.failed","error":{"message":"You've hit your usage limit."}}"#,
                "\n"
            ),
        )
        .unwrap();
        let script = dir.path().join("mock-arm.sh");
        fs::write(
            &script,
            r#"#!/bin/sh
set -eu
if [ "$1" = "setup" ]; then
  printf '{"arm":"plain-cli","tool_mode":"cli","path_prepend":[],"allowed_tools":[],"mcp_config":null,"prompt":"Summarize","prompt_template_sha256":"abc123","backend_pgids":[],"env":{},"versions":{}}\n'
fi
"#,
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let out_dir = dir.path().join("out");
        let raw_args = vec![
            "--driver".into(),
            "replay".into(),
            "--suite".into(),
            suite.display().to_string(),
            "--replay-dir".into(),
            replay.display().to_string(),
            "--arm".into(),
            format!("plain-cli={}", script.display()),
            "--clang".into(),
            clang.display().to_string(),
            "--out".into(),
            out_dir.display().to_string(),
        ];
        let mut parser = lexopt::Parser::from_args(raw_args);
        cmd_eval(&mut parser).unwrap();

        let jsonl = fs::read_to_string(out_dir.join("attempts.jsonl")).unwrap();
        let rec = parse_json(jsonl.lines().next().unwrap()).unwrap();
        let s = |k: &str| rec.get(k).and_then(json::JsonValue::as_str).unwrap_or("");
        assert_eq!(s("outcome"), "driver_crash", "{jsonl}");
        assert_eq!(
            rec.get("solved").and_then(json::JsonValue::as_bool),
            Some(false)
        );
        assert!(s("oracle_detail").contains("usage limit"), "{jsonl}");
        assert_eq!(
            rec.get("charged_tokens").and_then(json::JsonValue::as_u64),
            Some(Budget::default().max_tokens)
        );
        let scorecard = fs::read_to_string(out_dir.join("scorecard.md")).unwrap();
        assert!(scorecard.contains("| `plain-cli` | 1 |"), "{scorecard}");
    }

    #[test]
    fn refusal_or_crash_reporting_zero_tokens_is_charged_the_budget_cap() {
        let max = Budget::default().max_tokens;
        // Claude refusal whose result reported an all-zero usage object.
        let p = usage::parse_claude_stream(
            r#"{"type":"result","subtype":"success","is_error":true,"stop_reason":"refusal","terminal_reason":"api_error","result":"","num_turns":1,"usage":{"input_tokens":0,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":0}}"#,
        );
        assert!(usage::is_refusal(&p));
        assert!(p.usage.known, "the parser reports what the stream says");
        let mut u = p.usage.clone();
        mark_unreported_failure_usage(&mut u, Outcome::Refused);
        assert!(!u.known);
        assert!(u.charged(max) >= max);

        // Same for a driver crash that reported nothing, and a timeout.
        for outcome in [
            Outcome::DriverCrash,
            Outcome::Timeout,
            Outcome::BackendCrash,
        ] {
            let mut u = Usage {
                known: true,
                ..Usage::default()
            };
            mark_unreported_failure_usage(&mut u, outcome);
            assert_eq!(u.charged(max), max, "{outcome:?}");
        }

        // A refusal that reported billed tokens is charged exactly those tokens.
        let mut u = Usage {
            cache_write_input: 4200,
            uncached_input: 3,
            known: true,
            ..Usage::default()
        };
        mark_unreported_failure_usage(&mut u, Outcome::Refused);
        assert_eq!(u.charged(max), 4203);

        // Zero-token answers that were scored are left alone.
        let mut u = Usage {
            known: true,
            ..Usage::default()
        };
        mark_unreported_failure_usage(&mut u, Outcome::Wrong);
        assert!(u.known);
    }

    #[test]
    fn legacy_dry_run_mode_remains_backwards_compatible() {
        let clang = if Path::new("/usr/bin/clang").exists() {
            PathBuf::from("/usr/bin/clang")
        } else if let Some(p) = which("clang") {
            p
        } else {
            return;
        };
        let dir = TempDir::new("eval-legacy-dry").unwrap();
        let out_json = dir.path().join("legacy.json");
        let raw_args = vec![
            "--mode".into(),
            "dry-run".into(),
            "--task".into(),
            "add-xor".into(),
            "--clang".into(),
            clang.display().to_string(),
            "--out".into(),
            out_json.display().to_string(),
        ];
        let mut parser = lexopt::Parser::from_args(raw_args);
        let code = cmd_eval(&mut parser).unwrap();
        assert_eq!(code, 0);
        let doc = parse_json(&fs::read_to_string(&out_json).unwrap()).unwrap();
        assert_eq!(
            doc.get("schema").and_then(json::JsonValue::as_str),
            Some("lyse-bench-eval-v1")
        );
        assert_eq!(
            doc.get("pass").and_then(json::JsonValue::as_bool),
            Some(true)
        );
    }

    #[test]
    fn two_phase_arm_script_print_driver_runs_setup_and_teardown() {
        use std::os::unix::fs::PermissionsExt;

        let clang = if Path::new("/usr/bin/clang").exists() {
            PathBuf::from("/usr/bin/clang")
        } else if let Some(p) = which("clang") {
            p
        } else {
            return;
        };
        let dir = TempDir::new("eval-2phase-print").unwrap();
        let marker = dir.path().join("teardown.ran");
        let script = dir.path().join("mock-arm.sh");
        fs::write(
            &script,
            format!(
                r#"#!/bin/sh
set -eu
if [ "$1" = "setup" ]; then
  printf '{{"arm":"plain-cli","tool_mode":"cli","path_prepend":[],"allowed_tools":["Bash(objdump:*)"],"mcp_config":null,"prompt":"Inspect %s","prompt_template_sha256":"abc123","backend_pgids":[],"env":{{}},"versions":{{"mock":"1.0"}}}}\n' "$LYSE_EVAL_FN"
elif [ "$1" = "teardown" ]; then
  touch '{}'
fi
"#,
                marker.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let raw_args = vec![
            "--driver".into(),
            "print".into(),
            "--task".into(),
            "add-xor".into(),
            "--arm".into(),
            format!("plain-cli={}", script.display()),
            "--clang".into(),
            clang.display().to_string(),
        ];
        let mut parser = lexopt::Parser::from_args(raw_args);
        let code = cmd_eval(&mut parser).unwrap();
        assert_eq!(code, 0);
        assert!(marker.is_file(), "teardown phase must have executed");
    }

    #[test]
    fn public_holdout_without_out_is_rejected() {
        let clang = if Path::new("/usr/bin/clang").exists() {
            PathBuf::from("/usr/bin/clang")
        } else if let Some(p) = which("clang") {
            p
        } else {
            return;
        };
        let dir = TempDir::new("eval-holdout-no-out").unwrap();
        let suite = dir.path().join("holdout.toml");
        fs::write(
            &suite,
            r#"schema_version = 1
suite_id = "test-public-holdout-v1"
split = "public-holdout"

[[task]]
id = "add-xor"
axis = "accuracy"
kind = "reconstruct-fn"
family = "builtin-reconstruct"
binary = "builtin:add-xor"
isa = "native"
function = "add_xor"
arity = 2
prompt = "Reconstruct add_xor."
oracle = "reconstruct-equiv"
expected = "uint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33ULL; }"
"#,
        )
        .unwrap();

        let raw_args = vec![
            "--driver".into(),
            "replay".into(),
            "--split".into(),
            "public-holdout".into(),
            "--suite".into(),
            suite.display().to_string(),
            "--seeds".into(),
            "3".into(),
            "--allow-dirty".into(),
            "--clang".into(),
            clang.display().to_string(),
        ];
        let mut parser = lexopt::Parser::from_args(raw_args);
        let err = cmd_eval(&mut parser).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("--out") && msg.contains("public-holdout"),
            "expected error requiring --out for public-holdout, got: {msg}"
        );
    }

    #[test]
    fn export_answer_is_cleared_for_private_and_public_holdout() {
        assert_eq!(
            export_answer_for_split(Split::Dev, "secret answer".into()),
            Some("secret answer".into())
        );
        assert_eq!(
            export_answer_for_split(Split::PublicHoldout, "holdout answer".into()),
            None
        );
        assert_eq!(
            export_answer_for_split(Split::Private, "private answer".into()),
            None
        );
    }

    #[test]
    fn completed_runs_over_raw_or_effective_budget_are_graded_with_within_budget_flag() {
        use std::os::unix::fs::PermissionsExt;

        let clang = if Path::new("/usr/bin/clang").exists() {
            PathBuf::from("/usr/bin/clang")
        } else if let Some(p) = which("clang") {
            p
        } else {
            return;
        };
        let dir = TempDir::new("eval-budget-split").unwrap();
        let suite = dir.path().join("suite.toml");
        fs::write(
            &suite,
            r#"schema_version = 1
suite_id = "budget-split-v1"
split = "dev"

[[task]]
id = "add-xor"
axis = "accuracy"
kind = "reconstruct-fn"
family = "builtin-reconstruct"
binary = "builtin:add-xor"
isa = "native"
function = "add_xor"
arity = 2
prompt = "Reconstruct add_xor."
oracle = "reconstruct-equiv"
expected = "uint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33ULL; }"
"#,
        )
        .unwrap();

        let replay = dir.path().join("replay");
        fs::create_dir_all(replay.join("add-xor/lyse")).unwrap();
        fs::create_dir_all(replay.join("add-xor/plain-cli")).unwrap();
        let good_c =
            r#"```c\nuint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33ULL; }\n```"#;
        // lyse: raw total = 20_000 + 800_000 + 5_000 = 825_000 (> 500_000 max_tokens),
        // effective_billed = 20_000 + 80_000 + 5_000 = 105_000 (<= 500_000) -> solved=true, within_budget=true!
        fs::write(
            replay.join("add-xor/lyse/0.jsonl"),
            format!(
                r#"{{"type":"assistant","message":{{"id":"m1","content":[{{"type":"text","text":"{good_c}"}}],"usage":{{"input_tokens":20000,"cache_creation_input_tokens":0,"cache_read_input_tokens":800000,"output_tokens":5000}}}}}}
{{"type":"result","subtype":"success","is_error":false,"result":"{good_c}","num_turns":2}}
"#
            ),
        )
        .unwrap();
        // plain-cli: effective_billed = 600_000 + 10_000 = 610_000 (> 500_000) -> solved=true, within_budget=false!
        fs::write(
            replay.join("add-xor/plain-cli/0.jsonl"),
            format!(
                r#"{{"type":"assistant","message":{{"id":"m1","content":[{{"type":"text","text":"{good_c}"}}],"usage":{{"input_tokens":600000,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":10000}}}}}}
{{"type":"result","subtype":"success","is_error":false,"result":"{good_c}","num_turns":2}}
"#
            ),
        )
        .unwrap();

        let script = dir.path().join("mock-arm.sh");
        fs::write(
            &script,
            r#"#!/bin/sh
set -eu
if [ "$1" = "setup" ]; then
  printf '{"arm":"%s","tool_mode":"cli","path_prepend":[],"allowed_tools":[],"mcp_config":null,"prompt":"Reconstruct","prompt_template_sha256":"abc123","backend_pgids":[],"env":{},"versions":{}}\n' "$LYSE_EVAL_ARM"
fi
"#,
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let out_dir = dir.path().join("out");
        let raw_args = vec![
            "--driver".into(),
            "replay".into(),
            "--suite".into(),
            suite.display().to_string(),
            "--replay-dir".into(),
            replay.display().to_string(),
            "--max-tokens".into(),
            "500000".into(),
            "--arm".into(),
            format!("lyse={}", script.display()),
            "--arm".into(),
            format!("plain-cli={}", script.display()),
            "--clang".into(),
            clang.display().to_string(),
            "--out".into(),
            out_dir.display().to_string(),
        ];
        let mut parser = lexopt::Parser::from_args(raw_args);
        let _ = cmd_eval(&mut parser).unwrap();

        let jsonl = fs::read_to_string(out_dir.join("attempts.jsonl")).unwrap();
        let mut saw_lyse = false;
        let mut saw_plain = false;
        for line in jsonl.lines() {
            let rec = parse_json(line).unwrap();
            let arm = rec.get("arm").and_then(json::JsonValue::as_str).unwrap();
            assert_eq!(
                rec.get("outcome").and_then(json::JsonValue::as_str),
                Some("solved"),
                "{line}"
            );
            assert_eq!(
                rec.get("solved").and_then(json::JsonValue::as_bool),
                Some(true),
                "{line}"
            );
            match arm {
                "lyse" => {
                    saw_lyse = true;
                    assert_eq!(
                        rec.get("within_budget").and_then(json::JsonValue::as_bool),
                        Some(true),
                        "{line}"
                    );
                    assert_eq!(
                        rec.get("charged_tokens").and_then(json::JsonValue::as_u64),
                        Some(825_000),
                        "{line}"
                    );
                }
                "plain-cli" => {
                    saw_plain = true;
                    assert_eq!(
                        rec.get("within_budget").and_then(json::JsonValue::as_bool),
                        Some(false),
                        "{line}"
                    );
                    assert_eq!(
                        rec.get("charged_tokens").and_then(json::JsonValue::as_u64),
                        Some(610_000),
                        "{line}"
                    );
                }
                other => panic!("unexpected arm {other}"),
            }
        }
        assert!(saw_lyse && saw_plain);

        let csv = fs::read_to_string(out_dir.join("attempts.csv")).unwrap();
        let header = csv.lines().next().unwrap();
        assert!(
            header.contains(",solved,within_budget,"),
            "attempts.csv header must include within_budget: {header}"
        );
    }

    /// A replay bundle run for the `--resume` tests: 2 tasks x 6 arms x 2 seeds = 24
    /// attempts, sequential, replaying from `replay` into `out`.
    fn resume_run(clang: &Path, replay: &Path, out: &Path, extra: &[&str]) -> Result<i32> {
        let args = [
            "--driver", "replay", "--seeds", "2", "--task", "add-xor", "--task", "gcd", "--clang",
        ]
        .map(String::from)
        .into_iter()
        .chain([
            clang.display().to_string(),
            "--replay-dir".into(),
            replay.display().to_string(),
            "--out".into(),
            out.display().to_string(),
        ])
        .chain(extra.iter().map(|s| s.to_string()));
        cmd_eval(&mut lexopt::Parser::from_args(args))
    }

    /// Run into `out` until the attempt of `gcd/plain-cli` seed 1, whose recording is
    /// unreadable, aborts the run, leaving a partial checkpoint. `None` when the
    /// fixture cannot be made unreadable (root) or no clang is present.
    fn interrupted_run(dir: &Path, out: &Path, extra: &[&str]) -> Option<(PathBuf, PathBuf)> {
        use std::os::unix::fs::PermissionsExt;
        let clang = host_clang()?;
        let replay = dir.join("replay-bad");
        fs::create_dir_all(replay.join("gcd/plain-cli")).unwrap();
        let fixture = replay.join("gcd/plain-cli/1.jsonl");
        fs::write(&fixture, b"{}").unwrap();
        fs::set_permissions(&fixture, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&fixture).is_ok() {
            return None; // running as root
        }
        assert!(resume_run(&clang, &replay, out, extra).is_err());
        assert!(!out.join("receipt.json").exists());
        assert!(checkpoint::meta_path(out).is_file());
        assert!(checkpoint::attempts_path(out).is_file());
        Some((clang, fixture))
    }

    /// Every file under `dir` with its bytes and modification time.
    fn snapshot(dir: &Path) -> BTreeMap<PathBuf, (Vec<u8>, std::time::SystemTime)> {
        let mut out = BTreeMap::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    let m = fs::metadata(&p).unwrap().modified().unwrap();
                    out.insert(p.clone(), (fs::read(&p).unwrap(), m));
                }
            }
        }
        out
    }

    fn receipt_run_id(out: &Path) -> String {
        let r = parse_json(&fs::read_to_string(out.join("receipt.json")).unwrap()).unwrap();
        r.get("run_id")
            .and_then(json::JsonValue::as_str)
            .unwrap()
            .to_string()
    }

    /// A partial checkpoint (with a torn last line and a `driver_crash` line) resumes by
    /// running only the missing and crashed attempts, then writes a bundle identical to an
    /// uninterrupted run up to the run id and receipt timestamp, and removes the
    /// checkpoint. A second `--resume` of the finished bundle changes nothing.
    #[test]
    fn resume_runs_only_missing_and_crashed_attempts_and_matches_a_clean_run() {
        let dir = TempDir::new("eval-resume").unwrap();
        let out = dir.path().join("resumed");
        let Some((clang, fixture)) = interrupted_run(dir.path(), &out, &[]) else {
            return;
        };
        let clean = dir.path().join("clean");
        let empty_replay = dir.path().join("replay-empty");
        fs::create_dir_all(&empty_replay).unwrap();
        assert_eq!(resume_run(&clang, &empty_replay, &clean, &[]).unwrap(), 0);
        assert!(!checkpoint::meta_path(&clean).exists());
        assert!(!checkpoint::attempts_path(&clean).exists());

        // The interrupted run checkpointed every attempt before the failing one.
        let ckpt = fs::read_to_string(checkpoint::attempts_path(&out)).unwrap();
        let mut lines: Vec<String> = ckpt.lines().map(str::to_string).collect();
        let k = lines.len();
        assert!(k > 0 && k < 24, "{k} checkpointed attempts");
        // Mark attempt 0 as a driver crash and leave a torn line behind it.
        let mut first = parse_json(&lines[0]).unwrap();
        let json::JsonValue::Object(top) = &mut first else {
            panic!("checkpoint line is not an object");
        };
        let Some(json::JsonValue::Object(rec)) = top.get_mut("record") else {
            panic!("checkpoint line has no record");
        };
        rec.insert("outcome".into(), json::JsonValue::from("driver_crash"));
        lines[0] = first.to_compact_string();
        fs::write(
            checkpoint::attempts_path(&out),
            format!("{}\n{{\"schedule_idx\":{k},\"run_", lines.join("\n")),
        )
        .unwrap();
        // Transcripts show which attempts run again.
        fs::remove_dir_all(out.join("transcripts")).unwrap();
        fs::remove_file(&fixture).unwrap();
        let replay = fixture
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap();

        assert_eq!(resume_run(&clang, replay, &out, &["--resume"]).unwrap(), 0);

        let clean_rows: Vec<json::JsonValue> = fs::read_to_string(clean.join("attempts.jsonl"))
            .unwrap()
            .lines()
            .map(|l| parse_json(l).unwrap())
            .collect();
        assert_eq!(clean_rows.len(), 24);
        let rerun: std::collections::BTreeSet<PathBuf> = clean_rows
            .iter()
            .enumerate()
            .filter(|(i, _)| *i == 0 || *i >= k)
            .map(|(_, r)| {
                out.join(
                    r.get("transcript_path")
                        .and_then(json::JsonValue::as_str)
                        .unwrap(),
                )
            })
            .collect();
        let written: std::collections::BTreeSet<PathBuf> =
            snapshot(&out.join("transcripts")).into_keys().collect();
        assert_eq!(
            written, rerun,
            "only attempt 0 and attempts {k}.. ran again"
        );

        let (clean_id, resumed_id) = (receipt_run_id(&clean), receipt_run_id(&out));
        for file in [
            "attempts.jsonl",
            "attempts.csv",
            "calibration.json",
            "summary.json",
            "scorecard.md",
            "receipt.json",
        ] {
            let norm = |dir: &Path, id: &str| {
                fs::read_to_string(dir.join(file))
                    .unwrap()
                    .replace(id, "RUN")
                    .lines()
                    .filter(|l| {
                        !l.contains("\"timestamp_ms\"") && !l.contains("\"attempts_jsonl_sha256\"")
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            assert_eq!(
                norm(&out, &resumed_id),
                norm(&clean, &clean_id),
                "{file} differs from the uninterrupted run"
            );
        }
        // The receipt's attempts hash covers the run id; with it substituted, the clean
        // run's attempts.jsonl hashes to exactly the resumed receipt's value.
        let resumed_receipt =
            parse_json(&fs::read_to_string(out.join("receipt.json")).unwrap()).unwrap();
        let clean_jsonl = fs::read_to_string(clean.join("attempts.jsonl"))
            .unwrap()
            .replace(&clean_id, &resumed_id);
        assert_eq!(
            resumed_receipt
                .get("attempts_jsonl_sha256")
                .and_then(json::JsonValue::as_str),
            Some(Sha256::digest(clean_jsonl.as_bytes()).to_hex().as_str())
        );
        assert!(!checkpoint::meta_path(&out).exists());
        assert!(!checkpoint::attempts_path(&out).exists());

        let before = snapshot(&out);
        assert_eq!(resume_run(&clang, replay, &out, &["--resume"]).unwrap(), 0);
        assert!(
            before == snapshot(&out),
            "a finished bundle is left untouched"
        );
    }

    /// `--resume` refuses a checkpoint whose fingerprint differs from this invocation and
    /// names the field; a run without `--resume` never overwrites a checkpoint.
    #[test]
    fn resume_rejects_a_checkpoint_of_a_different_run() {
        let dir = TempDir::new("eval-resume-fp").unwrap();
        let out = dir.path().join("out");
        let Some((clang, fixture)) = interrupted_run(dir.path(), &out, &[]) else {
            return;
        };
        let replay = fixture
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let before = snapshot(&out);
        let fails = |extra: &[&str], field: &str| {
            let e = resume_run(&clang, replay, &out, extra)
                .unwrap_err()
                .to_string();
            assert!(e.contains(field), "{extra:?}: {e}");
        };
        fails(&["--resume", "--rng-seed", "7"], "rng_seed: checkpoint has");
        fails(&["--resume", "--model", "other"], "model: checkpoint has");
        fails(
            &["--resume", "--protocol", "v2"],
            "protocol: checkpoint has",
        );
        fails(&["--resume", "--max-turns", "3"], "budget: checkpoint has");
        fails(&[], "pass --resume to continue it");
        assert!(before == snapshot(&out), "a refused resume changes nothing");

        let meta = checkpoint::meta_path(&out);
        let text = fs::read_to_string(&meta).unwrap();
        let mut v = parse_json(&text).unwrap();
        if let json::JsonValue::Object(m) = &mut v {
            m.insert("git_commit".into(), json::JsonValue::from("0000000"));
        }
        fs::write(&meta, v.to_pretty_string()).unwrap();
        fails(&["--resume"], "git_commit: checkpoint has \"0000000\"");
    }

    /// `--resume` of a finished bundle exits 0 only for the invocation that wrote it; a
    /// different fingerprint, a corrupt receipt or a tampered `attempts.jsonl` fails
    /// closed and changes nothing.
    #[test]
    fn resume_of_a_completed_bundle_fails_closed_for_a_different_run() {
        let Some(clang) = host_clang() else {
            return;
        };
        let dir = TempDir::new("eval-resume-done").unwrap();
        let out = dir.path().join("out");
        let replay = dir.path().join("replay-empty");
        fs::create_dir_all(&replay).unwrap();
        assert_eq!(resume_run(&clang, &replay, &out, &[]).unwrap(), 0);
        assert!(checkpoint::bundle_completed(&out));

        let before = snapshot(&out);
        let fails = |extra: &[&str], what: &str| {
            let e = resume_run(&clang, &replay, &out, extra)
                .unwrap_err()
                .to_string();
            assert!(
                e.contains("--resume refused") && e.contains(what),
                "{extra:?}: {e}"
            );
        };
        fails(&["--resume", "--rng-seed", "7"], "rng_seed: receipt has");
        fails(&["--resume", "--model", "other"], "model: receipt has");
        fails(&["--resume", "--seeds", "1"], "seeds: receipt has");
        fails(&["--resume", "--max-turns", "3"], "budget: receipt has");
        assert!(before == snapshot(&out), "a refused resume changes nothing");
        assert_eq!(resume_run(&clang, &replay, &out, &["--resume"]).unwrap(), 0);

        let receipt = out.join("receipt.json");
        let text = fs::read_to_string(&receipt).unwrap();
        fs::write(&receipt, &text[..text.len() / 2]).unwrap();
        fails(&["--resume"], "is not JSON");
        fs::write(
            &receipt,
            text.replace("lyse-bench-receipt-v1", "lyse-bench-receipt-v0"),
        )
        .unwrap();
        fails(&["--resume"], "has schema \"lyse-bench-receipt-v0\"");
        fs::write(&receipt, &text).unwrap();

        let jsonl = out.join("attempts.jsonl");
        let rows = fs::read_to_string(&jsonl).unwrap();
        fs::write(&jsonl, rows.replacen("\"seed\":0", "\"seed\":5", 1)).unwrap();
        fails(&["--resume"], "attempts_jsonl_sha256");
        fs::write(&jsonl, &rows).unwrap();
        assert_eq!(resume_run(&clang, &replay, &out, &["--resume"]).unwrap(), 0);
    }

    #[test]
    fn resume_needs_a_bundle_directory_and_a_scoring_driver() {
        let Some(clang) = host_clang() else {
            return;
        };
        let dir = TempDir::new("eval-resume-args").unwrap();
        let run = |extra: &[&str]| {
            let args = ["--task", "add-xor", "--resume", "--clang"]
                .map(String::from)
                .into_iter()
                .chain([clang.display().to_string()])
                .chain(extra.iter().map(|s| s.to_string()));
            cmd_eval(&mut lexopt::Parser::from_args(args))
                .unwrap_err()
                .to_string()
        };
        assert!(run(&["--driver", "replay"]).contains("--resume requires --out"));
        let out = dir.path().join("out").display().to_string();
        let msg = run(&[
            "--driver",
            "print",
            "--arm",
            "lyse=/bin/true",
            "--out",
            &out,
        ]);
        assert!(msg.contains("--driver print"), "{msg}");
        let legacy = dir.path().join("report.json").display().to_string();
        let msg = run(&["--out", &legacy]);
        assert!(msg.contains("legacy .json report"), "{msg}");
    }

    /// Under `--jobs 3` the checkpoint holds whichever attempts finished before the
    /// failure, not a prefix; the resumed bundle still equals an uninterrupted `--jobs 3`
    /// run up to the run id.
    #[test]
    fn resume_under_jobs_fills_the_gaps_in_schedule_order() {
        let dir = TempDir::new("eval-resume-jobs").unwrap();
        let out = dir.path().join("resumed");
        let Some((clang, fixture)) = interrupted_run(dir.path(), &out, &["--jobs", "3"]) else {
            return;
        };
        let k = fs::read_to_string(checkpoint::attempts_path(&out))
            .unwrap()
            .lines()
            .count();
        assert!(k < 24, "{k} checkpointed attempts");
        fs::remove_file(&fixture).unwrap();
        let replay = fixture
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        assert_eq!(
            resume_run(&clang, replay, &out, &["--jobs", "3", "--resume"]).unwrap(),
            0
        );
        let clean = dir.path().join("clean");
        assert_eq!(
            resume_run(&clang, replay, &clean, &["--jobs", "3"]).unwrap(),
            0
        );
        let (clean_id, resumed_id) = (receipt_run_id(&clean), receipt_run_id(&out));
        for file in ["attempts.jsonl", "summary.json", "scorecard.md"] {
            let read =
                |d: &Path, id: &str| fs::read_to_string(d.join(file)).unwrap().replace(id, "RUN");
            assert_eq!(read(&out, &resumed_id), read(&clean, &clean_id), "{file}");
        }
        assert!(!checkpoint::meta_path(&out).exists());
        // A jobs mismatch is refused like any other fingerprint field.
        let again = dir.path().join("again");
        let Some((_, fixture)) = interrupted_run(dir.path(), &again, &["--jobs", "3"]) else {
            return;
        };
        let replay = fixture
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let e = resume_run(&clang, replay, &again, &["--resume"])
            .unwrap_err()
            .to_string();
        assert!(e.contains("jobs: checkpoint has 3, this run has 1"), "{e}");
    }
}
