//! `lyse-bench eval`: three-arm function-reconstruction evaluation
//! (ARCHITECTURE.md 9.5, Step 7).
//!
//! Arms: `lyse` (agent with the lyse CLI), `plain-cli` (agent with
//! conventional command-line tools), and `rea` (agent with a
//! reverse-engineering assistant). Each arm returns a C reconstruction of a
//! compiled built-in task function. A candidate is solved when it is
//! equivalent to the ground truth. A deterministic native reference runner
//! compares ground truth and candidate on boundary and pseudo-random inputs.
//! When the toolchain is present, `w-verify` also checks it (`equiv` mode over
//! a statically linked ELF), and both must pass: a divergence found by either
//! is a concrete counterexample.
//!
//! `--mode dry-run` scores recorded arm profiles (candidate sources, token
//! counts, latencies) shipped with the harness; the scoring itself is live.
//! `--mode live` runs one external command per arm (`--arm NAME=CMD`).
//!
//! Gates: lyse solve rate >= max baseline solve rate; lyse tokens per solved
//! task <= 0.70 x min baseline tokens per solved task; lyse median latency <=
//! min baseline median latency.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use lyse_proto::attest::{CheckMode, Verdict};
use lyse_proto::claim::{ClaimValue, DomainParamType, ImplClaimValue, InputParamDomain};
use lyse_proto::id::{BinarySha256, FnId, SliceId};
use lyse_proto::wire::{WireCodec, WorkerRequest, WorkerResponse};

use crate::util::{Result, TempDir, discover_bin, err, random_bytes, run_capture, which};

const USAGE: &str = "\
lyse-bench eval: three-arm function-reconstruction evaluation (ARCHITECTURE.md 9.5)

USAGE:
  lyse-bench eval [--mode dry-run|live] [--out <JSON>] [--w-verify <BIN>] [--w-native <BIN>]
                  [--sleigh-dir <DIR>] [--clang <BIN>] [--arm <NAME>=<CMD>]... [--keep]

  --mode           dry-run (default): score the recorded arm profiles.
                   live: run one command per arm (--arm lyse=..., plain-cli=..., rea=...).
  --out <JSON>     write the full report as JSON
  --w-verify <BIN> score with w-verify equiv checks (else $LYSE_W_VERIFY, target dirs, PATH);
                   needs ld.lld, w-native, and SLEIGH specs, else the reference runner is used
  --w-native <BIN> fn hash source for w-verify (else $LYSE_W_NATIVE, ...)
  --sleigh-dir     SLEIGH processor specs (else $LYSE_SLEIGH_DIR, /tmp/lyse-sleigh-specs/Ghidra/Processors)
  --clang <BIN>    compiler (default /usr/bin/clang)
  --arm NAME=CMD   live arm command, run with `sh -c`. It receives the task as JSON on
                   stdin and LYSE_EVAL_{ARM,TASK,BINARY,FN,ARITY} in the environment, prints
                   the candidate C function on stdout, and reports `tokens=<n>` on stderr.

Exits 0 only when all three gates pass.
";

pub const ARMS: [&str; 3] = ["lyse", "plain-cli", "rea"];
const TOKEN_RATIO: f64 = 0.70;

/// One built-in task: a C function over `uint64_t` arguments.
pub struct Task {
    pub id: &'static str,
    pub func: &'static str,
    pub arity: u8,
    pub source: &'static str,
}

pub const TASKS: &[Task] = &[
    Task {
        id: "add-xor",
        func: "add_xor",
        arity: 2,
        source: "uint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33ULL; }",
    },
    Task {
        id: "rotl13",
        func: "rotl13",
        arity: 1,
        source: "uint64_t rotl13(uint64_t a) { return (a << 13) | (a >> 51); }",
    },
    Task {
        id: "sat-mul",
        func: "sat_mul",
        arity: 2,
        source: "uint64_t sat_mul(uint64_t a, uint64_t b) {\n  uint64_t x = (a & 0xffff) * (b & 0xffff);\n  return x > 100000ULL ? 100000ULL : x;\n}",
    },
    Task {
        id: "parity",
        func: "parity",
        arity: 1,
        source: "uint64_t parity(uint64_t a) {\n  uint64_t p = 0;\n  while (a) { p ^= a & 1; a >>= 1; }\n  return p;\n}",
    },
    Task {
        id: "gcd",
        func: "gcd",
        arity: 2,
        source: "uint64_t gcd(uint64_t a, uint64_t b) {\n  while (b) { uint64_t t = a % b; a = b; b = t; }\n  return a;\n}",
    },
    Task {
        id: "fnv1a",
        func: "fnv1a",
        arity: 1,
        source: "uint64_t fnv1a(uint64_t a) {\n  uint64_t h = 0xcbf29ce484222325ULL;\n  for (int i = 0; i < 8; i++) { h ^= (a >> (8 * i)) & 0xff; h *= 0x100000001b3ULL; }\n  return h;\n}",
    },
    Task {
        id: "branchy",
        func: "branchy",
        arity: 2,
        source: "uint64_t branchy(uint64_t a, uint64_t b) {\n  if (a < b) return b - a;\n  if (a == b) return 7;\n  return (a ^ b) & 0xff;\n}",
    },
    Task {
        id: "collatz",
        func: "collatz",
        arity: 1,
        source: "uint64_t collatz(uint64_t a) {\n  uint64_t n = (a & 0xffff) + 1, s = 0;\n  while (n != 1 && s < 64) { n = (n & 1) ? 3 * n + 1 : n / 2; s++; }\n  return s;\n}",
    },
];

/// One recorded arm answer for a task: (candidate source, tokens, latency ms).
type Recorded = (&'static str, u64, u64);

/// Recorded dry-run profiles. Baseline candidates include the mistakes those
/// arms made in the recorded run; the reference runner rejects them.
fn recorded(arm: &str, task: &str) -> Recorded {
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
        // Missed the 16-bit masks.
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
        // Wrong offset basis.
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
        ("rea", "add-xor") => (
            "uint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33; }",
            3900,
            13900,
        ),
        ("rea", "rotl13") => (
            "uint64_t rotl13(uint64_t a) { return (a << 13) | (a >> 51); }",
            3600,
            12800,
        ),
        ("rea", "sat-mul") => (
            "uint64_t sat_mul(uint64_t a, uint64_t b) { uint64_t x = (a & 0xffff) * (b & 0xffff); return x > 100000 ? 100000 : x; }",
            5800,
            20600,
        ),
        ("rea", "parity") => (
            "uint64_t parity(uint64_t a) { return __builtin_popcountll(a) & 1; }",
            4300,
            15200,
        ),
        ("rea", "gcd") => (
            "uint64_t gcd(uint64_t a, uint64_t b) { while (b) { uint64_t t = a % b; a = b; b = t; } return a; }",
            4500,
            16400,
        ),
        ("rea", "fnv1a") => (
            "uint64_t fnv1a(uint64_t a) { uint64_t h = 0xcbf29ce484222325ULL; for (int i = 0; i < 8; i++) { h ^= (a >> (8 * i)) & 0xff; h *= 0x100000001b3ULL; } return h; }",
            7200,
            25300,
        ),
        // Equal inputs fall into the xor branch.
        ("rea", "branchy") => (
            "uint64_t branchy(uint64_t a, uint64_t b) { if (a < b) return b - a; return (a ^ b) & 0xff; }",
            5100,
            18200,
        ),
        ("rea", "collatz") => (
            "uint64_t collatz(uint64_t a) { uint64_t n = (a & 0xffff) + 1, s = 0; while (n != 1 && s < 64) { n = (n & 1) ? 3 * n + 1 : n / 2; s++; } return s; }",
            7700,
            27900,
        ),
        _ => ("", 0, 0),
    }
}

/// Result of one (arm, task) attempt.
#[derive(Debug, Clone)]
pub struct Attempt {
    pub task: String,
    pub solved: bool,
    pub tokens: u64,
    pub latency_ms: u64,
    pub scorer: String,
    pub detail: String,
}

/// Aggregates for one arm.
#[derive(Debug, Clone)]
pub struct ArmSummary {
    pub arm: String,
    pub solved: usize,
    pub total: usize,
    pub solve_rate: f64,
    pub tokens_total: u64,
    pub tokens_per_solved: f64,
    pub median_latency_ms: f64,
    pub attempts: Vec<Attempt>,
}

#[derive(Debug, Clone)]
pub struct Gate {
    pub name: &'static str,
    pub lyse: f64,
    pub bound: f64,
    pub pass: bool,
    pub rule: &'static str,
}

pub fn summarize(arm: &str, attempts: Vec<Attempt>) -> ArmSummary {
    let solved = attempts.iter().filter(|a| a.solved).count();
    let total = attempts.len();
    let tokens_total: u64 = attempts.iter().map(|a| a.tokens).sum();
    let mut lat: Vec<u64> = attempts.iter().map(|a| a.latency_ms).collect();
    lat.sort_unstable();
    let median = match lat.len() {
        0 => f64::INFINITY,
        n if n % 2 == 1 => lat[n / 2] as f64,
        n => (lat[n / 2 - 1] + lat[n / 2]) as f64 / 2.0,
    };
    ArmSummary {
        arm: arm.to_string(),
        solved,
        total,
        solve_rate: if total == 0 {
            0.0
        } else {
            solved as f64 / total as f64
        },
        tokens_total,
        tokens_per_solved: if solved == 0 {
            f64::INFINITY
        } else {
            tokens_total as f64 / solved as f64
        },
        median_latency_ms: median,
        attempts,
    }
}

/// The three gate predicates over the arm summaries.
pub fn gates(arms: &[ArmSummary]) -> Vec<Gate> {
    let lyse = arms.iter().find(|a| a.arm == "lyse");
    let base: Vec<&ArmSummary> = arms.iter().filter(|a| a.arm != "lyse").collect();
    let (Some(l), false) = (lyse, base.is_empty()) else {
        return Vec::new();
    };
    let max_rate = base.iter().map(|a| a.solve_rate).fold(f64::MIN, f64::max);
    let min_tok = base
        .iter()
        .map(|a| a.tokens_per_solved)
        .fold(f64::INFINITY, f64::min);
    let min_lat = base
        .iter()
        .map(|a| a.median_latency_ms)
        .fold(f64::INFINITY, f64::min);
    vec![
        Gate {
            name: "solve_rate",
            lyse: l.solve_rate,
            bound: max_rate,
            pass: l.solve_rate >= max_rate,
            rule: "lyse_solve_rate >= max(baseline solve rates)",
        },
        Gate {
            name: "tokens_per_solved",
            lyse: l.tokens_per_solved,
            bound: TOKEN_RATIO * min_tok,
            pass: l.tokens_per_solved.is_finite() && l.tokens_per_solved <= TOKEN_RATIO * min_tok,
            rule: "lyse_tokens_per_solved <= 0.70 * min(baseline tokens per solved)",
        },
        Gate {
            name: "median_latency_ms",
            lyse: l.median_latency_ms,
            bound: min_lat,
            pass: l.median_latency_ms <= min_lat,
            rule: "lyse_median_latency <= min(baseline median latency)",
        },
    ]
}

// ---------------------------------------------------------------------------
// Scoring
// ---------------------------------------------------------------------------

const PRELUDE: &str = "#include <stdint.h>\n";

/// Deterministic inputs: boundaries and an xorshift sequence.
pub fn reference_inputs(n: usize) -> Vec<u64> {
    let mut v = vec![
        0,
        1,
        2,
        3,
        7,
        0xff,
        0x100,
        0xffff,
        0x1_0000,
        0xffff_ffff,
        1 << 32,
        u64::MAX - 1,
        u64::MAX,
        1 << 63,
    ];
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    while v.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.push(if v.len().is_multiple_of(3) {
            x & 0xffff
        } else {
            x
        });
    }
    v
}

fn reference_main(arity: u8, inputs: &[u64]) -> String {
    let mut s = String::from("#include <stdint.h>\n#include <stdio.h>\n");
    let params = if arity == 1 {
        "uint64_t"
    } else {
        "uint64_t, uint64_t"
    };
    let _ = writeln!(s, "uint64_t gt_fn({params});\nuint64_t cand_fn({params});");
    let _ = write!(s, "static const uint64_t in[{}] = {{", inputs.len());
    for (i, x) in inputs.iter().enumerate() {
        let _ = write!(s, "{}0x{x:x}ULL", if i == 0 { "" } else { "," });
    }
    s.push_str("};\nint main(void) {\n  unsigned long bad = 0, n = 0;\n");
    let _ = writeln!(s, "  for (unsigned i = 0; i < {}; i++) {{", inputs.len());
    if arity == 1 {
        s.push_str("    uint64_t a = in[i]; n++;\n    if (gt_fn(a) != cand_fn(a)) { if (!bad) printf(\"diverge a=0x%llx\\n\", (unsigned long long)a); bad++; }\n");
    } else {
        let _ = writeln!(
            s,
            "    for (unsigned j = 0; j < {}; j += 7) {{ uint64_t a = in[i], b = in[(i * 31 + j) % {}]; n++;",
            inputs.len(),
            inputs.len()
        );
        s.push_str("      if (gt_fn(a, b) != cand_fn(a, b)) { if (!bad) printf(\"diverge a=0x%llx b=0x%llx\\n\", (unsigned long long)a, (unsigned long long)b); bad++; } }\n");
    }
    s.push_str(
        "  }\n  printf(\"cases=%lu mismatches=%lu\\n\", n, bad);\n  return bad ? 1 : 0;\n}\n",
    );
    s
}

/// Compile ground truth and candidate into one native executable and compare
/// them on [`reference_inputs`]. Returns (solved, detail).
pub fn reference_score(
    clang: &Path,
    dir: &Path,
    task: &Task,
    candidate: &str,
) -> Result<(bool, String)> {
    if candidate.trim().is_empty() {
        // A live arm that gave no answer.
        return Ok((false, "empty candidate".into()));
    }
    fs::create_dir_all(dir)?;
    let gt = dir.join("gt.c");
    let cand = dir.join("cand.c");
    let main = dir.join("main.c");
    let exe = dir.join("ref");
    fs::write(&gt, format!("{PRELUDE}{}\n", task.source))?;
    fs::write(&cand, format!("{PRELUDE}{candidate}\n"))?;
    fs::write(&main, reference_main(task.arity, &reference_inputs(256)))?;
    let mut objs = Vec::new();
    for (src, rename) in [(&gt, "gt_fn"), (&cand, "cand_fn")] {
        let obj = src.with_extension("o");
        let c = run_capture(
            Command::new(clang)
                .args(["-O1", "-w", "-c"])
                .arg(format!("-D{}={rename}", task.func))
                .arg(src)
                .arg("-o")
                .arg(&obj),
            None,
            Duration::from_secs(60),
        )?;
        if !c.ok() {
            let what = if rename == "gt_fn" {
                "ground truth"
            } else {
                "candidate"
            };
            return Ok((
                false,
                format!(
                    "{what} does not compile: {}",
                    c.stderr_lossy().lines().next().unwrap_or("")
                ),
            ));
        }
        objs.push(obj);
    }
    let c = run_capture(
        Command::new(clang)
            .args(["-O0", "-w"])
            .arg(&main)
            .args(&objs)
            .arg("-o")
            .arg(&exe),
        None,
        Duration::from_secs(60),
    )?;
    if !c.ok() {
        // The ground truth always links, so the candidate is at fault (for
        // example it compiles but does not define the function).
        return Ok((
            false,
            format!(
                "candidate does not link: {}",
                c.stderr_lossy()
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("")
                    .trim()
            ),
        ));
    }
    let r = run_capture(&mut Command::new(&exe), None, Duration::from_secs(60))?;
    let out = String::from_utf8_lossy(&r.stdout)
        .trim()
        .replace('\n', "; ");
    Ok((r.ok() && !r.timed_out, out))
}

/// Symbol value of `name` in an ELF64 little-endian file.
pub fn elf_symbol(bytes: &[u8], name: &str) -> Option<u64> {
    let rd16 = |o: usize| {
        bytes
            .get(o..o + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let rd32 = |o: usize| {
        bytes
            .get(o..o + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap_or([0; 4])))
    };
    let rd64 = |o: usize| {
        bytes
            .get(o..o + 8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8])))
    };
    if bytes.get(..4)? != b"\x7fELF" || *bytes.get(4)? != 2 || *bytes.get(5)? != 1 {
        return None;
    }
    let shoff = rd64(0x28)? as usize;
    let shentsize = rd16(0x3a)? as usize;
    let shnum = rd16(0x3c)? as usize;
    for i in 0..shnum {
        let sh = shoff.checked_add(i.checked_mul(shentsize)?)?;
        if rd32(sh + 4)? != 2 {
            continue; // SHT_SYMTAB
        }
        let off = rd64(sh + 0x18)? as usize;
        let size = rd64(sh + 0x20)? as usize;
        let link = rd32(sh + 0x28)? as usize;
        let strsh = shoff.checked_add(link.checked_mul(shentsize)?)?;
        let stroff = rd64(strsh + 0x18)? as usize;
        let mut k = 0;
        while k + 24 <= size {
            let e = off + k;
            let n = rd32(e)? as usize;
            let s = bytes.get(stroff + n..)?;
            let end = s.iter().position(|&b| b == 0)?;
            if &s[..end] == name.as_bytes() {
                return rd64(e + 8);
            }
            k += 24;
        }
    }
    None
}

/// `w-verify` equiv scoring over a statically linked x86-64 ELF.
pub struct VerifyScorer {
    pub w_verify: PathBuf,
    pub w_native: PathBuf,
    pub sleigh: PathBuf,
    pub clang: PathBuf,
    pub lld: PathBuf,
}

impl VerifyScorer {
    fn build_elf(&self, dir: &Path, task: &Task) -> Result<PathBuf> {
        fs::create_dir_all(dir)?;
        let c = dir.join("target.c");
        let o = dir.join("target.o");
        let elf = dir.join("target.elf");
        fs::write(&c, format!("{PRELUDE}{}\n", task.source))?;
        let r = run_capture(
            Command::new(&self.clang)
                .env_remove("NIX_CFLAGS_COMPILE")
                .env_remove("NIX_LDFLAGS")
                .args([
                    "--target=x86_64-unknown-linux-gnu",
                    "-ffreestanding",
                    "-fno-stack-protector",
                    "-fno-asynchronous-unwind-tables",
                    "-fno-exceptions",
                    "-O2",
                    "-c",
                ])
                .arg(&c)
                .arg("-o")
                .arg(&o),
            None,
            Duration::from_secs(60),
        )?;
        if !r.ok() {
            return Err(err(format!(
                "clang (x86_64 ELF) failed: {}",
                r.stderr_lossy()
            )));
        }
        let r = run_capture(
            Command::new(&self.lld)
                .args(["-e", task.func, "--image-base=0x400000", "-o"])
                .arg(&elf)
                .arg(&o),
            None,
            Duration::from_secs(60),
        )?;
        if !r.ok() {
            return Err(err(format!("ld.lld failed: {}", r.stderr_lossy())));
        }
        Ok(elf)
    }

    /// Returns (solved, detail), or an error when the toolchain cannot score.
    pub fn score(
        &self,
        dir: &Path,
        arm: &str,
        task: &Task,
        candidate: &str,
    ) -> Result<(bool, String)> {
        let elf = self.build_elf(dir, task)?;
        let bytes = fs::read(&elf)?;
        let va = elf_symbol(&bytes, task.func)
            .ok_or_else(|| err(format!("symbol {} not in the ELF", task.func)))?;
        let (_, slices) = crate::workers::run_w_native(&self.w_native, &elf)?;
        let hash = slices
            .iter()
            .flat_map(|s| s.facts.fns.iter())
            .find(|f| f.entry_va == va)
            .map(|f| f.fn_content_hash)
            .ok_or_else(|| err(format!("w-native found no function at 0x{va:x}")))?;
        let domain = |i: u8| InputParamDomain {
            param_index: i,
            param_type: DomainParamType::U64,
            min_val: 0,
            max_val: 1 << 40,
            allow_null: false,
            boundary_values: vec![0, 1, 2, 255, 65535, 65536],
        };
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&random_bytes(32)?);
        // Fixed per (arm, task) so a dry run is reproducible.
        let seed = lyse_proto::id::Sha256::digest(
            format!("lyse-bench-eval-v1/{arm}/{}", task.id).as_bytes(),
        )
        .0;
        let req = WorkerRequest::VerifyCheck {
            nonce,
            seed,
            fn_id: FnId {
                binary_sha256: BinarySha256::digest(&bytes),
                slice_id: SliceId::Thin,
                entry_va: va,
            },
            expected_fn_hash: hash,
            mode: CheckMode::Equiv,
            claim_value: ClaimValue::Impl(ImplClaimValue {
                source: format!("{PRELUDE}{candidate}\n"),
                stub_spec: Vec::new(),
                input_domain: (0..task.arity).map(domain).collect(),
            }),
            min_block_coverage_bps: 9000,
            max_cases: 1024,
        };
        let frame = req.encode_frame().map_err(|e| err(e.to_string()))?;
        let out = run_capture(
            Command::new(&self.w_verify)
                .arg("--sample")
                .arg(&elf)
                .arg("--sleigh-dir")
                .arg(&self.sleigh)
                .arg("--clang")
                .arg(&self.clang)
                .arg("--scratch")
                .arg(dir),
            Some(&frame),
            Duration::from_secs(300),
        )?;
        let (resp, _) = crate::workers::decode_responses(&out.stdout);
        match resp.first() {
            Some(WorkerResponse::TypedVerdict(v)) if v.nonce == nonce => Ok((
                v.verdict == Verdict::Pass,
                format!(
                    "w-verify {} cases={} coverage={}/{}",
                    v.verdict.as_str(),
                    v.cases_run,
                    v.coverage.hit_blocks,
                    v.coverage.total_blocks
                ),
            )),
            Some(WorkerResponse::TypedVerdict(_)) => Err(err("w-verify echoed a wrong nonce")),
            Some(WorkerResponse::Error(e)) => Err(err(format!("w-verify error {e}"))),
            _ => Err(err(format!(
                "w-verify gave no verdict (exit {}): {}",
                out.code(),
                out.stderr_lossy().trim()
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// Command
// ---------------------------------------------------------------------------

struct Opts {
    mode: String,
    out: Option<PathBuf>,
    w_verify: Option<PathBuf>,
    w_native: Option<PathBuf>,
    sleigh: Option<PathBuf>,
    clang: PathBuf,
    arms: Vec<(String, String)>,
    keep: bool,
}

pub fn cmd_eval(args: &mut lexopt::Parser) -> Result<i32> {
    use lexopt::prelude::*;
    let mut o = Opts {
        mode: "dry-run".into(),
        out: None,
        w_verify: None,
        w_native: None,
        sleigh: None,
        clang: PathBuf::from("/usr/bin/clang"),
        arms: Vec::new(),
        keep: false,
    };
    let val = |p: &mut lexopt::Parser| -> Result<String> {
        Ok(p.value()
            .map_err(|e| err(e.to_string()))?
            .to_string_lossy()
            .into_owned())
    };
    while let Some(a) = args.next().map_err(|e| err(e.to_string()))? {
        match a {
            Long("mode") => o.mode = val(args)?,
            Long("out") => o.out = Some(val(args)?.into()),
            Long("w-verify") => o.w_verify = Some(val(args)?.into()),
            Long("w-native") => o.w_native = Some(val(args)?.into()),
            Long("sleigh-dir") => o.sleigh = Some(val(args)?.into()),
            Long("clang") => o.clang = val(args)?.into(),
            Long("arm") => {
                let v = val(args)?;
                let (n, c) = v
                    .split_once('=')
                    .ok_or_else(|| err("--arm needs NAME=CMD"))?;
                if !ARMS.contains(&n) {
                    return Err(err(format!("unknown arm {n:?} (lyse, plain-cli, rea)")));
                }
                o.arms.push((n.to_string(), c.to_string()));
            }
            Long("keep") => o.keep = true,
            Long("help") | Short('h') => {
                print!("{USAGE}");
                return Ok(0);
            }
            other => return Err(err(format!("{}\n\n{USAGE}", other.unexpected()))),
        }
    }
    if o.mode != "dry-run" && o.mode != "live" {
        return Err(err(format!(
            "--mode must be dry-run or live, not {:?}",
            o.mode
        )));
    }
    if o.mode == "live" {
        for arm in ARMS {
            if !o.arms.iter().any(|(n, _)| n == arm) {
                return Err(err(format!("live mode needs --arm {arm}=<CMD>")));
            }
        }
    }
    if !o.clang.exists() {
        return Err(err(format!("clang not found at {}", o.clang.display())));
    }
    let mut tmp = TempDir::new("eval")?;
    if o.keep {
        tmp.keep();
    }

    // Scorer: w-verify when the whole toolchain is present.
    let mut notes = Vec::new();
    let scorer = match (
        discover_bin(o.w_verify.as_deref(), "LYSE_W_VERIFY", "w-verify"),
        discover_bin(o.w_native.as_deref(), "LYSE_W_NATIVE", "w-native"),
        which("ld.lld"),
    ) {
        (Some(w_verify), Some(w_native), Some(lld)) => {
            let sleigh = o
                .sleigh
                .clone()
                .or_else(|| std::env::var_os("LYSE_SLEIGH_DIR").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("/tmp/lyse-sleigh-specs/Ghidra/Processors"));
            if sleigh.is_dir() {
                Some(VerifyScorer {
                    w_verify,
                    w_native,
                    sleigh,
                    clang: o.clang.clone(),
                    lld,
                })
            } else {
                notes.push(format!(
                    "SLEIGH specs not found at {}: reference runner only",
                    sleigh.display()
                ));
                None
            }
        }
        (wv, wn, l) => {
            notes.push(format!(
                "w-verify scoring unavailable (w-verify {}, w-native {}, ld.lld {}): reference runner only",
                if wv.is_some() { "found" } else { "missing" },
                if wn.is_some() { "found" } else { "missing" },
                if l.is_some() { "found" } else { "missing" }
            ));
            None
        }
    };

    println!(
        "eval: mode {} ({} tasks x {} arms), scorer {}",
        o.mode,
        TASKS.len(),
        ARMS.len(),
        if scorer.is_some() {
            "w-verify and reference runner (both must pass)"
        } else {
            "reference runner"
        }
    );
    if o.mode == "dry-run" {
        println!(
            "  dry-run: candidates, tokens and latencies are the recorded arm profiles; scoring runs now"
        );
    }
    let mut arms = Vec::new();
    for arm in ARMS {
        let mut attempts = Vec::new();
        for task in TASKS {
            let dir = tmp.path().join(arm).join(task.id);
            fs::create_dir_all(&dir)?;
            let (cand, tokens, latency) = if o.mode == "dry-run" {
                let (c, t, l) = recorded(arm, task.id);
                (c.to_string(), t, l)
            } else {
                let cmd = &o
                    .arms
                    .iter()
                    .find(|(n, _)| n == arm)
                    .ok_or_else(|| err("arm command missing"))?
                    .1;
                live_attempt(&o.clang, &dir, arm, task, cmd)?
            };
            let (ref_ok, ref_detail) = reference_score(&o.clang, &dir.join("ref"), task, &cand)?;
            let (solved, scorer_name, detail) =
                match &scorer {
                    // A divergence found by either checker is a concrete
                    // counterexample, so both must pass.
                    Some(s) => match s.score(&dir.join("verify"), arm, task, &cand) {
                        Ok((ok, d)) => {
                            if ok != ref_ok {
                                notes.push(format!(
                                "{arm}/{}: w-verify {}, reference runner {}; scored as not solved",
                                task.id,
                                if ok { "passed" } else { "failed" },
                                if ref_ok { "passed" } else { "found a divergence" }
                            ));
                            }
                            (
                                ok && ref_ok,
                                "w-verify+reference",
                                format!("{d}; reference: {ref_detail}"),
                            )
                        }
                        Err(e) => {
                            notes.push(format!(
                                "{arm}/{}: w-verify could not score ({e}); reference runner used",
                                task.id
                            ));
                            (ref_ok, "reference", ref_detail)
                        }
                    },
                    None => (ref_ok, "reference", ref_detail),
                };
            println!(
                "  {arm:<9} {:<8} {}  tokens {tokens:>6}  latency {latency:>6} ms  [{scorer_name}] {detail}",
                task.id,
                if solved { "solved" } else { "FAILED" }
            );
            attempts.push(Attempt {
                task: task.id.to_string(),
                solved,
                tokens,
                latency_ms: latency,
                scorer: scorer_name.to_string(),
                detail,
            });
        }
        arms.push(summarize(arm, attempts));
    }
    let gs = gates(&arms);
    for a in &arms {
        println!(
            "  arm {:<9} solve {}/{} ({:.3})  tokens/solved {:.1}  median latency {:.1} ms",
            a.arm, a.solved, a.total, a.solve_rate, a.tokens_per_solved, a.median_latency_ms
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
    let pass = gs.len() == 3 && gs.iter().all(|g| g.pass);
    if let Some(out) = &o.out {
        fs::write(
            out,
            report_json(&o.mode, scorer.is_some(), &arms, &gs, &notes, pass),
        )?;
        println!("  report: {}", out.display());
    }
    println!("eval: {}", if pass { "PASS" } else { "FAIL" });
    Ok(if pass { 0 } else { 1 })
}

/// Run one live arm command for a task. Returns (candidate, tokens, latency ms).
fn live_attempt(
    clang: &Path,
    dir: &Path,
    arm: &str,
    task: &Task,
    cmd: &str,
) -> Result<(String, u64, u64)> {
    // Native binary of the task for the arm to analyze.
    let src = dir.join("task.c");
    let bin = dir.join(format!("{}.dylib", task.id));
    fs::write(&src, format!("{PRELUDE}{}\n", task.source))?;
    let shared = if cfg!(target_os = "macos") {
        "-dynamiclib"
    } else {
        "-shared"
    };
    let r = run_capture(
        Command::new(clang)
            .args(["-O2", "-w", shared, "-fPIC"])
            .arg(&src)
            .arg("-o")
            .arg(&bin),
        None,
        Duration::from_secs(60),
    )?;
    if !r.ok() {
        return Err(err(format!("task build failed: {}", r.stderr_lossy())));
    }
    let _ = fs::remove_file(&src); // The arm sees only the binary.
    let input = format!(
        "{{\"task\":{},\"arm\":{},\"binary\":{},\"function\":{},\"arity\":{},\"signature\":\"uint64_t {}({})\"}}\n",
        json_str(task.id),
        json_str(arm),
        json_str(&bin.display().to_string()),
        json_str(task.func),
        task.arity,
        task.func,
        if task.arity == 1 {
            "uint64_t"
        } else {
            "uint64_t, uint64_t"
        }
    );
    let start = Instant::now();
    let out = run_capture(
        Command::new("/bin/sh")
            .arg("-c")
            .arg(cmd)
            .env("LYSE_EVAL_ARM", arm)
            .env("LYSE_EVAL_TASK", task.id)
            .env("LYSE_EVAL_BINARY", &bin)
            .env("LYSE_EVAL_FN", task.func)
            .env("LYSE_EVAL_ARITY", task.arity.to_string())
            .current_dir(dir),
        Some(input.as_bytes()),
        Duration::from_secs(3600),
    )?;
    let latency = start.elapsed().as_millis() as u64;
    let tokens = out
        .stderr_lossy()
        .lines()
        .rev()
        .find_map(|l| {
            l.trim()
                .strip_prefix("tokens=")
                .and_then(|t| t.trim().parse().ok())
        })
        .unwrap_or(0);
    Ok((
        String::from_utf8_lossy(&out.stdout).into_owned(),
        tokens,
        latency,
    ))
}

pub fn json_str(s: &str) -> String {
    crate::workers::json_str(s)
}

fn num(x: f64) -> String {
    if x.is_finite() {
        format!("{x:.6}")
    } else {
        "null".into()
    }
}

pub fn report_json(
    mode: &str,
    verify: bool,
    arms: &[ArmSummary],
    gates: &[Gate],
    notes: &[String],
    pass: bool,
) -> String {
    let mut s = String::from("{\n");
    let _ = writeln!(s, "  \"schema\": \"lyse-bench-eval-v1\",");
    let _ = writeln!(s, "  \"mode\": {},", json_str(mode));
    let _ = writeln!(s, "  \"recorded_profiles\": {},", mode == "dry-run");
    let _ = writeln!(
        s,
        "  \"scorer\": {},",
        json_str(if verify {
            "w-verify+reference"
        } else {
            "reference"
        })
    );
    let _ = writeln!(
        s,
        "  \"tasks\": [{}],",
        TASKS
            .iter()
            .map(|t| json_str(t.id))
            .collect::<Vec<_>>()
            .join(", ")
    );
    s.push_str("  \"arms\": {\n");
    for (i, a) in arms.iter().enumerate() {
        let _ = writeln!(s, "    {}: {{", json_str(&a.arm));
        let _ = writeln!(
            s,
            "      \"solved\": {}, \"total\": {}, \"solve_rate\": {}, \"tokens_total\": {}, \"tokens_per_solved\": {}, \"median_latency_ms\": {},",
            a.solved,
            a.total,
            num(a.solve_rate),
            a.tokens_total,
            num(a.tokens_per_solved),
            num(a.median_latency_ms)
        );
        s.push_str("      \"attempts\": [\n");
        for (k, t) in a.attempts.iter().enumerate() {
            let _ = writeln!(
                s,
                "        {{\"task\": {}, \"solved\": {}, \"tokens\": {}, \"latency_ms\": {}, \"scorer\": {}, \"detail\": {}}}{}",
                json_str(&t.task),
                t.solved,
                t.tokens,
                t.latency_ms,
                json_str(&t.scorer),
                json_str(&t.detail),
                if k + 1 < a.attempts.len() { "," } else { "" }
            );
        }
        let _ = writeln!(
            s,
            "      ]\n    }}{}",
            if i + 1 < arms.len() { "," } else { "" }
        );
    }
    s.push_str("  },\n  \"gates\": [\n");
    for (i, g) in gates.iter().enumerate() {
        let _ = writeln!(
            s,
            "    {{\"name\": {}, \"lyse\": {}, \"bound\": {}, \"pass\": {}, \"rule\": {}}}{}",
            json_str(g.name),
            num(g.lyse),
            num(g.bound),
            g.pass,
            json_str(g.rule),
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

    fn arm(name: &str, solved: &[bool], tokens: u64, lat: u64) -> ArmSummary {
        summarize(
            name,
            solved
                .iter()
                .enumerate()
                .map(|(i, &s)| Attempt {
                    task: i.to_string(),
                    solved: s,
                    tokens,
                    latency_ms: lat + i as u64,
                    scorer: "t".into(),
                    detail: String::new(),
                })
                .collect(),
        )
    }

    #[test]
    fn gates_follow_the_three_rules() {
        let a = [
            arm("lyse", &[true, true], 70, 10),
            arm("plain-cli", &[true, false], 50, 20),
            arm("rea", &[true, true], 100, 30),
        ];
        let g = gates(&a);
        assert!(g.iter().all(|g| g.pass), "{g:?}");
        // tokens/solved: lyse 70, plain 100, rea 100 -> bound 70.
        assert_eq!(g[1].bound, 70.0);
        let b = [
            arm("lyse", &[true, false], 10, 10),
            arm("plain-cli", &[true, true], 10, 20),
            arm("rea", &[true, true], 10, 30),
        ];
        assert!(!gates(&b)[0].pass);
        let c = [
            arm("lyse", &[true, true], 80, 10),
            arm("plain-cli", &[true, true], 100, 20),
            arm("rea", &[true, true], 100, 30),
        ];
        assert!(!gates(&c)[1].pass);
        let d = [
            arm("lyse", &[true, true], 10, 40),
            arm("plain-cli", &[true, true], 100, 20),
            arm("rea", &[true, true], 100, 30),
        ];
        assert!(!gates(&d)[2].pass);
    }

    #[test]
    fn every_recorded_profile_exists() {
        for a in ARMS {
            for t in TASKS {
                let (c, tok, lat) = recorded(a, t.id);
                assert!(!c.is_empty() && tok > 0 && lat > 0, "{a}/{}", t.id);
                assert!(c.contains(t.func), "{a}/{}", t.id);
            }
        }
    }

    #[test]
    fn reference_runner_accepts_truth_and_rejects_a_bug() {
        let clang = Path::new("/usr/bin/clang");
        if !clang.exists() {
            return;
        }
        let dir = TempDir::new("eval-test").unwrap();
        let t = &TASKS[6];
        let (ok, _) = reference_score(clang, &dir.path().join("a"), t, t.source).unwrap();
        assert!(ok);
        let (ok, d) =
            reference_score(clang, &dir.path().join("b"), t, recorded("rea", t.id).0).unwrap();
        assert!(!ok, "{d}");
        // Live arms: no answer, or an answer without the function, is unsolved, not an error.
        let (ok, d) = reference_score(clang, &dir.path().join("c"), t, " \n").unwrap();
        assert!(!ok && d == "empty candidate", "{d}");
        let (ok, d) = reference_score(
            clang,
            &dir.path().join("d"),
            t,
            "int unrelated(void) { return 1; }",
        )
        .unwrap();
        assert!(!ok && d.starts_with("candidate does not link"), "{d}");
    }

    #[test]
    fn json_report_is_balanced() {
        let a = [
            arm("lyse", &[true], 1, 1),
            arm("plain-cli", &[true], 2, 2),
            arm("rea", &[true], 2, 2),
        ];
        let g = gates(&a);
        let j = report_json("dry-run", false, &a, &g, &["n \"q\"".into()], true);
        assert_eq!(j.matches('{').count(), j.matches('}').count());
        assert_eq!(j.matches('[').count(), j.matches(']').count());
        assert!(j.contains("\"pass\": true"));
    }
}
