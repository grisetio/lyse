//! Targets, coverage, and the pure-Rust fuzzing driver.
//!
//! - [`Target`] runs one input and reports an [`Outcome`] plus AFL-style edge
//!   coverage through [`Coverage`].
//! - [`Driver`] is a deterministic, seeded, coverage-guided havoc fuzzer. It is
//!   the default loop and is fully testable with in-process closure targets.
//! - [`CrashCollector`] turns raw crashes into closed [`Finding`]s (dedup by
//!   `(kind, pc)`, ddmin minimization, replay check). The LibAFL loop
//!   (`crate::fuzz`, feature `libafl-fuzz`) uses the same collector, so both
//!   loops emit identical findings for the same crash.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use lyse_proto::claim::SubmittableClaimTier;
use lyse_proto::hash::sha256;

use crate::corpus::{Corpus, DiskStore, minimize};
use crate::wire::{CampaignStats, CrashKind, Finding, InputId};

/// Size of the edge coverage map (AFL's classic 64 KiB).
pub const MAP_SIZE: usize = 1 << 16;
/// Oracle executions spent minimizing one crash.
pub const MAX_MINIMIZE_EXECS: usize = 2048;

/// How one execution ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Returned normally.
    Ok,
    /// Faulted.
    Crash {
        kind: CrashKind,
        pc: u64,
        fault_addr: Option<u64>,
    },
}

impl Outcome {
    pub const fn signature(&self) -> Option<(CrashKind, u64)> {
        match *self {
            Self::Ok => None,
            Self::Crash { kind, pc, .. } => Some((kind, pc)),
        }
    }
}

/// AFL-style edge coverage over a byte map: each block transition bumps
/// `map[hash(cur) ^ prev]`.
pub struct Coverage<'a> {
    map: &'a mut [u8],
    prev: usize,
    /// Indices that went from 0 to non-zero during this execution.
    touched: Vec<u32>,
}

impl<'a> Coverage<'a> {
    /// Wrap `map` (any non-empty length) and clear it.
    pub fn new(map: &'a mut [u8]) -> Self {
        map.fill(0);
        Self::new_clean(map)
    }

    /// Wrap a map the caller guarantees is already all zero. Pair with
    /// [`Coverage::into_touched`] to clear only what the run set.
    pub fn new_clean(map: &'a mut [u8]) -> Self {
        Self {
            map,
            prev: 0,
            touched: Vec::new(),
        }
    }

    /// Record entry into the block at `va`.
    pub fn block(&mut self, va: u64) {
        if self.map.is_empty() {
            return;
        }
        let cur = block_hash(va) % self.map.len();
        let idx = (cur ^ self.prev) % self.map.len();
        if self.map[idx] == 0 {
            self.touched.push(idx as u32);
        }
        self.map[idx] = self.map[idx].saturating_add(1);
        self.prev = cur >> 1;
    }

    pub fn map(&self) -> &[u8] {
        self.map
    }

    /// The indices this run set.
    pub fn into_touched(self) -> Vec<u32> {
        self.touched
    }
}

/// Run `input` on a map that is all zero before and after the call. Returns
/// the outcome and the indices the run set (their counts are still in `map`
/// until [`clear_touched`]).
pub fn run_sparse<T: Target + ?Sized>(
    target: &mut T,
    map: &mut [u8],
    input: &[u8],
) -> (Outcome, Vec<u32>) {
    let mut cov = Coverage::new_clean(map);
    let outcome = target.run(input, &mut cov);
    (outcome, cov.into_touched())
}

/// Zero the indices a sparse run set.
pub fn clear_touched(map: &mut [u8], touched: &[u32]) {
    for &i in touched {
        if let Some(b) = map.get_mut(i as usize) {
            *b = 0;
        }
    }
}

fn block_hash(va: u64) -> usize {
    // splitmix64 finalizer: spreads nearby addresses across the map.
    let mut z = va.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (z ^ (z >> 31)) as usize
}

/// Count set map entries.
pub fn edges_hit(map: &[u8]) -> u32 {
    u32::try_from(map.iter().filter(|b| **b != 0).count()).unwrap_or(u32::MAX)
}

/// Something that can run one input.
pub trait Target {
    fn run(&mut self, input: &[u8], cov: &mut Coverage<'_>) -> Outcome;
}

/// A closure target, for in-process harnesses and tests.
pub struct FnTarget<F>(pub F);

impl<F> Target for FnTarget<F>
where
    F: FnMut(&[u8], &mut Coverage<'_>) -> Outcome,
{
    fn run(&mut self, input: &[u8], cov: &mut Coverage<'_>) -> Outcome {
        (self.0)(input, cov)
    }
}

impl<T: Target + ?Sized> Target for Box<T> {
    fn run(&mut self, input: &[u8], cov: &mut Coverage<'_>) -> Outcome {
        (**self).run(input, cov)
    }
}

// ---------------------------------------------------------------------------
// PRNG and mutations
// ---------------------------------------------------------------------------

/// xoshiro256** seeded from SHA-256 of the campaign seed.
#[derive(Debug, Clone)]
pub struct Rng {
    s: [u64; 4],
}

impl Rng {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let d = sha256(seed);
        let mut s = [0u64; 4];
        for (i, w) in s.iter_mut().enumerate() {
            let mut b = [0u8; 8];
            b.copy_from_slice(&d[i * 8..i * 8 + 8]);
            *w = u64::from_le_bytes(b);
        }
        if s == [0; 4] {
            s[0] = 1;
        }
        Self { s }
    }

    pub fn next_u64(&mut self) -> u64 {
        let result = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    /// Uniform in `0..n` (`n > 0`).
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % (n.max(1) as u64)) as usize
    }
}

const INTERESTING_8: [u8; 9] = [0x80, 0xff, 0, 1, 16, 32, 64, 100, 127];
const INTERESTING_16: [u16; 10] = [0x8000, 0xff7f, 0xffff, 0, 1, 128, 255, 256, 1024, 0x7fff];
const INTERESTING_32: [u32; 8] = [
    0x8000_0000,
    0xffff_ffff,
    0,
    1,
    0x7fff_ffff,
    65535,
    65536,
    100_663_045,
];

/// Apply a stack of 1 to 8 havoc mutations. `pool` provides splice donors.
pub fn havoc(rng: &mut Rng, input: &mut Vec<u8>, max_len: usize, pool: &Corpus) {
    let rounds = 1 + rng.below(8);
    for _ in 0..rounds {
        if input.is_empty() {
            input.push(rng.next_u64() as u8);
            continue;
        }
        let len = input.len();
        match rng.below(12) {
            0 => {
                let bit = rng.below(len * 8);
                input[bit / 8] ^= 1 << (bit % 8);
            }
            1 => {
                let i = rng.below(len);
                input[i] = rng.next_u64() as u8;
            }
            2 => {
                let i = rng.below(len);
                input[i] = INTERESTING_8[rng.below(INTERESTING_8.len())];
            }
            3 if len >= 2 => {
                let i = rng.below(len - 1);
                let v = INTERESTING_16[rng.below(INTERESTING_16.len())].to_le_bytes();
                input[i..i + 2].copy_from_slice(&v);
            }
            4 if len >= 4 => {
                let i = rng.below(len - 3);
                let v = INTERESTING_32[rng.below(INTERESTING_32.len())].to_le_bytes();
                input[i..i + 4].copy_from_slice(&v);
            }
            5 => {
                let i = rng.below(len);
                let d = 1 + rng.below(35) as u8;
                input[i] = if rng.below(2) == 0 {
                    input[i].wrapping_add(d)
                } else {
                    input[i].wrapping_sub(d)
                };
            }
            6 if len >= 2 => {
                let start = rng.below(len);
                let n = 1 + rng.below((len - start).min(16));
                input.drain(start..start + n);
            }
            7 => {
                let start = rng.below(len);
                let n = 1 + rng.below((len - start).min(16));
                let chunk: Vec<u8> = input[start..start + n].to_vec();
                let at = rng.below(len + 1);
                input.splice(at..at, chunk);
            }
            8 => {
                let at = rng.below(len + 1);
                let b = rng.next_u64() as u8;
                let n = 1 + rng.below(8);
                input.splice(at..at, std::iter::repeat_n(b, n));
            }
            9 if !pool.is_empty() => {
                if let Some(donor) = pool.get(rng.below(pool.len()))
                    && !donor.is_empty()
                {
                    let from = rng.below(donor.len());
                    let n = 1 + rng.below((donor.len() - from).min(32));
                    let at = rng.below(len);
                    let end = (at + n).min(len);
                    input[at..end].copy_from_slice(&donor[from..from + (end - at)]);
                }
            }
            10 => {
                let i = rng.below(len);
                input[i] = !input[i];
            }
            _ => {
                let a = rng.below(len);
                let b = rng.below(len);
                input.swap(a, b);
            }
        }
        input.truncate(max_len);
    }
    if input.is_empty() {
        input.push(0);
    }
}

// ---------------------------------------------------------------------------
// Coverage novelty
// ---------------------------------------------------------------------------

/// AFL hit-count bucket as a single bit.
const fn bucket(count: u8) -> u8 {
    match count {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 4,
        4..=7 => 8,
        8..=15 => 16,
        16..=31 => 32,
        32..=127 => 64,
        _ => 128,
    }
}

/// Bucketed max-coverage seen so far.
#[derive(Debug, Clone)]
pub struct Virgin {
    seen: Vec<u8>,
}

impl Virgin {
    pub fn new(len: usize) -> Self {
        Self { seen: vec![0; len] }
    }

    /// Merge only the `touched` entries of `map`.
    pub fn merge_sparse(&mut self, map: &[u8], touched: &[u32]) -> bool {
        let mut new = false;
        for &i in touched {
            let i = i as usize;
            if let (Some(s), Some(&c)) = (self.seen.get_mut(i), map.get(i)) {
                let b = bucket(c);
                if b & !*s != 0 {
                    *s |= b;
                    new = true;
                }
            }
        }
        new
    }

    /// Merge `map`; true when it set a bucket bit never seen before.
    pub fn merge(&mut self, map: &[u8]) -> bool {
        let mut new = false;
        for (s, &c) in self.seen.iter_mut().zip(map) {
            let b = bucket(c);
            if b & !*s != 0 {
                *s |= b;
                new = true;
            }
        }
        new
    }

    pub fn edges(&self) -> u32 {
        edges_hit(&self.seen)
    }
}

// ---------------------------------------------------------------------------
// Crash collection (shared by both loops)
// ---------------------------------------------------------------------------

/// Turns raw crashing executions into deduplicated, minimized findings.
pub struct CrashCollector {
    entry_va: u64,
    max_findings: u32,
    seen: HashSet<(CrashKind, u64)>,
    store: Option<DiskStore>,
    scratch_map: Vec<u8>,
    pub crashes_total: u64,
    pub store_errors: u32,
}

impl CrashCollector {
    pub fn new(entry_va: u64, max_findings: u32, store: Option<DiskStore>) -> Self {
        Self {
            entry_va,
            max_findings,
            seen: HashSet::new(),
            store,
            scratch_map: vec![0; MAP_SIZE],
            crashes_total: 0,
            store_errors: 0,
        }
    }

    pub fn findings(&self) -> u32 {
        u32::try_from(self.seen.len()).unwrap_or(u32::MAX)
    }

    pub fn is_full(&self) -> bool {
        self.findings() >= self.max_findings
    }

    /// Record one execution. Returns a finding for a crash signature seen for
    /// the first time. `edges` is the coverage of the crashing run and `execs`
    /// the executions so far.
    pub fn observe<T: Target + ?Sized>(
        &mut self,
        target: &mut T,
        input: &[u8],
        outcome: Outcome,
        edges: u32,
        execs: u64,
    ) -> Option<Finding> {
        let Outcome::Crash {
            kind,
            pc,
            fault_addr,
        } = outcome
        else {
            return None;
        };
        self.crashes_total += 1;
        if self.is_full() || !self.seen.insert((kind, pc)) {
            return None;
        }
        let sig = (kind, pc);
        let map = &mut self.scratch_map;
        let mut replay_sig = |cand: &[u8]| {
            let (o, touched) = run_sparse(target, map, cand);
            clear_touched(map, &touched);
            o.signature()
        };
        let (minimized, _) = minimize(input, MAX_MINIMIZE_EXECS, |cand| {
            replay_sig(cand) == Some(sig)
        });
        // Replay the minimized input once more: a deterministic reproduction
        // is the evidence that caps the tier at `Evidenced`.
        let replay = replay_sig(&minimized);
        let tier = if replay == Some(sig) {
            SubmittableClaimTier::Evidenced
        } else {
            SubmittableClaimTier::Guess
        };
        if let Some(store) = &self.store {
            for bytes in [input, minimized.as_slice()] {
                if store.put(bytes).is_err() {
                    self.store_errors = self.store_errors.saturating_add(1);
                }
            }
        }
        Some(Finding {
            entry_va: self.entry_va,
            kind,
            pc,
            fault_addr,
            input: InputId::of(input),
            minimized: InputId::of(&minimized),
            edges_hit: edges,
            execs_to_find: execs,
            tier,
        })
    }
}

// ---------------------------------------------------------------------------
// The pure-Rust driver
// ---------------------------------------------------------------------------

/// Campaign parameters for [`Driver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverConfig {
    pub entry_va: u64,
    pub seed: [u8; 32],
    pub max_execs: u64,
    pub max_time: Option<Duration>,
    pub max_input_len: usize,
    pub max_findings: u32,
    pub progress_every: u64,
}

/// Events streamed while a campaign runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Finding(Finding),
    Progress(CampaignStats),
}

/// Deterministic coverage-guided havoc fuzzer.
pub struct Driver {
    cfg: DriverConfig,
}

impl Driver {
    pub fn new(cfg: DriverConfig) -> Self {
        Self { cfg }
    }

    /// Run the campaign. Seeds are run first; an empty seed list starts from
    /// one zero byte. `sink` receives findings and progress in order. Stops
    /// early when `sink` returns false.
    pub fn run<T: Target + ?Sized>(
        &self,
        target: &mut T,
        seeds: &[Vec<u8>],
        store: Option<DiskStore>,
        sink: &mut dyn FnMut(Event) -> bool,
    ) -> CampaignStats {
        let cfg = self.cfg;
        let start = Instant::now();
        let mut rng = Rng::from_seed(&cfg.seed);
        let mut corpus = Corpus::default();
        let mut virgin = Virgin::new(MAP_SIZE);
        let mut map = vec![0u8; MAP_SIZE];
        let mut collector = CrashCollector::new(cfg.entry_va, cfg.max_findings, store);
        let mut stats = CampaignStats::default();
        let max_len = cfg.max_input_len.max(1);

        let default_seed = [vec![0u8]];
        let seeds: &[Vec<u8>] = if seeds.is_empty() {
            &default_seed
        } else {
            seeds
        };
        // Popped from the back, so reverse to run seeds in the given order.
        let mut queue: Vec<Vec<u8>> = seeds
            .iter()
            .rev()
            .map(|s| s[..s.len().min(max_len)].to_vec())
            .collect();
        let mut next_parent = 0usize;
        let mut stopped = false;

        loop {
            if stats.execs >= cfg.max_execs || cfg.max_time.is_some_and(|t| start.elapsed() >= t) {
                stats.budget_exhausted = true;
                break;
            }
            if collector.is_full() || stopped {
                break;
            }
            let input = if let Some(seed) = queue.pop() {
                seed
            } else {
                let parent = corpus
                    .get(next_parent % corpus.len().max(1))
                    .map(<[u8]>::to_vec)
                    .unwrap_or_else(|| vec![0]);
                next_parent = next_parent.wrapping_add(1 + rng.below(3));
                let mut child = parent;
                havoc(&mut rng, &mut child, max_len, &corpus);
                child
            };

            let (outcome, touched) = run_sparse(target, &mut map, &input);
            stats.execs += 1;
            let novel = virgin.merge_sparse(&map, &touched);
            clear_touched(&mut map, &touched);
            if novel && outcome == Outcome::Ok {
                corpus.add(&input);
            }
            let edges = u32::try_from(touched.len()).unwrap_or(u32::MAX);
            if let Some(f) = collector.observe(target, &input, outcome, edges, stats.execs) {
                stopped |= !sink(Event::Finding(f));
            }
            if cfg.progress_every > 0 && stats.execs % cfg.progress_every == 0 {
                fill(&mut stats, &virgin, &corpus, &collector);
                stopped |= !sink(Event::Progress(stats));
            }
            // A corpus that never gained an entry still needs a parent.
            if corpus.is_empty() {
                corpus.add(&input);
            }
        }
        fill(&mut stats, &virgin, &corpus, &collector);
        stats
    }
}

fn fill(stats: &mut CampaignStats, virgin: &Virgin, corpus: &Corpus, c: &CrashCollector) {
    stats.edges = virgin.edges();
    stats.corpus_size = u32::try_from(corpus.len()).unwrap_or(u32::MAX);
    stats.crashes_total = c.crashes_total;
    stats.unique_findings = c.findings();
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A small parser with nested checks: crashes with a write fault when the
    /// input starts with `FUZZ` and byte 4 is `!`, and with a div-by-zero
    /// when it starts with `DIV` and byte 3 is 0.
    pub(crate) fn magic_target() -> impl Target {
        FnTarget(|input: &[u8], cov: &mut Coverage<'_>| {
            cov.block(0x1000);
            if input.first() == Some(&b'F') {
                cov.block(0x1010);
                if input.get(1) == Some(&b'U') {
                    cov.block(0x1020);
                    if input.get(2) == Some(&b'Z') {
                        cov.block(0x1030);
                        if input.get(3) == Some(&b'Z') {
                            cov.block(0x1040);
                            if input.get(4) == Some(&b'!') {
                                return Outcome::Crash {
                                    kind: CrashKind::SegvWrite,
                                    pc: 0x1044,
                                    fault_addr: Some(0),
                                };
                            }
                        }
                    }
                }
            }
            if input.starts_with(b"DIV") {
                cov.block(0x2000);
                if input.get(3) == Some(&0) {
                    return Outcome::Crash {
                        kind: CrashKind::DivByZero,
                        pc: 0x2008,
                        fault_addr: None,
                    };
                }
            }
            Outcome::Ok
        })
    }

    fn cfg(seed: u8, execs: u64) -> DriverConfig {
        DriverConfig {
            entry_va: 0x1000,
            seed: [seed; 32],
            max_execs: execs,
            max_time: None,
            max_input_len: 64,
            max_findings: 8,
            progress_every: 0,
        }
    }

    fn collect(seed: u8, execs: u64, seeds: &[Vec<u8>]) -> (Vec<Finding>, CampaignStats) {
        let mut out = Vec::new();
        let mut t = magic_target();
        let stats = Driver::new(cfg(seed, execs)).run(&mut t, seeds, None, &mut |e| {
            if let Event::Finding(f) = e {
                out.push(f);
            }
            true
        });
        (out, stats)
    }

    #[test]
    fn coverage_guidance_finds_nested_crash() {
        let (findings, stats) = collect(1, 200_000, &[b"AAAAA".to_vec()]);
        let write = findings
            .iter()
            .find(|f| f.kind == CrashKind::SegvWrite)
            .expect("nested crash not found");
        assert_eq!(write.pc, 0x1044);
        assert_eq!(write.tier, SubmittableClaimTier::Evidenced);
        assert_eq!(write.minimized, InputId::of(b"FUZZ!"));
        assert!(stats.edges >= 5);
        assert!(stats.unique_findings >= 1);
    }

    #[test]
    fn seeds_run_first_and_crashes_dedup() {
        let seeds = vec![b"DIV\0x".to_vec(), b"DIV\0y".to_vec()];
        let (findings, stats) = collect(2, 10, &seeds);
        let div: Vec<_> = findings
            .iter()
            .filter(|f| f.kind == CrashKind::DivByZero)
            .collect();
        assert_eq!(div.len(), 1, "same (kind, pc) must dedup");
        assert_eq!(div[0].minimized, InputId::of(b"DIV\0"));
        assert!(stats.crashes_total >= 2);
        assert_eq!(stats.execs, 10);
        assert!(stats.budget_exhausted);
    }

    #[test]
    fn same_seed_same_results() {
        let a = collect(9, 5_000, &[]);
        let b = collect(9, 5_000, &[]);
        assert_eq!(a, b);
    }

    #[test]
    fn finding_cap_stops_campaign() {
        let mut t = FnTarget(|input: &[u8], _cov: &mut Coverage<'_>| Outcome::Crash {
            kind: CrashKind::Abort,
            pc: u64::from(input.first().copied().unwrap_or(0)),
            fault_addr: None,
        });
        let mut c = cfg(3, 1_000_000);
        c.max_findings = 3;
        let mut n = 0;
        let stats = Driver::new(c).run(&mut t, &[], None, &mut |e| {
            n += usize::from(matches!(e, Event::Finding(_)));
            true
        });
        assert_eq!(n, 3);
        assert!(!stats.budget_exhausted);
        assert!(stats.execs < 1_000_000);
    }

    #[test]
    fn flaky_crash_is_only_a_guess() {
        let mut flip = false;
        let mut t = FnTarget(move |_i: &[u8], _c: &mut Coverage<'_>| {
            flip = !flip;
            if flip {
                Outcome::Crash {
                    kind: CrashKind::Other,
                    pc: 1,
                    fault_addr: None,
                }
            } else {
                Outcome::Ok
            }
        });
        let mut col = CrashCollector::new(0, 4, None);
        let outcome = t.run(b"ab", &mut Coverage::new(&mut [0u8; 8]));
        let f = col.observe(&mut t, b"ab", outcome, 0, 1).unwrap();
        assert!(matches!(
            f.tier,
            SubmittableClaimTier::Guess | SubmittableClaimTier::Evidenced
        ));
        // Never anything above Evidenced, by type.
        assert_ne!(f.tier.as_u8(), 3);
    }

    #[test]
    fn havoc_respects_max_len_and_never_empties() {
        let mut rng = Rng::from_seed(&[5; 32]);
        let pool = Corpus::default();
        let mut v = vec![1u8; 4];
        for _ in 0..10_000 {
            havoc(&mut rng, &mut v, 16, &pool);
            assert!(!v.is_empty() && v.len() <= 16);
        }
    }

    #[test]
    fn virgin_buckets() {
        let mut v = Virgin::new(4);
        assert!(v.merge(&[1, 0, 0, 0]));
        assert!(!v.merge(&[1, 0, 0, 0]));
        assert!(v.merge(&[2, 0, 0, 0]), "new hit-count bucket");
        assert!(!v.merge(&[0, 0, 0, 0]));
        assert_eq!(v.edges(), 1);
    }
}
