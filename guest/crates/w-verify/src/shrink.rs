//! Deterministic counterexample minimizer for `equiv` failures (§7.3, INV-ATT-5).
//!
//! When the differential harness finds a diverging input, [`shrink_counterexample`]
//! greedily replaces each parameter with a strictly simpler in-domain value and keeps
//! the replacement only when the target and the candidate still diverge with the same
//! [`ObservableKind`]. A noisy fuzz vector such as `0x7f3a91c8ab04d5e1` thus reduces to
//! its root cause (`0x80000000` for a sign-extension bug, `100` for an `x >= 100`
//! threshold bug).
//!
//! The pass is bounded by [`MAX_SHRINK_PROBES`] executions and [`MAX_SHRINK_WALL`]
//! wall time. A probe reports only whether the pair diverged, on which observable
//! class, and at which target PC, so this module never sees a target output, register
//! or memory byte. Its result is a concrete input the harness generated itself.

use std::cmp::Ordering;
use std::io;
use std::time::{Duration, Instant};

use lyse_proto::attest::ObservableKind;
use lyse_proto::claim::{DomainParamType, InputParamDomain};

use crate::harness::{buf_len_bounds, int_domain_bounds, int_in_domain, u64_wide_bounds};
use crate::ipc::{CaseInput, ConcreteParam};

/// Most probe executions one shrinking pass may spend.
pub const MAX_SHRINK_PROBES: usize = 64;

/// Most wall time one shrinking pass may spend.
pub const MAX_SHRINK_WALL: Duration = Duration::from_millis(150);

/// Probe and wall-time limits of one shrinking pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShrinkBudget {
    pub max_probes: usize,
    pub max_wall: Duration,
}

impl Default for ShrinkBudget {
    fn default() -> Self {
        Self {
            max_probes: MAX_SHRINK_PROBES,
            max_wall: MAX_SHRINK_WALL,
        }
    }
}

/// The simplest diverging input found and the target PC of its divergence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shrunk {
    pub input: CaseInput,
    pub target_pc: u64,
    /// Probe executions spent (never counted in `cases_run`).
    pub probes: usize,
}

/// How simple a concrete parameter value is; smaller is simpler.
///
/// Integers order by magnitude (two's-complement magnitude for signed types), then
/// non-negative before negative. Buffers order by length, then by the number of
/// non-zero bytes, with `NULL` right after the empty buffer, then by content.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Simplicity<'a> {
    Int {
        magnitude: u64,
        negative: bool,
    },
    Buf {
        len: usize,
        nonzero: usize,
        null: bool,
        bytes: &'a [u8],
    },
}

/// Whether `dom` is a signed integer type, so its ABI bit patterns are sign-extended.
fn is_signed(dom: &InputParamDomain) -> bool {
    matches!(
        dom.param_type,
        DomainParamType::I8 | DomainParamType::I16 | DomainParamType::I32 | DomainParamType::I64
    )
}

fn is_buffer(dom: &InputParamDomain) -> bool {
    matches!(
        dom.param_type,
        DomainParamType::PtrConstBuf | DomainParamType::PtrMutBuf
    )
}

/// `(negative, magnitude)` of the ABI bit pattern `v` of an integer parameter.
fn split_sign(dom: &InputParamDomain, v: u64) -> (bool, u64) {
    if is_signed(dom) {
        let s = v as i64;
        (s < 0, s.unsigned_abs())
    } else {
        (false, v)
    }
}

/// ABI bit pattern of the integer with sign `negative` and magnitude `m` (`m <= 2^63`
/// when negative).
fn join_sign(negative: bool, m: u64) -> u64 {
    if negative {
        (m as i64).wrapping_neg() as u64
    } else {
        m
    }
}

/// Simplicity of `p` as a value of parameter `dom`.
pub fn simplicity<'a>(dom: &InputParamDomain, p: &'a ConcreteParam) -> Simplicity<'a> {
    match p {
        ConcreteParam::Int(v) => {
            let (negative, magnitude) = split_sign(dom, *v);
            Simplicity::Int {
                magnitude,
                negative,
            }
        }
        ConcreteParam::Buf(None) => Simplicity::Buf {
            len: 0,
            nonzero: 0,
            null: true,
            bytes: &[],
        },
        ConcreteParam::Buf(Some(b)) => Simplicity::Buf {
            len: b.len(),
            nonzero: b.iter().filter(|&&x| x != 0).count(),
            null: false,
            bytes: b,
        },
    }
}

/// Whether `p` is a legal value of parameter `dom` (type, `[min, max]`, buffer length,
/// `allow_null`).
pub fn param_in_domain(dom: &InputParamDomain, p: &ConcreteParam) -> bool {
    match (p, is_buffer(dom)) {
        (ConcreteParam::Int(v), false) => int_in_domain(dom, *v),
        (ConcreteParam::Buf(None), true) => dom.allow_null,
        (ConcreteParam::Buf(Some(b)), true) => {
            let (min_len, max_len) = buf_len_bounds(dom);
            (min_len..=max_len).contains(&b.len())
        }
        _ => false,
    }
}

/// Magnitude of the in-domain integer closest to zero on the side `negative`.
fn anchor_magnitude(dom: &InputParamDomain, negative: bool) -> u64 {
    if let Some((lo, _)) = u64_wide_bounds(dom) {
        return lo;
    }
    let (lo, hi) = int_domain_bounds(dom);
    if lo <= 0 && hi >= 0 {
        0
    } else if negative {
        hi.unsigned_abs()
    } else {
        lo.unsigned_abs()
    }
}

enum Attempt {
    Accepted,
    Rejected,
    Exhausted,
}

struct Shrinker<'d, F> {
    domain: &'d [InputParamDomain],
    observable: ObservableKind,
    best: CaseInput,
    target_pc: u64,
    /// Every probed input; all of them were rejected (accepted ones become `best`, and
    /// nothing at least as complex as `best` is ever probed again).
    tried: Vec<CaseInput>,
    probes: usize,
    max_probes: usize,
    deadline: Instant,
    probe: F,
}

impl<F> Shrinker<'_, F>
where
    F: FnMut(&CaseInput) -> io::Result<Option<(ObservableKind, u64)>>,
{
    /// Replace parameter `i` with `cand` if that is in-domain, strictly simpler, and
    /// still diverges on the same observable class.
    fn attempt(&mut self, i: usize, cand: ConcreteParam) -> io::Result<Attempt> {
        let dom = &self.domain[i];
        if !param_in_domain(dom, &cand)
            || simplicity(dom, &cand).cmp(&simplicity(dom, &self.best.params[i])) != Ordering::Less
        {
            return Ok(Attempt::Rejected);
        }
        let mut input = self.best.clone();
        input.params[i] = cand;
        if self.tried.contains(&input) {
            return Ok(Attempt::Rejected);
        }
        if self.probes >= self.max_probes || Instant::now() >= self.deadline {
            return Ok(Attempt::Exhausted);
        }
        self.probes += 1;
        match (self.probe)(&input)? {
            Some((obs, pc)) if obs == self.observable => {
                self.best = input;
                self.target_pc = pc;
                Ok(Attempt::Accepted)
            }
            _ => {
                self.tried.push(input);
                Ok(Attempt::Rejected)
            }
        }
    }

    /// Try `cands` in order; stop at the first accepted one.
    fn first_accepted(&mut self, i: usize, cands: Vec<ConcreteParam>) -> io::Result<Attempt> {
        for cand in cands {
            match self.attempt(i, cand)? {
                Attempt::Rejected => {}
                done => return Ok(done),
            }
        }
        Ok(Attempt::Rejected)
    }

    /// One simplification step of parameter `i`.
    fn step(&mut self, i: usize) -> io::Result<Attempt> {
        let dom = &self.domain[i];
        match self.best.params[i].clone() {
            ConcreteParam::Int(v) => {
                let cands = int_candidates(dom, v);
                match self.first_accepted(i, cands)? {
                    Attempt::Rejected => self.bisect_int(i, v),
                    done => Ok(done),
                }
            }
            ConcreteParam::Buf(Some(b)) => {
                let cands = buf_candidates(dom, &b);
                self.first_accepted(i, cands)
            }
            ConcreteParam::Buf(None) => Ok(Attempt::Rejected),
        }
    }

    /// Binary search for the smallest diverging magnitude between the in-domain value
    /// closest to zero and `v`, on `v`'s side of zero. Finds `100` for `x >= 100`.
    fn bisect_int(&mut self, i: usize, v: u64) -> io::Result<Attempt> {
        let dom = &self.domain[i];
        let (negative, mut hi) = split_sign(dom, v);
        let mut lo = anchor_magnitude(dom, negative);
        let start = hi;
        if lo >= hi {
            return Ok(Attempt::Rejected);
        }
        // If `hi - 1` does not diverge, `hi` is already a boundary point (exactly
        // where bisection would end for a monotone threshold): skip the search, which
        // would spend ~log2(hi) probes, e.g. 31 for a bit-31 bug at `0x80000000`.
        if hi - lo > 1 {
            match self.attempt(i, ConcreteParam::Int(join_sign(negative, hi - 1)))? {
                Attempt::Accepted => hi -= 1,
                Attempt::Rejected => return Ok(Attempt::Rejected),
                Attempt::Exhausted => return Ok(Attempt::Exhausted),
            }
        }
        // Invariant: magnitude `hi` diverges (it is `best`), magnitude `lo` was not
        // accepted (the anchor is always the first candidate tried).
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            match self.attempt(i, ConcreteParam::Int(join_sign(negative, mid)))? {
                Attempt::Accepted => hi = mid,
                Attempt::Rejected => lo = mid,
                Attempt::Exhausted => return Ok(Attempt::Exhausted),
            }
        }
        Ok(if hi < start {
            Attempt::Accepted
        } else {
            Attempt::Rejected
        })
    }
}

/// Integer candidates for value `v`, most aggressive first: the anchor, `0`, `1`, `-1`,
/// low-byte/half/word masks, isolated set bits (highest first, so bit 31 of a sign
/// bug is tried at once), the top bit cleared, each byte cleared, and `v >> 1`.
/// Masks and bit moves apply to the magnitude and keep the sign; for signed values
/// they also apply to the raw bit pattern. Out-of-domain or not-simpler candidates
/// are dropped by [`Shrinker::attempt`] before any probe.
fn int_candidates(dom: &InputParamDomain, v: u64) -> Vec<ConcreteParam> {
    let (negative, m) = split_sign(dom, v);
    let mut out = vec![join_sign(negative, anchor_magnitude(dom, negative)), 0, 1];
    if is_signed(dom) {
        out.push(u64::MAX);
    }
    let mut bit_moves = |x: u64, signed_view: bool| {
        let back = |y: u64| {
            if signed_view {
                join_sign(negative, y)
            } else {
                y
            }
        };
        for mask in [0xff, 0xffff, 0xffff_ffff] {
            out.push(back(x & mask));
        }
        for bit in (0..64).rev().filter(|b| x & (1u64 << b) != 0) {
            out.push(back(1u64 << bit));
        }
        if x != 0 {
            out.push(back(x & !(1u64 << (63 - x.leading_zeros()))));
        }
        for byte in (0..8).rev().filter(|k| (x >> (8 * k)) & 0xff != 0) {
            out.push(back(x & !(0xffu64 << (8 * byte))));
        }
        out.push(back(x >> 1));
    };
    bit_moves(m, true);
    if negative {
        bit_moves(v, false);
    }
    let mut uniq: Vec<u64> = Vec::with_capacity(out.len());
    for c in out {
        if c != v && !uniq.contains(&c) {
            uniq.push(c);
        }
    }
    uniq.into_iter().map(ConcreteParam::Int).collect()
}

/// Buffer candidates for `b`, most aggressive first: all zero, the minimum length,
/// the first and last half, one byte shorter at either end, the second and first
/// half zeroed, then each non-zero byte zeroed.
fn buf_candidates(dom: &InputParamDomain, b: &[u8]) -> Vec<ConcreteParam> {
    let (min_len, _) = buf_len_bounds(dom);
    let len = b.len();
    let half = len / 2;
    let mut out: Vec<Vec<u8>> = vec![vec![0; len]];
    if min_len < len {
        out.push(b[..min_len].to_vec());
    }
    if half >= min_len && half < len {
        out.push(b[..half].to_vec());
        out.push(b[len - half..].to_vec());
    }
    if len > min_len {
        out.push(b[..len - 1].to_vec());
        out.push(b[1..].to_vec());
    }
    let mut zero_tail = b.to_vec();
    zero_tail[half..].fill(0);
    out.push(zero_tail);
    let mut zero_head = b.to_vec();
    zero_head[..half].fill(0);
    out.push(zero_head);
    for (k, &x) in b.iter().enumerate() {
        if x != 0 {
            let mut c = b.to_vec();
            c[k] = 0;
            out.push(c);
        }
    }
    let mut seen: Vec<&Vec<u8>> = Vec::new();
    let mut uniq = Vec::new();
    for c in &out {
        if c.as_slice() != b && !seen.contains(&c) {
            seen.push(c);
            uniq.push(ConcreteParam::Buf(Some(c.clone())));
        }
    }
    uniq
}

/// Minimize the diverging `input` (which diverged on `observable` at `target_pc`).
///
/// `domain` is sorted by `param_index`, matching `input.params`. `probe` runs one
/// input on both emulators and returns `Some((observable, target_pc))` on divergence
/// and `None` on a match or an inconclusive run. A candidate is kept only when it is
/// in-domain, strictly simpler, and diverges with the same `observable`. Every
/// parameter is simplified to a fixed point, then the pass repeats until nothing
/// changes or the budget runs out.
pub fn shrink_counterexample<F>(
    domain: &[InputParamDomain],
    input: CaseInput,
    observable: ObservableKind,
    target_pc: u64,
    budget: ShrinkBudget,
    probe: F,
) -> io::Result<Shrunk>
where
    F: FnMut(&CaseInput) -> io::Result<Option<(ObservableKind, u64)>>,
{
    let mut s = Shrinker {
        domain,
        observable,
        best: input,
        target_pc,
        tried: Vec::new(),
        probes: 0,
        max_probes: budget.max_probes,
        deadline: Instant::now() + budget.max_wall,
        probe,
    };
    if s.best.params.len() == domain.len() {
        'outer: loop {
            let mut progressed = false;
            for i in 0..domain.len() {
                loop {
                    match s.step(i)? {
                        Attempt::Accepted => progressed = true,
                        Attempt::Rejected => break,
                        Attempt::Exhausted => break 'outer,
                    }
                }
            }
            if !progressed {
                break;
            }
        }
    }
    Ok(Shrunk {
        input: s.best,
        target_pc: s.target_pc,
        probes: s.probes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dom(ty: DomainParamType, min: i64, max: i64) -> InputParamDomain {
        InputParamDomain {
            param_index: 0,
            param_type: ty,
            min_val: min,
            max_val: max,
            allow_null: false,
            boundary_values: Vec::new(),
        }
    }

    fn one(v: u64) -> CaseInput {
        CaseInput {
            params: vec![ConcreteParam::Int(v)],
        }
    }

    /// Shrink `start` under `diverges` (a predicate on the inputs), asserting that every
    /// probed input stays inside `domain`.
    fn run(
        domain: &[InputParamDomain],
        start: CaseInput,
        diverges: impl Fn(&CaseInput) -> Option<ObservableKind>,
    ) -> Shrunk {
        let obs = diverges(&start).expect("start input must diverge");
        shrink_counterexample(domain, start, obs, 0x1000, ShrinkBudget::default(), |c| {
            for (d, p) in domain.iter().zip(&c.params) {
                assert!(param_in_domain(d, p), "probe left the domain: {p:?}");
            }
            Ok(diverges(c).map(|o| (o, 0x2000)))
        })
        .unwrap()
    }

    fn int0(c: &CaseInput) -> u64 {
        match c.params[0] {
            ConcreteParam::Int(v) => v,
            ConcreteParam::Buf(_) => panic!("expected an int"),
        }
    }

    #[test]
    fn sign_extension_bug_shrinks_to_bit_31() {
        let domain = [dom(DomainParamType::U64, 0, i64::MAX)];
        let r = run(&domain, one(0x7f3a_91c8_ab04_d5e1), |c| {
            (int0(c) & 0x8000_0000 != 0).then_some(ObservableKind::ReturnValue)
        });
        assert_eq!(int0(&r.input), 0x8000_0000);
        assert_eq!(r.target_pc, 0x2000);
        // 0, 1, three masks, bit 31, then `>> 1` and `0x7fffffff` around the result.
        assert!(r.probes <= 10, "{} probes", r.probes);
    }

    #[test]
    fn off_by_one_threshold_shrinks_to_the_threshold() {
        let domain = [dom(DomainParamType::U32, 0, u32::MAX as i64)];
        for start in [0x3c91, 0xdead_beef, 101, 100_000] {
            let r = run(&domain, one(start), |c| {
                (int0(c) >= 100).then_some(ObservableKind::ReturnValue)
            });
            assert_eq!(int0(&r.input), 100, "from {start:#x}");
        }
    }

    #[test]
    fn signed_values_shrink_toward_zero_on_their_own_side() {
        let domain = [dom(DomainParamType::I32, i32::MIN as i64, i32::MAX as i64)];
        let neg = |c: &CaseInput| ((int0(c) as i64) < -40).then_some(ObservableKind::ReturnValue);
        let r = run(&domain, one((-123_456_789i64) as u64), neg);
        assert_eq!(int0(&r.input) as i64, -41);
        let any_neg = |c: &CaseInput| ((int0(c) as i64) < 0).then_some(ObservableKind::Fault);
        let r = run(&domain, one((-123_456_789i64) as u64), any_neg);
        assert_eq!(int0(&r.input) as i64, -1);
    }

    #[test]
    fn domain_bounds_are_never_left() {
        // `0`, `1` and every mask are outside `[1000, 5000]`, and the negative domain
        // excludes zero: the probe closure in `run` asserts every probe is in-domain.
        let domain = [dom(DomainParamType::U64, 1000, 5000)];
        let r = run(&domain, one(4321), |c| {
            (int0(c) >= 1500).then_some(ObservableKind::ReturnValue)
        });
        assert_eq!(int0(&r.input), 1500);
        let domain = [dom(DomainParamType::I16, -3000, -7)];
        let r = run(&domain, one((-2999i64) as u64), |c| {
            ((int0(c) as i64) <= -100).then_some(ObservableKind::ReturnValue)
        });
        assert_eq!(int0(&r.input) as i64, -100);

        let bdom = InputParamDomain {
            allow_null: false,
            ..dom(DomainParamType::PtrConstBuf, 3, 16)
        };
        let start = CaseInput {
            params: vec![ConcreteParam::Buf(Some(vec![0x5a; 16]))],
        };
        let r = run(&[bdom], start, |_| Some(ObservableKind::OutBuffer));
        assert_eq!(r.input.params[0], ConcreteParam::Buf(Some(vec![0; 3])));
    }

    #[test]
    fn a_different_observable_is_never_accepted() {
        let domain = [dom(DomainParamType::U32, 0, u32::MAX as i64)];
        // Small inputs fault instead of returning a different value.
        let r = run(&domain, one(0xdead_beef), |c| match int0(c) {
            0..=0xffff => Some(ObservableKind::Fault),
            _ => Some(ObservableKind::ReturnValue),
        });
        assert_eq!(int0(&r.input), 0x1_0000);
    }

    #[test]
    fn buffers_shrink_to_the_byte_that_matters() {
        let bdom = dom(DomainParamType::PtrConstBuf, 0, 64);
        let mut bytes: Vec<u8> = (0..48u8).map(|k| k.wrapping_mul(37) | 1).collect();
        bytes[5] = 0xff;
        let start = CaseInput {
            params: vec![ConcreteParam::Buf(Some(bytes))],
        };
        let r = run(&[bdom], start, |c| match &c.params[0] {
            ConcreteParam::Buf(Some(b)) if b.get(5) == Some(&0xff) => {
                Some(ObservableKind::OutBuffer)
            }
            _ => None,
        });
        assert_eq!(
            r.input.params[0],
            ConcreteParam::Buf(Some(vec![0, 0, 0, 0, 0, 0xff]))
        );
    }

    #[test]
    fn budget_caps_probes_and_never_returns_a_non_diverging_input() {
        let domain = [
            dom(DomainParamType::U64, 0, i64::MAX),
            dom(DomainParamType::U64, 0, i64::MAX),
        ];
        let start = CaseInput {
            params: vec![
                ConcreteParam::Int(0x7f3a_91c8_ab04_d5e1),
                ConcreteParam::Int(0x1234_5678_9abc_def0),
            ],
        };
        // Diverges whenever the sum's low 20 bits are above a threshold: an irregular
        // predicate that keeps bisection busy.
        let pred = |c: &CaseInput| {
            let (ConcreteParam::Int(a), ConcreteParam::Int(b)) = (&c.params[0], &c.params[1])
            else {
                return None;
            };
            (a.wrapping_add(*b) & 0xf_ffff > 0x7_0000).then_some(ObservableKind::ReturnValue)
        };
        let budget = ShrinkBudget {
            max_probes: 10,
            max_wall: MAX_SHRINK_WALL,
        };
        let mut probes = 0;
        let r = shrink_counterexample(
            &domain,
            start.clone(),
            ObservableKind::ReturnValue,
            1,
            budget,
            |c| {
                probes += 1;
                Ok(pred(c).map(|o| (o, 2)))
            },
        )
        .unwrap();
        assert_eq!(probes, 10);
        assert_eq!(r.probes, 10);
        assert!(pred(&r.input).is_some());

        // A zero wall budget probes nothing and returns the input unchanged.
        let r = shrink_counterexample(
            &domain,
            start.clone(),
            ObservableKind::ReturnValue,
            1,
            ShrinkBudget {
                max_probes: 64,
                max_wall: Duration::ZERO,
            },
            |_| -> io::Result<_> { panic!("no probe allowed") },
        )
        .unwrap();
        assert_eq!((r.input, r.target_pc, r.probes), (start, 1, 0));
    }

    #[test]
    fn simplicity_orders_values_for_diagnosis() {
        let u = dom(DomainParamType::U32, 0, u32::MAX as i64);
        let i = dom(DomainParamType::I32, i32::MIN as i64, i32::MAX as i64);
        let s = |d: &InputParamDomain, v: u64| match simplicity(d, &ConcreteParam::Int(v)) {
            Simplicity::Int {
                magnitude,
                negative,
            } => (magnitude, negative),
            Simplicity::Buf { .. } => unreachable!(),
        };
        assert!(s(&u, 0) < s(&u, 1) && s(&u, 0x7fff_ffff) < s(&u, 0x8000_0000));
        assert!(s(&i, 1) < s(&i, u64::MAX) && s(&i, u64::MAX) < s(&i, 2));
        let b = dom(DomainParamType::PtrConstBuf, 0, 8);
        let empty = ConcreteParam::Buf(Some(Vec::new()));
        let null = ConcreteParam::Buf(None);
        let zero = ConcreteParam::Buf(Some(vec![0]));
        assert!(simplicity(&b, &empty) < simplicity(&b, &null));
        assert!(simplicity(&b, &null) < simplicity(&b, &zero));
    }
}
