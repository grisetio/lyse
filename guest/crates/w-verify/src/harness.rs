#![deny(unsafe_op_in_unsafe_fn)]

//! Seeded differential harness process (`--role harness`, INV-2B-5, §7.3, INV-ATT-5).
//!
//! This is the ONLY process in Zone 2B that holds the HMAC-derived 256-bit `proptest`
//! seed. It sends strictly concrete `CaseInput` bytes to `target-emu` (FDs 3/4) and
//! `candidate-emu` (FDs 5/6), collects `CaseTrace` observables from each, compares all
//! five observable classes, aggregates target basic-block coverage, and emits stingy
//! `FailFeedback` on divergence.

use std::collections::{BTreeSet, VecDeque};
use std::fs::File;
use std::io::{self, BufReader, BufWriter};
use std::os::fd::FromRawFd;

use lyse_proto::attest::{
    BlockCoverage, EquivMetrics, EquivPolicy, FailFeedback, InconclusiveReason, ObservableKind,
    Verdict, validate_equiv_verdict,
};
use lyse_proto::claim::{DomainParamType, InputParamDomain};
use proptest::prelude::*;
use proptest::strategy::{BoxedStrategy, Union, ValueTree};
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, TestRng, TestRunner};

use crate::abi::encode_diverging_input;
use crate::emu::apply_strict_rust_jail;
use crate::ipc::{
    CaseExecStatus, CaseInput, CaseTrace, ConcreteParam, HarnessInit, HarnessResult,
    read_ipc_frame, write_ipc_frame,
};
use crate::shrink::{ShrinkBudget, shrink_counterexample, simplicity};

/// Fixed child file descriptors inherited from the coordinator via `dup2`.
pub const FD_TARGET_TX: i32 = 3;
pub const FD_TARGET_RX: i32 = 4;
pub const FD_CAND_TX: i32 = 5;
pub const FD_CAND_RX: i32 = 6;

/// Maximum Cartesian product size for emitting every combination of per-argument
/// boundary values directly. When the full product exceeds this limit, `harness`
/// falls back to a deterministic 2-way pairwise covering array plus sweeps so every
/// pair of boundary values across every pair of arguments is still tested.
const FULL_CARTESIAN_BOUNDARY_LIMIT: usize = 512;

/// Classic integer width and sign boundaries filtered to each integer argument's
/// clamped `[min, max]` domain (`-1` and `-2` are `u64::MAX` and `u64::MAX - 1` for a
/// full-range `uint64_t`).
const CLASSIC_INT_BOUNDARIES: &[i64] = &[
    i64::MIN,
    -2,
    -1,
    0,
    1,
    2,
    4,
    8,
    16,
    32,
    64,
    0x7f,
    0x80,
    0xff,
    0x100,
    0x7fff,
    0x8000,
    0xffff,
    0x1_0000,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    i64::MAX,
];

/// Lengths of the `[0, 1, 2, ...]` buffers added to each buffer argument's boundary
/// values, filtered to its declared length domain.
const SIMPLE_BUF_LENS: &[usize] = &[0, 1, 2, 4, 8];

/// Prevent same-UID processes (e.g. a compromised candidate emulator) from
/// reading `/proc/<harness>/mem` before the 256-bit seed is loaded into memory.
fn disable_process_dumpable() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // Safety: `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` takes only integer
        // arguments and sets the calling process non-dumpable on Linux.
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Entry point for `--role harness`.
pub fn run_harness_role(no_jail_for_test: bool) -> io::Result<()> {
    // Mark the harness non-dumpable BEFORE sealing or reading `HarnessInit`
    // (which carries the 256-bit verification seed).
    disable_process_dumpable()?;

    // Seal harness with `strict-rust` immediately before processing untrusted data.
    apply_strict_rust_jail(no_jail_for_test).map_err(io::Error::other)?;

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut in_reader = BufReader::new(stdin.lock());
    let mut out_writer = BufWriter::new(stdout.lock());

    let Some(init_bytes) = read_ipc_frame(&mut in_reader)? else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "missing HarnessInit",
        ));
    };
    let init = HarnessInit::decode(&init_bytes)?;

    // Safety: coordinator atomically `dup2`ed the 4 emulator pipe ends onto FDs 3..=6.
    let target_tx_file = unsafe { File::from_raw_fd(FD_TARGET_TX) };
    let target_rx_file = unsafe { File::from_raw_fd(FD_TARGET_RX) };
    let cand_tx_file = unsafe { File::from_raw_fd(FD_CAND_TX) };
    let cand_rx_file = unsafe { File::from_raw_fd(FD_CAND_RX) };

    let mut emu_io = DualEmuPipes {
        target_tx: BufWriter::new(target_tx_file),
        target_rx: BufReader::new(target_rx_file),
        cand_tx: BufWriter::new(cand_tx_file),
        cand_rx: BufReader::new(cand_rx_file),
    };

    let result = execute_differential_campaign(&init, &mut emu_io)?;
    write_ipc_frame(&mut out_writer, &result.encode())?;
    Ok(())
}

struct DualEmuPipes {
    target_tx: BufWriter<File>,
    target_rx: BufReader<File>,
    cand_tx: BufWriter<File>,
    cand_rx: BufReader<File>,
}

impl DualEmuPipes {
    fn run_pair(&mut self, input: &CaseInput) -> io::Result<(CaseTrace, CaseTrace)> {
        let encoded = input.encode();
        write_ipc_frame(&mut self.target_tx, &encoded)?;
        write_ipc_frame(&mut self.cand_tx, &encoded)?;

        let t_bytes = read_ipc_frame(&mut self.target_rx)?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "target-emu closed pipe")
        })?;
        let c_bytes = read_ipc_frame(&mut self.cand_rx)?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "candidate-emu closed pipe")
        })?;

        Ok((CaseTrace::decode(&t_bytes)?, CaseTrace::decode(&c_bytes)?))
    }
}

enum CaseOutcome {
    Matched,
    Diverged(ObservableKind, u64),
    Inconclusive(InconclusiveReason),
}

fn compare_traces(target: &CaseTrace, cand: &CaseTrace) -> CaseOutcome {
    match target.status {
        CaseExecStatus::FpSimd { .. } => {
            return CaseOutcome::Inconclusive(InconclusiveReason::FpSimd);
        }
        CaseExecStatus::UnsupportedInsn { .. } => {
            return CaseOutcome::Inconclusive(InconclusiveReason::UnsupportedInsn);
        }
        CaseExecStatus::UnstubbedCall { .. } => {
            return CaseOutcome::Inconclusive(InconclusiveReason::UnstubbedCall);
        }
        CaseExecStatus::BudgetExhausted { .. } => {
            return CaseOutcome::Inconclusive(InconclusiveReason::BudgetExhausted);
        }
        CaseExecStatus::Fault { .. } | CaseExecStatus::Ok => {}
    }

    // An emulator limit on the candidate side proves no divergence either way, so it is
    // inconclusive, never a `Fail` (and never a `Pass`).
    match cand.status {
        CaseExecStatus::FpSimd { .. } => {
            return CaseOutcome::Inconclusive(InconclusiveReason::FpSimd);
        }
        CaseExecStatus::UnsupportedInsn { .. } => {
            return CaseOutcome::Inconclusive(InconclusiveReason::UnsupportedInsn);
        }
        CaseExecStatus::BudgetExhausted { .. } => {
            return CaseOutcome::Inconclusive(InconclusiveReason::BudgetExhausted);
        }
        CaseExecStatus::Ok
        | CaseExecStatus::Fault { .. }
        | CaseExecStatus::UnstubbedCall { .. } => {}
    }

    if let CaseExecStatus::Fault { kind: tk, pc } = target.status {
        return match cand.status {
            CaseExecStatus::Fault { kind: ck, .. } if tk == ck => {
                // Both faulted with the same fault class; still verify stub call sequence.
                if target.stub_calls != cand.stub_calls {
                    CaseOutcome::Diverged(ObservableKind::StubCallSeq, pc)
                } else {
                    CaseOutcome::Matched
                }
            }
            _ => CaseOutcome::Diverged(ObservableKind::Fault, pc),
        };
    }

    // Target succeeded; check candidate status.
    if cand.status != CaseExecStatus::Ok {
        return CaseOutcome::Diverged(ObservableKind::Fault, target.last_pc);
    }

    // Compare all remaining observables (§7.3).
    if target.stub_calls != cand.stub_calls {
        return CaseOutcome::Diverged(ObservableKind::StubCallSeq, target.last_pc);
    }
    if target.return_value != cand.return_value {
        return CaseOutcome::Diverged(ObservableKind::ReturnValue, target.last_pc);
    }
    if target.out_buffers != cand.out_buffers {
        return CaseOutcome::Diverged(ObservableKind::OutBuffer, target.last_pc);
    }
    if target.written_pages != cand.written_pages {
        return CaseOutcome::Diverged(ObservableKind::WrittenPage, target.last_pc);
    }

    CaseOutcome::Matched
}

/// The inclusive `u64` range of a `U64` parameter whose upper bound is beyond
/// `i64::MAX`, or `None` for every other domain.
///
/// The domain fields are `i64`, so no bound above `i64::MAX` can be written. A
/// `U64` domain whose `max_val` is `i64::MAX` (the default a claim spec writes
/// for `uint64_t`, `size_t` and `uintptr_t`) or negative therefore means "no
/// upper bound": it covers `u64::MAX`, `1 << 63` and the whole top half, where
/// sign and carry bugs live.
pub(crate) fn u64_wide_bounds(dom: &InputParamDomain) -> Option<(u64, u64)> {
    if dom.param_type != DomainParamType::U64 || (dom.max_val != i64::MAX && dom.max_val >= 0) {
        return None;
    }
    Some((dom.min_val.max(0) as u64, u64::MAX))
}

/// Boundary values of a [`u64_wide_bounds`] domain, as bit patterns.
fn u64_wide_boundary_values(dom: &InputParamDomain, lo: u64, hi: u64) -> Vec<u64> {
    const SIGN: u64 = 1 << 63;
    let mut vals = vec![
        lo,
        lo.saturating_add(1),
        hi - 1,
        hi,
        SIGN - 1,
        SIGN,
        SIGN + 1,
    ];
    // Negative classic boundaries are the top of the range (`-1` is `u64::MAX`).
    vals.extend(CLASSIC_INT_BOUNDARIES.iter().map(|&c| c as u64));
    // A declared `-1` on a `uint64_t` means `u64::MAX`, the same bit pattern.
    vals.extend(dom.boundary_values.iter().map(|&bv| bv as u64));
    vals.retain(|v| (lo..=hi).contains(v));
    vals.sort_unstable();
    vals.dedup();
    vals
}

/// Bit-width log-uniform, uniform and boundary sampling over `lo..=hi`.
fn u64_wide_strategy(dom: &InputParamDomain, lo: u64, hi: u64) -> BoxedStrategy<u64> {
    let log_uniform = Union::new(log_uniform_u64_buckets(hi - lo, true))
        .prop_map(move |d| lo + d)
        .boxed();
    let uniform = (lo..=hi).boxed();
    let boundaries = proptest::sample::select(u64_wide_boundary_values(dom, lo, hi)).boxed();
    Union::new_weighted(vec![(5, log_uniform), (4, uniform), (1, boundaries)]).boxed()
}

pub(crate) fn int_domain_bounds(dom: &InputParamDomain) -> (i64, i64) {
    let (type_min, type_max) = match dom.param_type {
        DomainParamType::U8 => (0, u8::MAX as i64),
        DomainParamType::I8 => (i8::MIN as i64, i8::MAX as i64),
        DomainParamType::U16 => (0, u16::MAX as i64),
        DomainParamType::I16 => (i16::MIN as i64, i16::MAX as i64),
        DomainParamType::U32 => (0, u32::MAX as i64),
        DomainParamType::I32 => (i32::MIN as i64, i32::MAX as i64),
        DomainParamType::U64 => (0, i64::MAX),
        DomainParamType::I64 => (i64::MIN, i64::MAX),
        DomainParamType::PtrConstBuf | DomainParamType::PtrMutBuf => (0, 4096),
    };
    let lo = dom.min_val.clamp(type_min, type_max);
    let hi = dom.max_val.clamp(lo, type_max);
    (lo, hi)
}

/// Inclusive `[min_len, max_len]` of a buffer parameter.
pub(crate) fn buf_len_bounds(dom: &InputParamDomain) -> (usize, usize) {
    let min_len = dom.min_val.clamp(0, 4096) as usize;
    let max_len = dom.max_val.clamp(min_len as i64, 4096) as usize;
    (min_len, max_len)
}

fn int_boundary_values(dom: &InputParamDomain) -> Vec<i64> {
    let (lo, hi) = int_domain_bounds(dom);
    let mut vals = Vec::with_capacity(CLASSIC_INT_BOUNDARIES.len() + dom.boundary_values.len() + 4);
    vals.push(lo);
    if let Some(v) = lo.checked_add(1)
        && v <= hi
    {
        vals.push(v);
    }
    if let Some(v) = hi.checked_sub(1)
        && v >= lo
    {
        vals.push(v);
    }
    vals.push(hi);
    for &c in CLASSIC_INT_BOUNDARIES {
        if c >= lo && c <= hi {
            vals.push(c);
        }
    }
    for &bv in &dom.boundary_values {
        vals.push(bv.clamp(lo, hi));
    }
    vals.sort_unstable();
    vals.dedup();
    vals
}

/// Partition `0..=max_val` into disjoint bit-width octaves (`0`, `1`, `2..=3`,
/// `4..=7`, ..., up to `max_val`) so sampling chooses bit widths uniformly.
fn log_uniform_u64_buckets(max_val: u64, include_zero: bool) -> Vec<BoxedStrategy<u64>> {
    let mut buckets = Vec::new();
    if include_zero {
        buckets.push((0u64..=0u64).boxed());
    }
    for bit in 0..64u32 {
        let lo_b = 1u64 << bit;
        if lo_b > max_val {
            break;
        }
        let hi_b = if bit == 63 {
            max_val
        } else {
            ((1u64 << (bit + 1)) - 1).min(max_val)
        };
        buckets.push((lo_b..=hi_b).boxed());
    }
    buckets
}

/// Bit-width log-uniform strategy covering small, medium, 16-bit, 32-bit, and
/// 64-bit magnitudes within `[lo, hi]`.
fn log_uniform_i64_strategy(lo: i64, hi: i64) -> BoxedStrategy<i64> {
    if lo == hi {
        return Just(lo).boxed();
    }
    if lo >= 0 {
        if lo == 0 {
            return Union::new(log_uniform_u64_buckets(hi as u64, true))
                .prop_map(|v| v as i64)
                .boxed();
        }
        let span = hi.abs_diff(lo);
        return Union::new(log_uniform_u64_buckets(span, true))
            .prop_map(move |d| lo.wrapping_add_unsigned(d))
            .boxed();
    }
    if hi <= 0 {
        let span = hi.abs_diff(lo);
        return Union::new(log_uniform_u64_buckets(span, true))
            .prop_map(move |d| hi.wrapping_sub_unsigned(d))
            .boxed();
    }
    // Domain straddles zero: sample non-negative and negative bit-width octaves equally.
    let pos = Union::new(log_uniform_u64_buckets(hi as u64, true))
        .prop_map(|v| v as i64)
        .boxed();
    let neg = Union::new(log_uniform_u64_buckets(lo.unsigned_abs(), false))
        .prop_map(|m| 0i64.wrapping_sub_unsigned(m))
        .boxed();
    prop_oneof![1 => pos, 1 => neg].boxed()
}

fn strategy_for_param(dom: &InputParamDomain) -> BoxedStrategy<ConcreteParam> {
    match dom.param_type {
        DomainParamType::U8
        | DomainParamType::I8
        | DomainParamType::U16
        | DomainParamType::I16
        | DomainParamType::U32
        | DomainParamType::I32
        | DomainParamType::U64
        | DomainParamType::I64 => {
            if let Some((lo, hi)) = u64_wide_bounds(dom) {
                return u64_wide_strategy(dom, lo, hi)
                    .prop_map(ConcreteParam::Int)
                    .boxed();
            }
            let (lo, hi) = int_domain_bounds(dom);
            if lo == hi {
                return Just(ConcreteParam::Int(lo as u64)).boxed();
            }
            let log_uniform = log_uniform_i64_strategy(lo, hi);
            let uniform = (lo..=hi).boxed();
            let boundaries = proptest::sample::select(int_boundary_values(dom)).boxed();
            Union::new_weighted(vec![(5, log_uniform), (4, uniform), (1, boundaries)])
                .prop_map(|v| ConcreteParam::Int(v as u64))
                .boxed()
        }
        DomainParamType::PtrConstBuf | DomainParamType::PtrMutBuf => {
            let (min_len, max_len) = buf_len_bounds(dom);
            let vec_strat = proptest::collection::vec(any::<u8>(), min_len..=max_len);
            if dom.allow_null {
                prop_oneof![
                    1 => Just(ConcreteParam::Buf(None)),
                    7 => vec_strat.prop_map(|b| ConcreteParam::Buf(Some(b))),
                ]
                .boxed()
            } else {
                vec_strat.prop_map(|b| ConcreteParam::Buf(Some(b))).boxed()
            }
        }
    }
}

fn default_param_value(dom: &InputParamDomain) -> ConcreteParam {
    match dom.param_type {
        DomainParamType::PtrConstBuf | DomainParamType::PtrMutBuf => {
            let (len, _) = buf_len_bounds(dom);
            ConcreteParam::Buf(Some(vec![0u8; len]))
        }
        _ => {
            if let Some((lo, _)) = u64_wide_bounds(dom) {
                return ConcreteParam::Int(lo);
            }
            let (lo, hi) = int_domain_bounds(dom);
            let v = if lo <= 0 && hi >= 0 { 0 } else { lo };
            ConcreteParam::Int(v as u64)
        }
    }
}

fn boundary_values_for_param(dom: &InputParamDomain) -> Vec<ConcreteParam> {
    let mut out = Vec::new();
    match dom.param_type {
        DomainParamType::PtrConstBuf | DomainParamType::PtrMutBuf => {
            let (min_len, max_len) = buf_len_bounds(dom);
            if dom.allow_null {
                out.push(ConcreteParam::Buf(None));
            }
            out.push(ConcreteParam::Buf(Some(vec![0u8; min_len])));
            let mut push_new = |cand: ConcreteParam| {
                if !out.contains(&cand) {
                    out.push(cand);
                }
            };
            // Short `[0, 1, 2, ...]` buffers: every byte distinct and easy to read back.
            for &len in SIMPLE_BUF_LENS {
                if (min_len..=max_len).contains(&len) {
                    push_new(ConcreteParam::Buf(Some((0..len as u8).collect())));
                }
            }
            for &bv in &dom.boundary_values {
                let len = bv.clamp(min_len as i64, max_len as i64) as usize;
                push_new(ConcreteParam::Buf(Some(vec![0x5au8; len])));
            }
            if max_len != min_len {
                push_new(ConcreteParam::Buf(Some(vec![0xffu8; max_len])));
            }
        }
        _ => {
            if let Some((lo, hi)) = u64_wide_bounds(dom) {
                out.extend(
                    u64_wide_boundary_values(dom, lo, hi)
                        .into_iter()
                        .map(ConcreteParam::Int),
                );
            } else {
                for v in int_boundary_values(dom) {
                    out.push(ConcreteParam::Int(v as u64));
                }
            }
        }
    }
    out
}

/// Deterministic IPOG 2-way covering array over index spaces `0..lens[i]` (`lens.len() >= 2`).
///
/// Guarantees that for every pair of parameters `0 <= i < j < k` and every
/// `(u, v) in (0..lens[i]) x (0..lens[j])`, at least one returned row has
/// `row[i] == u && row[j] == v`.
fn pairwise_index_combinations(lens: &[usize]) -> Vec<Vec<usize>> {
    let k = lens.len();
    debug_assert!(k >= 2);

    // Order parameters by descending cardinality so horizontal growth packs more pairs per row.
    let mut order: Vec<usize> = (0..k).collect();
    order.sort_by(|&a, &b| lens[b].cmp(&lens[a]).then_with(|| a.cmp(&b)));
    let olens: Vec<usize> = order.iter().map(|&i| lens[i]).collect();

    // Base case: full Cartesian product of the first two parameters.
    let mut rows: Vec<Vec<usize>> = Vec::with_capacity(olens[0].saturating_mul(olens[1]));
    for u in 0..olens[0] {
        for v in 0..olens[1] {
            rows.push(vec![u, v]);
        }
    }

    // Extend one parameter at a time (horizontal growth + vertical growth).
    for p in 2..k {
        let np = olens[p];
        let mut uncovered: Vec<Vec<bool>> = (0..p).map(|i| vec![true; olens[i] * np]).collect();

        // Horizontal growth: extend each existing row with the value covering the most new pairs.
        for (row_idx, row) in rows.iter_mut().enumerate() {
            let mut best_v = (row_idx + p) % np;
            let mut best_gain = 0usize;
            for v in 0..np {
                let mut gain = 0usize;
                for i in 0..p {
                    if uncovered[i][row[i] * np + v] {
                        gain += 1;
                    }
                }
                if gain > best_gain {
                    best_gain = gain;
                    best_v = v;
                }
            }
            row.push(best_v);
            for i in 0..p {
                uncovered[i][row[i] * np + best_v] = false;
            }
        }

        // Vertical growth: pack any remaining uncovered pairs into partial rows.
        let mut partial_rows: Vec<Vec<Option<usize>>> = Vec::new();
        for i in 0..p {
            for u in 0..olens[i] {
                for v in 0..np {
                    if !uncovered[i][u * np + v] {
                        continue;
                    }
                    if let Some(pr) = partial_rows
                        .iter_mut()
                        .find(|pr| pr[p] == Some(v) && (pr[i].is_none() || pr[i] == Some(u)))
                    {
                        pr[i] = Some(u);
                    } else {
                        let mut pr = vec![None; p + 1];
                        pr[i] = Some(u);
                        pr[p] = Some(v);
                        partial_rows.push(pr);
                    }
                    uncovered[i][u * np + v] = false;
                }
            }
        }

        for pr in partial_rows {
            let row_idx = rows.len();
            let materialized = pr
                .into_iter()
                .enumerate()
                .map(|(m, opt)| opt.unwrap_or((row_idx + m) % olens[m]))
                .collect();
            rows.push(materialized);
        }
    }

    // Un-permute columns back to original parameter order.
    rows.into_iter()
        .map(|orow| {
            let mut row = vec![0usize; k];
            for (pos, &orig_idx) in order.iter().enumerate() {
                row[orig_idx] = orow[pos];
            }
            row
        })
        .collect()
}

/// Build deterministic boundary test cases covering each parameter's declared
/// boundary values, classic integer width and sign boundaries, small powers of two,
/// min/max, NULL/empty buffers and short `[0, 1, 2, ...]` buffers (§7.3).
///
/// Emits the full Cartesian product when `product_size <= 512`, and otherwise
/// emits all-defaults/all-min/all-max, per-argument sweeps, and a complete
/// 2-way pairwise covering array so every pair of boundary values `(b_i, b_j)`
/// is always tested.
///
/// Cases run simplest first, so the first divergence is already easy to read: each
/// parameter's values are ranked by [`simplicity`] (`0`, `1`, `2`, `4`, ...,
/// `0x7fffffff`, `0x80000000`, ...), and rows are ordered by their largest rank, then
/// their rank sum. Two arguments thus start `(0, 0)`, `(0, 1)`, `(1, 0)`, `(1, 1)`.
fn build_boundary_cases(domain: &[InputParamDomain]) -> Vec<CaseInput> {
    if domain.is_empty() {
        return vec![CaseInput { params: Vec::new() }];
    }
    let defaults: Vec<ConcreteParam> = domain.iter().map(default_param_value).collect();
    let mut per_param: Vec<Vec<ConcreteParam>> =
        domain.iter().map(boundary_values_for_param).collect();
    // Extremes in the generated order (ascending for integers) before ranking.
    let extremes: Vec<(ConcreteParam, ConcreteParam)> = per_param
        .iter()
        .map(|vals| (vals[0].clone(), vals[vals.len() - 1].clone()))
        .collect();
    for (vals, dom) in per_param.iter_mut().zip(domain) {
        vals.sort_by(|a, b| simplicity(dom, a).cmp(&simplicity(dom, b)));
    }
    let index_of = |i: usize, v: &ConcreteParam| per_param[i].iter().position(|x| x == v);
    let lens: Vec<usize> = per_param.iter().map(Vec::len).collect();
    let default_indices: Vec<usize> = defaults
        .iter()
        .enumerate()
        .map(|(i, def)| index_of(i, def).unwrap_or(0))
        .collect();
    let min_indices: Vec<usize> = (0..domain.len())
        .map(|i| index_of(i, &extremes[i].0).unwrap_or(0))
        .collect();
    let max_indices: Vec<usize> = (0..domain.len())
        .map(|i| index_of(i, &extremes[i].1).unwrap_or(lens[i] - 1))
        .collect();

    let mut seen: BTreeSet<Vec<usize>> = BTreeSet::new();
    let mut index_rows: Vec<Vec<usize>> = Vec::new();
    let mut push_row = |row: Vec<usize>| {
        if seen.insert(row.clone()) {
            index_rows.push(row);
        }
    };

    push_row(default_indices.clone());
    push_row(min_indices);
    push_row(max_indices);

    let product_size: Option<usize> = lens.iter().try_fold(1usize, |acc, &n| acc.checked_mul(n));

    if product_size.is_some_and(|p| p <= FULL_CARTESIAN_BOUNDARY_LIMIT) {
        let mut cursor = vec![0usize; domain.len()];
        loop {
            push_row(cursor.clone());
            let mut pos = domain.len();
            while pos > 0 {
                pos -= 1;
                cursor[pos] += 1;
                if cursor[pos] < lens[pos] {
                    break;
                }
                cursor[pos] = 0;
                if pos == 0 {
                    pos = usize::MAX;
                    break;
                }
            }
            if pos == usize::MAX {
                break;
            }
        }
    } else {
        // Per-argument sweep holding all other parameters at default.
        for (i, &n) in lens.iter().enumerate() {
            for u in 0..n {
                let mut row = default_indices.clone();
                row[i] = u;
                push_row(row);
            }
        }
        // Complete 2-way pairwise coverage across all parameter pairs.
        for row in pairwise_index_combinations(&lens) {
            push_row(row);
        }
    }

    // Simplest rows first: largest per-parameter rank, then rank sum, then the ranks.
    index_rows.sort_by_cached_key(|row| {
        let max = row.iter().copied().max().unwrap_or(0);
        let sum: usize = row.iter().sum();
        (max, sum, row.clone())
    });

    index_rows
        .into_iter()
        .map(|row| CaseInput {
            params: row
                .into_iter()
                .enumerate()
                .map(|(i, idx)| per_param[i][idx].clone())
                .collect(),
        })
        .collect()
}

/// Executes one concrete case on both emulators and returns `(target, candidate)` traces.
trait PairRunner {
    fn run_pair(&mut self, input: &CaseInput) -> io::Result<(CaseTrace, CaseTrace)>;
}

impl PairRunner for DualEmuPipes {
    fn run_pair(&mut self, input: &CaseInput) -> io::Result<(CaseTrace, CaseTrace)> {
        DualEmuPipes::run_pair(self, input)
    }
}

/// Maximum number of stacked mutations applied to one corpus entry.
const MAX_STACKED_MUTATIONS: u64 = 4;

/// Maximum retained coverage-increasing corpus entries.
const MAX_CORPUS: usize = 256;

/// Maximum queued deterministic dictionary cases.
const MAX_DICT_QUEUE: usize = 8192;

/// Coverage-guided greybox mutator (INV-2B-5).
///
/// Mutates corpus inputs that reached new target blocks, splicing in immediates and
/// switch bounds of the root function so magic-constant comparisons and jump-table
/// cases are reached without blind sampling. Every produced value stays inside the
/// claim's declared parameter domain.
struct Mutator<'a> {
    domain: &'a [InputParamDomain],
    /// Per parameter: dictionary values (as ABI bit patterns) inside that parameter's domain.
    int_dict: Vec<Vec<u64>>,
    /// Raw dictionary for buffer splicing.
    dict: &'a [u64],
}

impl<'a> Mutator<'a> {
    fn new(domain: &'a [InputParamDomain], dict: &'a [u64]) -> Self {
        let int_dict = domain
            .iter()
            .map(|dom| {
                let mut vals: Vec<u64> = dict
                    .iter()
                    .flat_map(|&v| sign_extended_variants(v))
                    .filter(|&v| int_in_domain(dom, v))
                    .collect();
                vals.sort_unstable();
                vals.dedup();
                vals
            })
            .collect();
        Self {
            domain,
            int_dict,
            dict,
        }
    }

    /// Deterministic dictionary stage (AFL-style): `parent` with each integer
    /// parameter replaced in turn by every in-domain dictionary value.
    fn dictionary_variants(&self, parent: &CaseInput) -> impl Iterator<Item = CaseInput> + '_ {
        let parent = parent.clone();
        (0..self.int_dict.len().min(parent.params.len())).flat_map(move |i| {
            let parent = parent.clone();
            self.int_dict[i].iter().filter_map(move |&v| {
                if parent.params[i] == ConcreteParam::Int(v) {
                    return None;
                }
                let mut child = parent.clone();
                child.params[i] = ConcreteParam::Int(v);
                Some(child)
            })
        })
    }

    fn mutate(&self, rng: &mut impl Rng, parent: &CaseInput) -> CaseInput {
        let mut child = parent.clone();
        if self.domain.is_empty() || child.params.len() != self.domain.len() {
            return child;
        }
        let rounds = 1 + rng.next_u64() % MAX_STACKED_MUTATIONS;
        for _ in 0..rounds {
            let i = (rng.next_u64() % self.domain.len() as u64) as usize;
            let dom = &self.domain[i];
            let param = &mut child.params[i];
            match dom.param_type {
                DomainParamType::PtrConstBuf | DomainParamType::PtrMutBuf => {
                    self.mutate_buf(rng, dom, param);
                }
                _ => self.mutate_int(rng, i, dom, param),
            }
        }
        child
    }

    fn mutate_int(
        &self,
        rng: &mut impl Rng,
        i: usize,
        dom: &InputParamDomain,
        param: &mut ConcreteParam,
    ) {
        let ConcreteParam::Int(cur) = *param else {
            *param = default_param_value(dom);
            return;
        };
        let dict = &self.int_dict[i];
        let next = match rng.next_u64() % 5 {
            0 | 1 if !dict.is_empty() => dict[(rng.next_u64() % dict.len() as u64) as usize],
            0..=2 => cur ^ (1u64 << (rng.next_u64() % 64)),
            // Fresh value of a random bit width.
            3 => rng.next_u64() >> (rng.next_u64() % 64),
            _ => {
                let delta = 1 + rng.next_u64() % 16;
                if rng.next_u64() & 1 == 0 {
                    cur.wrapping_add(delta)
                } else {
                    cur.wrapping_sub(delta)
                }
            }
        };
        if int_in_domain(dom, next) {
            *param = ConcreteParam::Int(next);
        }
    }

    fn mutate_buf(&self, rng: &mut impl Rng, dom: &InputParamDomain, param: &mut ConcreteParam) {
        let (min_len, max_len) = buf_len_bounds(dom);
        let ConcreteParam::Buf(slot) = param else {
            *param = default_param_value(dom);
            return;
        };
        let Some(buf) = slot else {
            *slot = Some(vec![0u8; min_len]);
            return;
        };
        match rng.next_u64() % 5 {
            0 if dom.allow_null && rng.next_u64().is_multiple_of(8) => *slot = None,
            0 | 1 => {
                // Resize within the declared length domain.
                let span = (max_len - min_len) as u64 + 1;
                let len = min_len + (rng.next_u64() % span) as usize;
                buf.resize(len, 0);
            }
            2 if !self.dict.is_empty() && !buf.is_empty() => {
                // Splice a dictionary value little-endian at a random offset.
                let v = self.dict[(rng.next_u64() % self.dict.len() as u64) as usize];
                let width = 1usize << (rng.next_u64() % 4);
                let width = width.min(buf.len());
                let off = (rng.next_u64() % (buf.len() - width + 1) as u64) as usize;
                buf[off..off + width].copy_from_slice(&v.to_le_bytes()[..width]);
            }
            _ if !buf.is_empty() => {
                let off = (rng.next_u64() % buf.len() as u64) as usize;
                if rng.next_u64() & 1 == 0 {
                    buf[off] ^= 1 << (rng.next_u64() % 8);
                } else {
                    buf[off] = rng.next_u64() as u8;
                }
            }
            _ => {}
        }
    }
}

/// A dictionary immediate plus its 8/16/32-bit sign extensions, so a decoded
/// `cmp w0, #-5` or `cmp eax, 0xfffffffb` also matches signed parameters.
fn sign_extended_variants(v: u64) -> [u64; 4] {
    [
        v,
        v as u8 as i8 as i64 as u64,
        v as u16 as i16 as i64 as u64,
        v as u32 as i32 as i64 as u64,
    ]
}

/// Whether the ABI bit pattern `v` lies inside an integer parameter's domain.
pub(crate) fn int_in_domain(dom: &InputParamDomain, v: u64) -> bool {
    match dom.param_type {
        DomainParamType::PtrConstBuf | DomainParamType::PtrMutBuf => false,
        _ => {
            if let Some((lo, hi)) = u64_wide_bounds(dom) {
                return (lo..=hi).contains(&v);
            }
            let (lo, hi) = int_domain_bounds(dom);
            (lo..=hi).contains(&(v as i64))
        }
    }
}

/// Minimize a diverging corpus case with [`shrink_counterexample`] and build its
/// stingy [`FailFeedback`] (INV-ATT-5).
///
/// Shrink probes compare traces exactly as the corpus loop does, but they neither
/// count toward `cases_run` nor update block coverage. Only the observable class and
/// target PC of a probe reach the shrinker, never a target output.
fn minimized_failure(
    domain: &[InputParamDomain],
    case: &CaseInput,
    observable: ObservableKind,
    target_pc: u64,
    pipes: &mut dyn PairRunner,
) -> io::Result<FailFeedback> {
    let shrunk = shrink_counterexample(
        domain,
        case.clone(),
        observable,
        target_pc,
        ShrinkBudget::default(),
        |input| {
            let (target, cand) = pipes.run_pair(input)?;
            Ok(match compare_traces(&target, &cand) {
                CaseOutcome::Diverged(obs, pc) => Some((obs, pc)),
                CaseOutcome::Matched | CaseOutcome::Inconclusive(_) => None,
            })
        },
    )?;
    Ok(FailFeedback {
        diverging_input: encode_diverging_input(&shrunk.input),
        observable,
        target_pc: shrunk.target_pc,
    })
}

/// Run the boundary corpus, then `max_cases` seeded and greybox cases.
///
/// `cases_run` on `pass` (and `inconclusive`) is the number of seeded cases, which
/// the policy compares with `max_cases`. On `fail` it is every corpus case executed
/// up to and including the first divergence, boundary cases included, so `1` means
/// the very first input diverged. Shrink probes never count.
fn execute_differential_campaign(
    init: &HarnessInit,
    pipes: &mut impl PairRunner,
) -> io::Result<HarnessResult> {
    let mut sorted_domain = init.input_domain.clone();
    sorted_domain.sort_by_key(|d| d.param_index);

    let mut hit_blocks: BTreeSet<u32> = BTreeSet::new();
    let mut covered_blocks: u32 = 0;
    let mut cases_run: u32 = 0;
    // Every corpus case executed, boundary cases included (the `fail` count).
    let mut executed: u32 = 0;
    let mut unsupported_insns: u32 = 0;
    let mut fp_simd_insns: u32 = 0;
    let mut unstubbed_calls: u32 = 0;
    let mut budget_exhausted = false;
    let mut fail_feedback: Option<FailFeedback> = None;
    // Inputs that reached at least one previously unhit target block.
    let mut corpus: Vec<CaseInput> = Vec::new();
    // Deterministic dictionary variants of new corpus entries, run before random mutation.
    let mut dict_queue: VecDeque<CaseInput> = VecDeque::new();
    let mutator = Mutator::new(&sorted_domain, &init.dictionary);

    // Returns the outcome and whether the case reached a new target block.
    let mut eval_one = |input: &CaseInput,
                        pipes: &mut dyn PairRunner,
                        covered: &mut u32|
     -> io::Result<(CaseOutcome, bool)> {
        let (target_trace, cand_trace) = pipes.run_pair(input)?;
        let mut new_cov = false;
        for &b in &target_trace.hit_blocks {
            if b < init.total_blocks {
                new_cov |= hit_blocks.insert(b);
            }
        }
        *covered = hit_blocks.len() as u32;
        Ok((compare_traces(&target_trace, &cand_trace), new_cov))
    };
    let remember = |corpus: &mut Vec<CaseInput>,
                    dict_queue: &mut VecDeque<CaseInput>,
                    input: &CaseInput,
                    new_cov: bool| {
        if new_cov && corpus.len() < MAX_CORPUS {
            corpus.push(input.clone());
            let room = MAX_DICT_QUEUE.saturating_sub(dict_queue.len());
            dict_queue.extend(mutator.dictionary_variants(input).take(room));
        }
    };

    // 1. Run boundary cases first (§7.3).
    let boundary_cases = build_boundary_cases(&sorted_domain);
    for case in &boundary_cases {
        executed = executed.saturating_add(1);
        let (outcome, new_cov) = eval_one(case, pipes, &mut covered_blocks)?;
        remember(&mut corpus, &mut dict_queue, case, new_cov);
        match outcome {
            CaseOutcome::Matched => {}
            CaseOutcome::Diverged(obs, target_pc) => {
                fail_feedback = Some(minimized_failure(
                    &sorted_domain,
                    case,
                    obs,
                    target_pc,
                    pipes,
                )?);
                break;
            }
            CaseOutcome::Inconclusive(reason) => {
                record_inconclusive(
                    reason,
                    &mut unsupported_insns,
                    &mut fp_simd_insns,
                    &mut unstubbed_calls,
                    &mut budget_exhausted,
                );
                break;
            }
        }
    }

    // 2. Run `max_cases` (default 1024) cases strictly seeded by `init.seed`: proptest
    //    samples interleaved with greybox mutations of the coverage corpus (deterministic
    //    dictionary variants of each new corpus entry first, then stacked random mutation).
    let has_early_stop = fail_feedback.is_some()
        || unsupported_insns > 0
        || fp_simd_insns > 0
        || unstubbed_calls > 0
        || budget_exhausted;

    if !has_early_stop {
        let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &init.seed);
        let mut runner = TestRunner::new_with_rng(ProptestConfig::default(), rng);
        let param_strategies: Vec<BoxedStrategy<ConcreteParam>> =
            sorted_domain.iter().map(strategy_for_param).collect();
        let tuple_strategy: BoxedStrategy<Vec<ConcreteParam>> = if param_strategies.is_empty() {
            Just(Vec::new()).boxed()
        } else {
            param_strategies.boxed()
        };
        for iter in 0..init.max_cases {
            // Mutation slots stay on after full coverage: deep paths behind magic
            // constants are reachable only from the corpus, so blind samples alone
            // would test each of them with one or two inputs.
            if !corpus.is_empty() && iter % 2 == 1 {
                // The dictionary stage serves coverage; once every block is hit, the
                // remaining slots go to random mutation of the deep corpus paths.
                if covered_blocks >= init.total_blocks {
                    dict_queue.clear();
                }
                let case = match dict_queue.pop_front() {
                    Some(case) => case,
                    None => {
                        let rng = runner.rng();
                        let parent = &corpus[(rng.next_u64() % corpus.len() as u64) as usize];
                        mutator.mutate(rng, parent)
                    }
                };
                cases_run = cases_run.saturating_add(1);
                executed = executed.saturating_add(1);
                let (outcome, new_cov) = eval_one(&case, pipes, &mut covered_blocks)?;
                remember(&mut corpus, &mut dict_queue, &case, new_cov);
                match outcome {
                    CaseOutcome::Matched => {}
                    CaseOutcome::Diverged(obs, target_pc) => {
                        fail_feedback = Some(minimized_failure(
                            &sorted_domain,
                            &case,
                            obs,
                            target_pc,
                            pipes,
                        )?);
                        break;
                    }
                    CaseOutcome::Inconclusive(reason) => {
                        record_inconclusive(
                            reason,
                            &mut unsupported_insns,
                            &mut fp_simd_insns,
                            &mut unstubbed_calls,
                            &mut budget_exhausted,
                        );
                        break;
                    }
                }
                continue;
            }

            let tree = tuple_strategy
                .new_tree(&mut runner)
                .map_err(|e| io::Error::other(format!("proptest generation failed: {e}")))?;
            let case = CaseInput {
                params: tree.current(),
            };
            cases_run = cases_run.saturating_add(1);
            executed = executed.saturating_add(1);

            let (outcome, new_cov) = eval_one(&case, pipes, &mut covered_blocks)?;
            remember(&mut corpus, &mut dict_queue, &case, new_cov);
            match outcome {
                CaseOutcome::Matched => {}
                CaseOutcome::Diverged(obs, target_pc) => {
                    fail_feedback = Some(minimized_failure(
                        &sorted_domain,
                        &case,
                        obs,
                        target_pc,
                        pipes,
                    )?);
                    break;
                }
                CaseOutcome::Inconclusive(reason) => {
                    record_inconclusive(
                        reason,
                        &mut unsupported_insns,
                        &mut fp_simd_insns,
                        &mut unstubbed_calls,
                        &mut budget_exhausted,
                    );
                    break;
                }
            }
        }
    }

    if fail_feedback.is_some() {
        cases_run = executed;
    }

    let coverage = BlockCoverage {
        hit_blocks: covered_blocks.min(init.total_blocks),
        total_blocks: init.total_blocks,
    };

    let policy = EquivPolicy {
        min_block_coverage_bps: init.min_block_coverage_bps,
        min_corpus_cases: init.max_cases,
    };
    let metrics = EquivMetrics {
        cases_run,
        coverage,
        unsupported_insns,
        fp_simd_insns,
        unstubbed_calls,
        budget_exhausted,
        fn_hash_matched: true,
        has_divergence: fail_feedback.is_some(),
    };
    let verdict = validate_equiv_verdict(Verdict::Pass, &metrics, &policy);

    Ok(HarnessResult {
        verdict,
        coverage,
        cases_run,
        unsupported_insns,
        fp_simd_insns,
        unstubbed_calls,
        budget_exhausted,
        fail_feedback: if verdict == Verdict::Fail {
            fail_feedback
        } else {
            None
        },
    })
}

fn record_inconclusive(
    reason: InconclusiveReason,
    unsupported_insns: &mut u32,
    fp_simd_insns: &mut u32,
    unstubbed_calls: &mut u32,
    budget_exhausted: &mut bool,
) {
    match reason {
        InconclusiveReason::UnsupportedInsn => *unsupported_insns += 1,
        InconclusiveReason::FpSimd => *fp_simd_insns += 1,
        InconclusiveReason::UnstubbedCall => *unstubbed_calls += 1,
        InconclusiveReason::BudgetExhausted => *budget_exhausted = true,
        InconclusiveReason::LowCoverage
        | InconclusiveReason::FnHashMismatch
        | InconclusiveReason::CompileError
        | InconclusiveReason::RelocError => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u64_dom(idx: u8, min: i64, max: i64, bvals: Vec<i64>) -> InputParamDomain {
        InputParamDomain {
            param_index: idx,
            param_type: DomainParamType::U64,
            min_val: min,
            max_val: max,
            allow_null: false,
            boundary_values: bvals,
        }
    }

    #[test]
    fn boundary_values_include_classic_widths_and_declared() {
        let dom = u64_dom(0, 0, 1 << 40, vec![0, 1, 2, 255, 65535, 65536, 42]);
        let vals = int_boundary_values(&dom);
        for expected in [
            0,
            1,
            2,
            42,
            0x7f,
            0x80,
            0xff,
            0x100,
            0x7fff,
            0x8000,
            0xffff,
            0x1_0000,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            (1 << 40) - 1,
            1 << 40,
        ] {
            assert!(
                vals.contains(&expected),
                "missing expected boundary 0x{expected:x} in {vals:?}"
            );
        }
        // Sorted and deduplicated.
        assert!(vals.windows(2).all(|w| w[0] < w[1]));

        // Full signed i64 range must not overflow min+1 / max-1 and must include negatives.
        let i64_dom = InputParamDomain {
            param_index: 0,
            param_type: DomainParamType::I64,
            min_val: i64::MIN,
            max_val: i64::MAX,
            allow_null: false,
            boundary_values: vec![-100],
        };
        let ivals = int_boundary_values(&i64_dom);
        for expected in [
            i64::MIN,
            i64::MIN + 1,
            -100,
            -2,
            -1,
            0,
            1,
            2,
            i64::MAX - 1,
            i64::MAX,
        ] {
            assert!(
                ivals.contains(&expected),
                "missing signed boundary {expected}"
            );
        }
    }

    #[test]
    fn default_u64_domain_reaches_the_top_half() {
        const SIGN: u64 = 1 << 63;
        for (min, max) in [(0, i64::MAX), (0, -1), (5, i64::MAX)] {
            let dom = u64_dom(0, min, max, vec![-1, 42]);
            assert_eq!(u64_wide_bounds(&dom), Some((min as u64, u64::MAX)));
            let vals: Vec<u64> = boundary_values_for_param(&dom)
                .into_iter()
                .map(|p| match p {
                    ConcreteParam::Int(v) => v,
                    ConcreteParam::Buf(_) => panic!("integer domain gave a buffer"),
                })
                .collect();
            for expected in [
                min as u64,
                42,
                0xffff_ffff,
                SIGN - 1,
                SIGN,
                SIGN + 1,
                u64::MAX - 1,
                u64::MAX,
            ] {
                assert!(
                    vals.contains(&expected),
                    "{min}..{max}: missing 0x{expected:x}"
                );
            }
            assert!(vals.iter().all(|&v| v >= min as u64));
            assert!(vals.windows(2).all(|w| w[0] < w[1]));

            // Random sampling also reaches the top half, not only the boundaries.
            let mut runner = proptest::test_runner::TestRunner::deterministic();
            let strat = strategy_for_param(&dom);
            let high = (0..512)
                .filter(|_| {
                    let ConcreteParam::Int(v) = strat.new_tree(&mut runner).unwrap().current()
                    else {
                        panic!("integer domain gave a buffer");
                    };
                    v > i64::MAX as u64
                })
                .count();
            assert!(
                high > 64,
                "{min}..{max}: only {high}/512 samples above i64::MAX"
            );
        }

        // A bounded `U64` domain and other integer types keep their own ranges.
        assert_eq!(u64_wide_bounds(&u64_dom(0, 0, 1 << 40, vec![])), None);
        let i64_dom = InputParamDomain {
            param_type: DomainParamType::I64,
            ..u64_dom(0, i64::MIN, i64::MAX, vec![])
        };
        assert_eq!(u64_wide_bounds(&i64_dom), None);
    }

    #[test]
    fn build_boundary_cases_full_cartesian_includes_sat_mul_pair() {
        let domain = vec![
            u64_dom(0, 0, 1 << 40, vec![0, 1, 2, 255, 65535, 65536]),
            u64_dom(1, 0, 1 << 40, vec![0, 1, 2, 255, 65535, 65536]),
        ];
        let b0 = boundary_values_for_param(&domain[0]);
        let b1 = boundary_values_for_param(&domain[1]);
        assert!(b0.len() * b1.len() <= FULL_CARTESIAN_BOUNDARY_LIMIT);

        let cases = build_boundary_cases(&domain);
        assert_eq!(cases.len(), b0.len() * b1.len());

        // Exact Track E2 counterexample pair (65536, 2) and its transpose (2, 65536) must exist.
        let target_pair = CaseInput {
            params: vec![ConcreteParam::Int(65536), ConcreteParam::Int(2)],
        };
        let transpose_pair = CaseInput {
            params: vec![ConcreteParam::Int(2), ConcreteParam::Int(65536)],
        };
        assert!(cases.contains(&target_pair));
        assert!(cases.contains(&transpose_pair));
    }

    #[test]
    fn build_boundary_cases_pairwise_fallback_covers_every_pair() {
        // 4 arguments x 16 boundary values = 65,536 > 512 -> triggers 2-way pairwise fallback.
        let domain: Vec<InputParamDomain> = (0..4)
            .map(|i| u64_dom(i, 0, 1 << 40, vec![0, 1, 2, 255, 65535, 65536]))
            .collect();
        let per_param: Vec<Vec<ConcreteParam>> =
            domain.iter().map(boundary_values_for_param).collect();
        let cases = build_boundary_cases(&domain);

        // Compact compared to 65,536 full product.
        assert!(
            cases.len() < 1024,
            "expected compact pairwise array, got {} cases",
            cases.len()
        );

        // Every pair of boundary values (b_i, b_j) for all 0 <= i < j < 4 MUST be covered.
        for i in 0..domain.len() {
            for j in (i + 1)..domain.len() {
                for bi in &per_param[i] {
                    for bj in &per_param[j] {
                        let covered = cases
                            .iter()
                            .any(|c| &c.params[i] == bi && &c.params[j] == bj);
                        assert!(
                            covered,
                            "missing pair (param {i}={bi:?}, param {j}={bj:?}) in pairwise boundary set"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn strategy_for_param_covers_full_range_and_bit_widths() {
        let dom = u64_dom(0, 0, 1 << 40, vec![0, 1, 2, 255, 65535, 65536]);
        let strat = strategy_for_param(&dom);
        let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &[0x42; 32]);
        let mut runner = TestRunner::new_with_rng(ProptestConfig::default(), rng);

        let mut tiny = 0usize;
        let mut u16_band = 0usize;
        let mut u32_band = 0usize;
        let mut high_band = 0usize;

        for _ in 0..1024 {
            let tree = strat.new_tree(&mut runner).expect("generate sample");
            let ConcreteParam::Int(v) = tree.current() else {
                panic!("expected Int");
            };
            assert!(v <= (1u64 << 40));
            if v <= 0xff {
                tiny += 1;
            } else if v <= 0xffff {
                u16_band += 1;
            } else if v <= 0xffff_ffff {
                u32_band += 1;
            } else {
                high_band += 1;
            }
        }
        assert!(tiny >= 20, "expected small values, got {tiny}");
        assert!(u16_band >= 20, "expected 16-bit values, got {u16_band}");
        assert!(u32_band >= 50, "expected 32-bit values, got {u32_band}");
        assert!(high_band >= 100, "expected >32-bit values, got {high_band}");

        // Full signed i64 domain generates negative and positive values across widths without panic.
        let signed_dom = InputParamDomain {
            param_index: 0,
            param_type: DomainParamType::I64,
            min_val: i64::MIN,
            max_val: i64::MAX,
            allow_null: false,
            boundary_values: vec![],
        };
        let sstrat = strategy_for_param(&signed_dom);
        let mut neg_small = 0usize;
        let mut pos_small = 0usize;
        let mut large_mag = 0usize;
        for _ in 0..512 {
            let tree = sstrat
                .new_tree(&mut runner)
                .expect("generate signed sample");
            let ConcreteParam::Int(bits) = tree.current() else {
                panic!("expected Int");
            };
            let v = bits as i64;
            if (-256..0).contains(&v) {
                neg_small += 1;
            } else if (0..=256).contains(&v) {
                pos_small += 1;
            } else if v.unsigned_abs() > (1u64 << 32) {
                large_mag += 1;
            }
        }
        assert!(neg_small >= 5, "expected small negatives, got {neg_small}");
        assert!(pos_small >= 5, "expected small positives, got {pos_small}");
        assert!(
            large_mag >= 100,
            "expected large magnitudes, got {large_mag}"
        );
    }

    fn int_dom(idx: u8, ty: DomainParamType, min: i64, max: i64) -> InputParamDomain {
        InputParamDomain {
            param_index: idx,
            param_type: ty,
            min_val: min,
            max_val: max,
            allow_null: false,
            boundary_values: Vec::new(),
        }
    }

    #[test]
    fn mutator_keeps_values_inside_domain_and_sign_extends_dictionary() {
        let domain = vec![int_dom(0, DomainParamType::I32, -100, 100)];
        let dict = [0xffff_fffb, 0xdead_beef, 7];
        let m = Mutator::new(&domain, &dict);
        // `-17` is the 8-bit sign extension of `0xdead_beef`'s low byte `0xef`.
        assert_eq!(m.int_dict[0], vec![7, (-17i64) as u64, (-5i64) as u64]);
        let mut rng = TestRng::from_seed(RngAlgorithm::ChaCha, &[3; 32]);
        let mut cur = CaseInput {
            params: vec![ConcreteParam::Int(0)],
        };
        let mut saw = BTreeSet::new();
        for _ in 0..2000 {
            cur = m.mutate(&mut rng, &cur);
            let ConcreteParam::Int(v) = cur.params[0] else {
                panic!("int param became a buffer");
            };
            assert!((-100..=100).contains(&(v as i64)), "{v:#x} out of domain");
            saw.insert(v as i64);
        }
        assert!(saw.contains(&-5) && saw.contains(&7));
    }

    #[test]
    fn mutator_buffers_stay_in_length_bounds_and_splice_dictionary() {
        let domain = vec![InputParamDomain {
            param_index: 0,
            param_type: DomainParamType::PtrConstBuf,
            min_val: 4,
            max_val: 16,
            allow_null: true,
            boundary_values: Vec::new(),
        }];
        let dict = [0x4c59_5345];
        let m = Mutator::new(&domain, &dict);
        let mut rng = TestRng::from_seed(RngAlgorithm::ChaCha, &[5; 32]);
        let mut cur = CaseInput {
            params: vec![ConcreteParam::Buf(Some(vec![0; 8]))],
        };
        let mut spliced = false;
        for _ in 0..4000 {
            cur = m.mutate(&mut rng, &cur);
            if let ConcreteParam::Buf(Some(b)) = &cur.params[0] {
                assert!((4..=16).contains(&b.len()), "len {}", b.len());
                spliced |= b.windows(4).any(|w| w == 0x4c59_5345u32.to_le_bytes());
            }
        }
        assert!(spliced, "dictionary value never spliced into the buffer");
    }

    /// Fake emulator pair: block 0 always, block 1 only on the magic constant,
    /// blocks `2..18` for switch cases `0..16`. The candidate optionally diverges on
    /// the magic constant.
    struct MagicSwitch {
        candidate_bug: bool,
    }

    const MAGIC: u64 = 0x1bad_cafe;

    impl PairRunner for MagicSwitch {
        fn run_pair(&mut self, input: &CaseInput) -> io::Result<(CaseTrace, CaseTrace)> {
            let ConcreteParam::Int(x) = input.params[0] else {
                return Err(io::Error::other("expected an int"));
            };
            let mut blocks = vec![0];
            if x == MAGIC {
                blocks.push(1);
            }
            if x < 16 {
                blocks.push(2 + x as u32);
            }
            let trace = |ret: u64| CaseTrace {
                status: CaseExecStatus::Ok,
                return_value: ret,
                out_buffers: Vec::new(),
                written_pages: Vec::new(),
                stub_calls: Vec::new(),
                hit_blocks: blocks.clone(),
                last_pc: 0x1000,
            };
            let cand_ret = if self.candidate_bug && x == MAGIC {
                1
            } else {
                0
            };
            Ok((trace(0), trace(cand_ret)))
        }
    }

    fn magic_init(dictionary: Vec<u64>) -> HarnessInit {
        HarnessInit {
            seed: [9; 32],
            input_domain: vec![int_dom(0, DomainParamType::U32, 0, u32::MAX as i64)],
            max_cases: 1024,
            min_block_coverage_bps: 10_000,
            total_blocks: 18,
            base_assumptions: Vec::new(),
            dictionary,
        }
    }

    #[test]
    fn greybox_dictionary_reaches_magic_constant_and_every_switch_case() {
        let dict: Vec<u64> = std::iter::once(MAGIC).chain(0..16).collect();
        let res = execute_differential_campaign(
            &magic_init(dict.clone()),
            &mut MagicSwitch {
                candidate_bug: false,
            },
        )
        .unwrap();
        assert_eq!(res.coverage.hit_blocks, 18);
        assert_eq!(res.cases_run, 1024);
        assert_eq!(res.verdict, Verdict::Pass);

        // Without the dictionary, blind sampling never hits the 32-bit magic value.
        let blind = execute_differential_campaign(
            &magic_init(Vec::new()),
            &mut MagicSwitch {
                candidate_bug: false,
            },
        )
        .unwrap();
        assert!(blind.coverage.hit_blocks < 18);
        assert_ne!(blind.verdict, Verdict::Pass);

        // A candidate that differs only behind the magic check is caught.
        let mutant = execute_differential_campaign(
            &magic_init(dict),
            &mut MagicSwitch {
                candidate_bug: true,
            },
        )
        .unwrap();
        assert_eq!(mutant.verdict, Verdict::Fail);
        let fb = mutant.fail_feedback.expect("fail feedback");
        assert_eq!(fb.observable, ObservableKind::ReturnValue);
    }

    #[test]
    fn candidate_emulator_limits_are_inconclusive_never_fail() {
        let trace = |status| CaseTrace {
            status,
            return_value: 0,
            out_buffers: Vec::new(),
            written_pages: Vec::new(),
            stub_calls: Vec::new(),
            hit_blocks: Vec::new(),
            last_pc: 0,
        };
        let ok = trace(CaseExecStatus::Ok);
        for (status, reason) in [
            (
                CaseExecStatus::UnsupportedInsn { pc: 1 },
                InconclusiveReason::UnsupportedInsn,
            ),
            (CaseExecStatus::FpSimd { pc: 1 }, InconclusiveReason::FpSimd),
            (
                CaseExecStatus::BudgetExhausted { pc: 1 },
                InconclusiveReason::BudgetExhausted,
            ),
        ] {
            assert!(matches!(
                compare_traces(&ok, &trace(status)),
                CaseOutcome::Inconclusive(r) if r == reason
            ));
        }
        // A candidate fault the target does not have is still a divergence.
        let fault = trace(CaseExecStatus::Fault {
            kind: crate::ipc::FaultKind::ReadFault,
            pc: 1,
        });
        assert!(matches!(
            compare_traces(&ok, &fault),
            CaseOutcome::Diverged(ObservableKind::Fault, _)
        ));
    }

    fn ints(c: &CaseInput) -> Vec<u64> {
        c.params
            .iter()
            .map(|p| match p {
                ConcreteParam::Int(v) => *v,
                ConcreteParam::Buf(_) => panic!("expected ints"),
            })
            .collect()
    }

    #[test]
    fn boundary_cases_run_simplest_first_and_include_sign_boundaries() {
        let domain = vec![
            u64_dom(0, 0, i64::MAX, vec![]),
            u64_dom(1, 0, i64::MAX, vec![]),
        ];
        let cases = build_boundary_cases(&domain);
        let first: Vec<Vec<u64>> = cases.iter().take(4).map(ints).collect();
        assert_eq!(first, [[0, 0], [0, 1], [1, 0], [1, 1]]);
        let firsts: BTreeSet<u64> = cases.iter().map(|c| ints(c)[0]).collect();
        for v in [
            2,
            4,
            8,
            16,
            32,
            64,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            0x7fff_ffff_ffff_ffff,
            0x8000_0000_0000_0000,
            u64::MAX,
        ] {
            assert!(firsts.contains(&v), "missing boundary {v:#x}");
        }
        // A sign-bit value appears paired with zero before any pair of large values.
        let pos = |want: [u64; 2]| cases.iter().position(|c| ints(c) == want).unwrap();
        assert!(pos([0x8000_0000, 0]) < pos([0x8000_0000, 0xffff_ffff]));

        // Every value stays inside a narrow domain.
        let narrow = vec![int_dom(0, DomainParamType::I32, -3, 70)];
        let vals: Vec<i64> = build_boundary_cases(&narrow)
            .iter()
            .map(|c| ints(c)[0] as i64)
            .collect();
        assert_eq!(&vals[..6], [0, 1, -1, 2, -2, -3]);
        assert!(vals.iter().all(|v| (-3..=70).contains(v)), "{vals:?}");
        for v in [4, 8, 16, 32, 64, 69, 70] {
            assert!(vals.contains(&v), "missing {v}");
        }
    }

    #[test]
    fn boundary_buffers_include_short_counting_buffers_within_length_bounds() {
        let dom = |min, max| InputParamDomain {
            param_index: 0,
            param_type: DomainParamType::PtrConstBuf,
            min_val: min,
            max_val: max,
            allow_null: true,
            boundary_values: Vec::new(),
        };
        let bufs = |d: InputParamDomain| -> Vec<ConcreteParam> {
            build_boundary_cases(&[d])
                .into_iter()
                .map(|c| c.params[0].clone())
                .collect()
        };
        let all = bufs(dom(0, 64));
        assert_eq!(
            all[..2],
            [
                ConcreteParam::Buf(Some(Vec::new())),
                ConcreteParam::Buf(None)
            ]
        );
        for want in [vec![0], vec![0, 1], vec![0, 1, 2, 3], (0..8).collect()] {
            assert!(
                all.contains(&ConcreteParam::Buf(Some(want.clone()))),
                "{want:?}"
            );
        }
        assert!(all.contains(&ConcreteParam::Buf(Some(vec![0xff; 64]))));

        for p in bufs(dom(3, 6)) {
            if let ConcreteParam::Buf(Some(b)) = p {
                assert!(
                    (3..=6).contains(&b.len()),
                    "length {} out of [3, 6]",
                    b.len()
                );
            }
        }
        assert!(bufs(dom(3, 6)).contains(&ConcreteParam::Buf(Some(vec![0, 1, 2, 3]))));
    }

    /// Target sign-extends the low 32 bits of `x`; the candidate zero-extends them, so
    /// they diverge exactly when bit 31 is set. The candidate stays correct for the
    /// first `arm_after` calls, so the divergence is first found by a random case.
    /// Every input, corpus case or shrink probe, is logged and checked against `domain`.
    struct SignExtension {
        domain: Vec<InputParamDomain>,
        arm_after: usize,
        log: Vec<CaseInput>,
        first_divergence: Option<usize>,
    }

    impl PairRunner for SignExtension {
        fn run_pair(&mut self, input: &CaseInput) -> io::Result<(CaseTrace, CaseTrace)> {
            for (d, p) in self.domain.iter().zip(&input.params) {
                assert!(
                    crate::shrink::param_in_domain(d, p),
                    "{p:?} left the domain"
                );
            }
            self.log.push(input.clone());
            let x = ints(input)[0];
            let sext = x as u32 as i32 as i64 as u64;
            let armed = self.log.len() > self.arm_after;
            let cand = if armed { x as u32 as u64 } else { sext };
            if sext != cand && self.first_divergence.is_none() {
                self.first_divergence = Some(self.log.len());
            }
            let trace = |ret| CaseTrace {
                status: CaseExecStatus::Ok,
                return_value: ret,
                out_buffers: Vec::new(),
                written_pages: Vec::new(),
                stub_calls: Vec::new(),
                hit_blocks: vec![0],
                last_pc: 0x4000 + (x & 0xf),
            };
            Ok((trace(sext), trace(cand)))
        }
    }

    fn one_param_init(dom: InputParamDomain) -> HarnessInit {
        HarnessInit {
            seed: [0x5c; 32],
            input_domain: vec![dom],
            max_cases: 1024,
            min_block_coverage_bps: 10_000,
            total_blocks: 1,
            base_assumptions: Vec::new(),
            dictionary: Vec::new(),
        }
    }

    #[test]
    fn random_sign_extension_failure_shrinks_to_bit_31() {
        let dom = u64_dom(0, 0, i64::MAX, vec![]);
        let init = one_param_init(dom.clone());
        let boundary = build_boundary_cases(&init.input_domain).len();
        let mut runner = SignExtension {
            domain: vec![dom],
            arm_after: boundary + 3,
            log: Vec::new(),
            first_divergence: None,
        };
        let res = execute_differential_campaign(&init, &mut runner).unwrap();
        assert_eq!(res.verdict, Verdict::Fail);
        let first = runner.first_divergence.expect("a divergence");
        let noisy = ints(&runner.log[first - 1])[0];
        assert!(first > boundary, "found by a random case");
        assert!(
            noisy.count_ones() > 1,
            "started from a noisy input: {noisy:#x}"
        );

        // `cases_run` counts boundary and seeded cases through the first divergence;
        // the shrink probes after it do not count.
        assert_eq!(res.cases_run as usize, first);
        let probes = runner.log.len() - first;
        assert!((1..=crate::shrink::MAX_SHRINK_PROBES).contains(&probes));

        let fb = res.fail_feedback.expect("fail feedback");
        assert_eq!(fb.observable, ObservableKind::ReturnValue);
        // INV-ATT-5: only the 8-byte shrunk input, never the target's return value.
        assert_eq!(fb.diverging_input, 0x8000_0000u64.to_le_bytes());
        assert_eq!(fb.target_pc, 0x4000);
    }

    /// Candidate returns the right answer except for an off-by-one at `x >= 100`.
    struct Threshold {
        domain: Vec<InputParamDomain>,
        calls: usize,
    }

    impl PairRunner for Threshold {
        fn run_pair(&mut self, input: &CaseInput) -> io::Result<(CaseTrace, CaseTrace)> {
            for (d, p) in self.domain.iter().zip(&input.params) {
                assert!(
                    crate::shrink::param_in_domain(d, p),
                    "{p:?} left the domain"
                );
            }
            self.calls += 1;
            let x = ints(input)[0];
            let trace = |ret| CaseTrace {
                status: CaseExecStatus::Ok,
                return_value: ret,
                out_buffers: Vec::new(),
                written_pages: Vec::new(),
                stub_calls: Vec::new(),
                hit_blocks: vec![0],
                last_pc: 0x4000,
            };
            Ok((trace(x / 2), trace(x / 2 + u64::from(x >= 100))))
        }
    }

    #[test]
    fn threshold_failure_shrinks_to_the_threshold_inside_the_domain() {
        for (min, max) in [(0, 1000), (37, u32::MAX as i64)] {
            let dom = int_dom(0, DomainParamType::U32, min, max);
            let init = one_param_init(dom.clone());
            let mut runner = Threshold {
                domain: vec![dom.clone()],
                calls: 0,
            };
            let res = execute_differential_campaign(&init, &mut runner).unwrap();
            assert_eq!(res.verdict, Verdict::Fail);
            let fb = res.fail_feedback.expect("fail feedback");
            assert_eq!(fb.diverging_input, 100u64.to_le_bytes(), "{min}..={max}");
            // Boundary values run by magnitude: the first `>= 100` one is `0x7f`.
            let ranked: Vec<u64> = build_boundary_cases(&[dom])
                .iter()
                .map(|c| ints(c)[0])
                .collect();
            let first = ranked.iter().position(|&v| v >= 100).unwrap() + 1;
            assert_eq!(ranked[first - 1], 0x7f);
            assert_eq!(res.cases_run as usize, first);
            assert!(runner.calls > first, "shrink probes ran");
        }
    }
}
