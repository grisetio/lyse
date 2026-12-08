#![deny(unsafe_op_in_unsafe_fn)]

//! Seeded differential harness process (`--role harness`, INV-2B-5, §7.3, INV-ATT-5).
//!
//! This is the ONLY process in Zone 2B that holds the HMAC-derived 256-bit `proptest`
//! seed. It sends strictly concrete `CaseInput` bytes to `target-emu` (FDs 3/4) and
//! `candidate-emu` (FDs 5/6), collects `CaseTrace` observables from each, compares all
//! five observable classes, aggregates target basic-block coverage, and emits stingy
//! `FailFeedback` on divergence.

use std::collections::BTreeSet;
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

/// Fixed child file descriptors inherited from the coordinator via `dup2`.
pub const FD_TARGET_TX: i32 = 3;
pub const FD_TARGET_RX: i32 = 4;
pub const FD_CAND_TX: i32 = 5;
pub const FD_CAND_RX: i32 = 6;

const MAX_SHRINK_STEPS: usize = 64;

/// Maximum Cartesian product size for emitting every combination of per-argument
/// boundary values directly. When the full product exceeds this limit, `harness`
/// falls back to a deterministic 2-way pairwise covering array plus sweeps so every
/// pair of boundary values across every pair of arguments is still tested.
const FULL_CARTESIAN_BOUNDARY_LIMIT: usize = 512;

/// Classic integer width and sign boundaries filtered to each integer argument's
/// clamped `[min, max]` domain.
const CLASSIC_INT_BOUNDARIES: &[i64] = &[
    -2,
    -1,
    0,
    1,
    2,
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
];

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
        CaseExecStatus::Fault { kind: tk, pc } => match cand.status {
            CaseExecStatus::Fault { kind: ck, .. } if tk == ck => {
                // Both faulted with the same fault class; still verify stub call sequence.
                if target.stub_calls != cand.stub_calls {
                    return CaseOutcome::Diverged(ObservableKind::StubCallSeq, pc);
                }
                return CaseOutcome::Matched;
            }
            _ => return CaseOutcome::Diverged(ObservableKind::Fault, pc),
        },
        CaseExecStatus::Ok => {}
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
fn u64_wide_bounds(dom: &InputParamDomain) -> Option<(u64, u64)> {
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

fn int_domain_bounds(dom: &InputParamDomain) -> (i64, i64) {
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
            let min_len = dom.min_val.clamp(0, 4096) as usize;
            let max_len = dom.max_val.clamp(min_len as i64, 4096) as usize;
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
            let len = dom.min_val.clamp(0, 4096) as usize;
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
            let min_len = dom.min_val.clamp(0, 4096) as usize;
            let max_len = dom.max_val.clamp(min_len as i64, 4096) as usize;
            if dom.allow_null {
                out.push(ConcreteParam::Buf(None));
            }
            out.push(ConcreteParam::Buf(Some(vec![0u8; min_len])));
            if max_len != min_len {
                out.push(ConcreteParam::Buf(Some(vec![0xffu8; max_len])));
            }
            for &bv in &dom.boundary_values {
                let len = bv.clamp(min_len as i64, max_len as i64) as usize;
                let cand = ConcreteParam::Buf(Some(vec![0x5au8; len]));
                if !out.contains(&cand) {
                    out.push(cand);
                }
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
/// boundary values, classic integer width boundaries, min/max, and NULL/empty
/// buffers (§7.3).
///
/// Emits the full Cartesian product when `product_size <= 512`, and otherwise
/// emits all-defaults/all-min/all-max, per-argument sweeps, and a complete
/// 2-way pairwise covering array so every pair of boundary values `(b_i, b_j)`
/// is always tested.
fn build_boundary_cases(domain: &[InputParamDomain]) -> Vec<CaseInput> {
    if domain.is_empty() {
        return vec![CaseInput { params: Vec::new() }];
    }
    let defaults: Vec<ConcreteParam> = domain.iter().map(default_param_value).collect();
    let per_param: Vec<Vec<ConcreteParam>> = domain.iter().map(boundary_values_for_param).collect();
    let lens: Vec<usize> = per_param.iter().map(Vec::len).collect();
    let default_indices: Vec<usize> = per_param
        .iter()
        .zip(&defaults)
        .map(|(bvals, def)| bvals.iter().position(|v| v == def).unwrap_or(0))
        .collect();

    let mut seen: BTreeSet<Vec<usize>> = BTreeSet::new();
    let mut index_rows: Vec<Vec<usize>> = Vec::new();
    let mut push_row = |row: Vec<usize>| {
        if seen.insert(row.clone()) {
            index_rows.push(row);
        }
    };

    // Always place all-defaults, all-mins, and all-maxes first for fast early failures.
    push_row(default_indices.clone());
    push_row(vec![0; domain.len()]);
    push_row(lens.iter().map(|&n| n - 1).collect());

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

fn execute_differential_campaign(
    init: &HarnessInit,
    pipes: &mut DualEmuPipes,
) -> io::Result<HarnessResult> {
    let mut sorted_domain = init.input_domain.clone();
    sorted_domain.sort_by_key(|d| d.param_index);

    let mut hit_blocks: BTreeSet<u32> = BTreeSet::new();
    let mut cases_run: u32 = 0;
    let mut unsupported_insns: u32 = 0;
    let mut fp_simd_insns: u32 = 0;
    let mut unstubbed_calls: u32 = 0;
    let mut budget_exhausted = false;
    let mut fail_feedback: Option<FailFeedback> = None;

    let mut eval_one = |input: &CaseInput, pipes: &mut DualEmuPipes| -> io::Result<CaseOutcome> {
        let (target_trace, cand_trace) = pipes.run_pair(input)?;
        for &b in &target_trace.hit_blocks {
            if b < init.total_blocks {
                hit_blocks.insert(b);
            }
        }
        Ok(compare_traces(&target_trace, &cand_trace))
    };

    // 1. Run boundary cases first (§7.3).
    let boundary_cases = build_boundary_cases(&sorted_domain);
    for case in &boundary_cases {
        match eval_one(case, pipes)? {
            CaseOutcome::Matched => {}
            CaseOutcome::Diverged(obs, target_pc) => {
                fail_feedback = Some(FailFeedback {
                    diverging_input: encode_diverging_input(case),
                    observable: obs,
                    target_pc,
                });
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

    // 2. Run `max_cases` (default 1024) proptest-generated cases strictly seeded by `init.seed`.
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

        for _ in 0..init.max_cases {
            let mut tree = tuple_strategy
                .new_tree(&mut runner)
                .map_err(|e| io::Error::other(format!("proptest generation failed: {e}")))?;
            let case = CaseInput {
                params: tree.current(),
            };
            cases_run = cases_run.saturating_add(1);

            match eval_one(&case, pipes)? {
                CaseOutcome::Matched => {}
                CaseOutcome::Diverged(mut best_obs, mut best_pc) => {
                    // Bounded proptest shrinking for a minimal diverging input (still stingy!).
                    let mut best_input = case;
                    for _ in 0..MAX_SHRINK_STEPS {
                        if !tree.simplify() {
                            break;
                        }
                        let shrunk = CaseInput {
                            params: tree.current(),
                        };
                        match eval_one(&shrunk, pipes)? {
                            CaseOutcome::Diverged(obs, pc) => {
                                best_input = shrunk;
                                best_obs = obs;
                                best_pc = pc;
                            }
                            _ => {
                                if !tree.complicate() {
                                    break;
                                }
                            }
                        }
                    }
                    fail_feedback = Some(FailFeedback {
                        diverging_input: encode_diverging_input(&best_input),
                        observable: best_obs,
                        target_pc: best_pc,
                    });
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

    let coverage = BlockCoverage {
        hit_blocks: (hit_blocks.len() as u32).min(init.total_blocks),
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
}
