#![forbid(unsafe_code)]

//! Pure-static SLEIGH p-code symbolic lifter, stage decomposer, and stage-wise mechanical inverter.
//!
//! Architecture:
//! 1. [`BvArena`] — hash-consed, algebraically simplifying fixed-width bit-vector DAG (`1..=128`
//!    bits) with first-class 256-entry [`BvNode::TableLookup`] nodes.
//! 2. [`SymVm`] — pure-static symbolic interpreter over `icicle-vm`'s SLEIGH p-code lifter
//!    (`enable_jit = false`), supporting x86-64 (SysV/Win64), AArch64 (AAPCS64), x86 (cdecl), and
//!    ARM32 (AAPCS/Thumb), SIMD & Crypto-ISA userops, concrete-table `.rodata` indexed lookups,
//!    internal/external diamond merging, and early-exit branch path constraints.
//! 3. Stage decomposer — splits execution checkpoints and DAG frontiers (`TableLookup` cuts for
//!    SPN rounds, backward unrolled-Feistel peeling) and classifies each stage into `ConstXor`,
//!    `Gf2Linear`, `SubBytes`, `Feistel`, `AffineMod`, `LaneNonlinear`, `Arx`, `FinalCompare`, or
//!    `NonInvertible`.
//! 4. Backward mechanical inverter — inverts each stage analytically (GF(2) Gaussian elimination,
//!    bijective S-box inversion, Feistel forward-`F` peel, modular affine inverse, per-lane
//!    exhaustive lookup) and falls back to connected-component CDCL bit-blasting via [`crate::sat`]
//!    for coupled nonlinear ARX stages.
//! 5. Mandatory concrete forward verification — replays recovered candidate inputs through
//!    `icicle-vm`'s pure-Rust interpreter and refuses to emit `SolveStatus::Sat` unless concrete
//!    execution reaches the requested goal.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use icicle_vm::cpu::lifter::{BlockExit, Target};
use icicle_vm::cpu::mem::{Mapping, perm};
use icicle_vm::cpu::{Config, Cpu, Environment, Exception, ExceptionCode};
use icicle_vm::{Vm, VmExit};
use lyse_proto::wire::{
    MAX_SOLVE_BUF_BYTES, MAX_SOLVE_SOLUTIONS, MAX_SOLVE_STAGES, MAX_SOLVE_TIMEOUT_MS, SolveGoal,
    SolveInputSpec, SolveMode, SolveStatus, SolveTransformRequest, SolveTransformResult,
    SolveUnknownReason, SolvedArg, StageKind, TransformStage,
};
use pcode::{Op, Value, VarNode};

use crate::abi::{AbiKind, AbiRegs, INPUT_BUF_STRIDE, STACK_SIZE};
use crate::binary::ParsedTarget;
use crate::crypto_isa;
use crate::sat::{BitBlaster, Lit, SatLimits, SatResult, SatStopReason};

// ---------------------------------------------------------------------------
// Public Entry Point
// ---------------------------------------------------------------------------

const MAX_SYM_STEPS: u32 = 400_000;
const FWD_STEP_CHUNK: u64 = 4_096;
const MAX_EXPR_DEPTH: usize = 2048;

thread_local! {
    /// Per-thread cache of initialized pure-Rust `icicle-vm` instances keyed by
    /// `(icicle_triple, sleigh_dir)` so repeated `solve_transform` calls reuse compiled SLEIGH data
    /// instead of re-parsing `.slaspec` files from disk.
    static SLEIGH_VM_CACHE: RefCell<HashMap<(&'static str, PathBuf), Vm>> =
        RefCell::new(HashMap::new());
}

fn acquire_lifter_vm(
    target: &ParsedTarget,
    sleigh_dir: &Path,
    abi_kind: AbiKind,
) -> Result<Vm, String> {
    let key = (abi_kind.icicle_triple(), sleigh_dir.to_path_buf());
    let mut vm = SLEIGH_VM_CACHE.with(|cache| cache.borrow_mut().remove(&key));
    let mut vm = match vm.take() {
        Some(mut cached) => {
            cached.reset();
            cached.code.breakpoints.clear();
            cached.set_env(());
            cached
        }
        None => {
            let mut config = Config::from_target_triple(abi_kind.icicle_triple());
            config.enable_jit = false;
            config.track_uninitialized = false;
            let mut fresh = icicle_vm::build_with_path(&config, sleigh_dir)
                .map_err(|e| format!("icicle-vm build failed: {e}"))?;
            fresh.enable_jit = false;
            fresh.enable_recompilation = false;
            crypto_isa::install_crypto_userops(&mut fresh);
            fresh
        }
    };
    map_target_segments(&mut vm, target)?;
    Ok(vm)
}

fn release_lifter_vm(vm: Vm, sleigh_dir: &Path, abi_kind: AbiKind, reusable: bool) {
    if !reusable {
        return;
    }
    let key = (abi_kind.icicle_triple(), sleigh_dir.to_path_buf());
    SLEIGH_VM_CACHE.with(|cache| {
        cache.borrow_mut().insert(key, vm);
    });
}

/// Lift `req.entry_va` from SLEIGH p-code, decompose into algebraic stages, and (in `Invert` mode)
/// invert stage by stage with mandatory forward semantic verification.
pub fn solve_transform(
    target: &ParsedTarget,
    sleigh_dir: &Path,
    req: &SolveTransformRequest,
) -> SolveTransformResult {
    let start = Instant::now();
    let timeout_ms = req.timeout_ms.clamp(1, MAX_SOLVE_TIMEOUT_MS);

    let finalize = |mut res: SolveTransformResult| -> SolveTransformResult {
        res.elapsed_ms = start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
        sanitize_result(req, res)
    };

    if req.validate().is_err() {
        return finalize(make_unknown(
            SolveStatus::Unknown,
            SolveUnknownReason::NoGoalFound,
            Vec::new(),
            0,
            0,
        ));
    }

    let Some(abi_kind) = target.abi_kind() else {
        return finalize(make_unknown(
            SolveStatus::Unsupported,
            SolveUnknownReason::UnsupportedArch,
            Vec::new(),
            0,
            0,
        ));
    };

    // Acquire cached or freshly built pure-Rust SLEIGH lifter VM (no JIT, no PROT_EXEC).
    let mut vm = match acquire_lifter_vm(target, sleigh_dir, abi_kind) {
        Ok(v) => v,
        Err(_) => {
            return finalize(make_unknown(
                SolveStatus::Unsupported,
                SolveUnknownReason::UnsupportedArch,
                Vec::new(),
                0,
                0,
            ));
        }
    };
    let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));

    let Ok(abi_regs) = AbiRegs::resolve(&vm.cpu, abi_kind) else {
        release_lifter_vm(vm, sleigh_dir, abi_kind, true);
        return finalize(make_unknown(
            SolveStatus::Unsupported,
            SolveUnknownReason::UnsupportedArch,
            Vec::new(),
            0,
            0,
        ));
    };

    // Step A: Symbolic execution over lifted SLEIGH p-code.
    let step_budget = req.max_steps.clamp(2_000, MAX_SYM_STEPS);
    let mut sym_vm = SymVm::new(
        target,
        &mut vm,
        abi_kind,
        abi_regs,
        req,
        step_budget,
        deadline,
    );
    let exec_out = match sym_vm.run() {
        Ok(out) => out,
        Err(err) => {
            let insns = sym_vm.insns_lifted;
            drop(sym_vm);
            release_lifter_vm(vm, sleigh_dir, abi_kind, true);
            let (status, reason) = match err {
                SymError::Timeout => (SolveStatus::Unknown, SolveUnknownReason::Timeout),
                SymError::InsnLimit => (SolveStatus::Unknown, SolveUnknownReason::InsnLimit),
                SymError::UnstubbedCall => {
                    (SolveStatus::Unknown, SolveUnknownReason::UnstubbedCall)
                }
                SymError::SymbolicBranch => {
                    (SolveStatus::Unknown, SolveUnknownReason::SymbolicBranch)
                }
                SymError::UnsupportedOp | SymError::DecodeError => (
                    SolveStatus::Unsupported,
                    SolveUnknownReason::UnsupportedArch,
                ),
                SymError::DagLimit => (SolveStatus::Unknown, SolveUnknownReason::NonlinearDepth),
            };
            return finalize(make_unknown(status, reason, Vec::new(), insns, 0));
        }
    };

    let insns_lifted = exec_out.insns_lifted;
    let total_sym_bytes = exec_out.total_sym_bytes;

    // Step B: Extract goal constraints + final state bytes, and decompose stages.
    let extracted = extract_goal_and_state(&mut sym_vm.arena, &exec_out, req);
    let mut stages_model = Vec::new();

    match extracted {
        ExtractedGoal::Unsat => {
            drop(sym_vm);
            release_lifter_vm(vm, sleigh_dir, abi_kind, true);
            if req.mode == SolveMode::Summary {
                return finalize(SolveTransformResult {
                    status: SolveStatus::SummaryOnly,
                    unknown_reason: SolveUnknownReason::None,
                    stages: Vec::new(),
                    solutions: Vec::new(),
                    verified_forward: false,
                    insns_lifted,
                    stages_inverted: 0,
                    elapsed_ms: 0,
                });
            }
            if matches!(req.goal, SolveGoal::Auto | SolveGoal::OutBufEq { .. })
                && exec_out.pruned_early_branch
            {
                return finalize(make_unknown(
                    SolveStatus::Unknown,
                    SolveUnknownReason::SymbolicBranch,
                    Vec::new(),
                    insns_lifted,
                    0,
                ));
            }
            finalize(SolveTransformResult {
                status: SolveStatus::Unsat,
                unknown_reason: SolveUnknownReason::None,
                stages: Vec::new(),
                solutions: Vec::new(),
                verified_forward: false,
                insns_lifted,
                stages_inverted: 0,
                elapsed_ms: 0,
            })
        }
        ExtractedGoal::NoGoal => {
            // Even without a goal, in Summary mode decompose checkpoints if we have symbolic state.
            if total_sym_bytes > 0 {
                let init_state: Vec<SymVal> = (0..total_sym_bytes)
                    .map(|i| sym_vm.arena.sym_byte(i as u32))
                    .collect();
                let mut cps = build_checkpoint_chain(&init_state, &exec_out.checkpoints, None);
                if cps.len() >= 2 {
                    stages_model = decompose_checkpoint_chain(&mut sym_vm.arena, &mut cps);
                }
            }
            drop(sym_vm);
            release_lifter_vm(vm, sleigh_dir, abi_kind, true);
            let wire_stages: Vec<TransformStage> =
                stages_model.iter().map(|s| s.meta.clone()).collect();
            if req.mode == SolveMode::Summary {
                return finalize(SolveTransformResult {
                    status: SolveStatus::SummaryOnly,
                    unknown_reason: SolveUnknownReason::None,
                    stages: wire_stages,
                    solutions: Vec::new(),
                    verified_forward: false,
                    insns_lifted,
                    stages_inverted: 0,
                    elapsed_ms: 0,
                });
            }
            finalize(make_unknown(
                SolveStatus::Unknown,
                SolveUnknownReason::NoGoalFound,
                wire_stages,
                insns_lifted,
                0,
            ))
        }
        ExtractedGoal::Target {
            final_state,
            target_bytes,
            final_compare_stage,
            auto_ret_check,
            extra_predicates,
        } => {
            let init_state: Vec<SymVal> = (0..total_sym_bytes)
                .map(|i| sym_vm.arena.sym_byte(i as u32))
                .collect();

            if !init_state.is_empty() && !final_state.is_empty() {
                let mut cps = build_checkpoint_chain(
                    &init_state,
                    &exec_out.checkpoints,
                    Some((req.entry_va, final_state.clone())),
                );
                stages_model = decompose_checkpoint_chain(&mut sym_vm.arena, &mut cps);
            }

            if let Some(fc) = final_compare_stage {
                stages_model.push(StageModel {
                    meta: fc,
                    in_state: final_state.clone(),
                    out_state: Vec::new(),
                    repr: StageRepr::FinalCompare,
                });
            }

            let wire_stages: Vec<TransformStage> =
                stages_model.iter().map(|s| s.meta.clone()).collect();

            if req.mode == SolveMode::Summary {
                drop(sym_vm);
                release_lifter_vm(vm, sleigh_dir, abi_kind, true);
                return finalize(SolveTransformResult {
                    status: SolveStatus::SummaryOnly,
                    unknown_reason: SolveUnknownReason::None,
                    stages: wire_stages,
                    solutions: Vec::new(),
                    verified_forward: false,
                    insns_lifted,
                    stages_inverted: 0,
                    elapsed_ms: 0,
                });
            }

            // Step C: Backward stage-wise mechanical inversion.
            let invert_res = if !final_state.is_empty() && extra_predicates.is_empty() {
                invert_stages(&sym_vm.arena, &stages_model, &target_bytes, deadline)
            } else {
                // Fallback: bit-blast the combined predicate directly into CDCL SAT.
                invert_predicates_sat(
                    &sym_vm.arena,
                    total_sym_bytes,
                    &final_state,
                    &target_bytes,
                    &extra_predicates,
                    deadline,
                )
            };

            let expected_sym_ret = if let InvertOutcome::Solved {
                ref input_bytes, ..
            } = invert_res
            {
                let mut memo = HashMap::new();
                let overrides = HashMap::new();
                sym_vm
                    .arena
                    .eval_concrete(exec_out.ret_val, input_bytes, &overrides, &mut memo)
                    .map(|v| (v & bit_mask(exec_out.ret_val.width())) as u64)
            } else {
                None
            };

            let abi_regs_fwd = sym_vm.abi_regs.clone();
            drop(sym_vm);

            let res = match invert_res {
                InvertOutcome::Solved {
                    input_bytes,
                    stages_inverted,
                } => {
                    let solutions = split_solutions(req, &input_bytes);
                    let has_libc = !exec_out.libc_stubs.is_empty();
                    // Mandatory concrete forward verification reusing the already-built pure-Rust
                    // `icicle-vm` interpreter (avoids re-parsing SLEIGH specs).
                    let verified = verify_forward(
                        &mut vm,
                        &abi_regs_fwd,
                        abi_kind,
                        req,
                        &solutions,
                        auto_ret_check,
                        expected_sym_ret,
                        exec_out.libc_stubs.clone(),
                        deadline,
                    );
                    release_lifter_vm(vm, sleigh_dir, abi_kind, !has_libc);
                    if verified {
                        SolveTransformResult {
                            status: SolveStatus::Sat,
                            unknown_reason: SolveUnknownReason::None,
                            stages: wire_stages,
                            solutions,
                            verified_forward: true,
                            insns_lifted,
                            stages_inverted,
                            elapsed_ms: 0,
                        }
                    } else {
                        make_unknown(
                            SolveStatus::Unknown,
                            SolveUnknownReason::NoGoalFound,
                            wire_stages,
                            insns_lifted,
                            stages_inverted,
                        )
                    }
                }
                InvertOutcome::Unsat { stages_inverted } => {
                    release_lifter_vm(vm, sleigh_dir, abi_kind, true);
                    if matches!(req.goal, SolveGoal::Auto | SolveGoal::OutBufEq { .. })
                        && exec_out.pruned_early_branch
                    {
                        make_unknown(
                            SolveStatus::Unknown,
                            SolveUnknownReason::SymbolicBranch,
                            wire_stages,
                            insns_lifted,
                            stages_inverted,
                        )
                    } else {
                        SolveTransformResult {
                            status: SolveStatus::Unsat,
                            unknown_reason: SolveUnknownReason::None,
                            stages: wire_stages,
                            solutions: Vec::new(),
                            verified_forward: false,
                            insns_lifted,
                            stages_inverted,
                            elapsed_ms: 0,
                        }
                    }
                }
                InvertOutcome::Unknown {
                    reason,
                    stages_inverted,
                } => {
                    release_lifter_vm(vm, sleigh_dir, abi_kind, true);
                    make_unknown(
                        SolveStatus::Unknown,
                        reason,
                        wire_stages,
                        insns_lifted,
                        stages_inverted,
                    )
                }
            };
            finalize(res)
        }
    }
}

fn make_unknown(
    status: SolveStatus,
    reason: SolveUnknownReason,
    stages: Vec<TransformStage>,
    insns_lifted: u32,
    stages_inverted: u16,
) -> SolveTransformResult {
    SolveTransformResult {
        status,
        unknown_reason: reason,
        stages,
        solutions: Vec::new(),
        verified_forward: false,
        insns_lifted,
        stages_inverted,
        elapsed_ms: 0,
    }
}

/// Enforce every protocol invariant required by `SolveTransformResult::validate()` and `answers(req)`.
fn sanitize_result(
    req: &SolveTransformRequest,
    mut res: SolveTransformResult,
) -> SolveTransformResult {
    res.stages.truncate(MAX_SOLVE_STAGES);
    for st in &mut res.stages {
        st.target_bytes.truncate(MAX_SOLVE_BUF_BYTES);
        let max_rank = st.in_bits.min(st.out_bits);
        if let Some(r) = st.rank
            && r > max_rank
        {
            st.rank = Some(max_rank);
        }
        if st.kind == StageKind::NonInvertible {
            st.invertible = false;
        }
        if st.table_va.is_none() {
            st.table_len = None;
            st.table_bijective = None;
        }
    }

    res.solutions.truncate(MAX_SOLVE_SOLUTIONS);
    res.solutions.retain(|s| {
        req.sym_buf_len(s.arg_idx)
            .is_some_and(|len| usize::from(len) == s.bytes.len())
            && s.bytes.len() <= MAX_SOLVE_BUF_BYTES
    });

    // Enforce mode compatibility.
    match req.mode {
        SolveMode::Summary if matches!(res.status, SolveStatus::Sat | SolveStatus::Unsat) => {
            res.status = SolveStatus::SummaryOnly;
            res.unknown_reason = SolveUnknownReason::None;
            res.solutions.clear();
            res.verified_forward = false;
        }
        SolveMode::Invert if res.status == SolveStatus::SummaryOnly => {
            res.status = SolveStatus::Unknown;
            res.unknown_reason = SolveUnknownReason::NoGoalFound;
            res.solutions.clear();
            res.verified_forward = false;
        }
        _ => {}
    }

    if res.status == SolveStatus::Sat && (res.solutions.is_empty() || !res.verified_forward) {
        res.status = SolveStatus::Unknown;
        res.unknown_reason = SolveUnknownReason::NoGoalFound;
        res.solutions.clear();
        res.verified_forward = false;
    }

    match res.status {
        SolveStatus::SummaryOnly | SolveStatus::Unsat => {
            res.unknown_reason = SolveUnknownReason::None;
            res.solutions.clear();
            res.verified_forward = false;
        }
        SolveStatus::Sat => {
            res.unknown_reason = SolveUnknownReason::None;
        }
        SolveStatus::Unknown | SolveStatus::Unsupported => {
            if res.unknown_reason == SolveUnknownReason::None {
                res.unknown_reason = SolveUnknownReason::NoGoalFound;
            }
            res.solutions.clear();
            res.verified_forward = false;
        }
    }

    res.stages_inverted = res.stages_inverted.min(res.stages.len() as u16);
    res
}

fn split_solutions(req: &SolveTransformRequest, full_bytes: &[u8]) -> Vec<SolvedArg> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    for input in &req.inputs {
        if let SolveInputSpec::SymBuf { arg_idx, len } = *input {
            let n = usize::from(len);
            let mut buf = vec![0u8; n];
            if offset < full_bytes.len() {
                let copy = n.min(full_bytes.len() - offset);
                buf[..copy].copy_from_slice(&full_bytes[offset..offset + copy]);
            }
            offset += n;
            out.push(SolvedArg {
                arg_idx,
                bytes: buf,
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Bit-Vector DAG (`BvArena`)
// ---------------------------------------------------------------------------

type NodeId = u32;

const MAX_DAG_NODES: usize = 1_500_000;

#[inline]
const fn bit_mask(width: u8) -> u128 {
    if width == 0 {
        0
    } else if width >= 128 {
        u128::MAX
    } else {
        (1u128 << width) - 1
    }
}

#[inline]
const fn sign_extend_u128(val: u128, from_w: u8, to_w: u8) -> u128 {
    if from_w == 0 {
        return 0;
    }
    let shift = 128u32.saturating_sub(from_w as u32);
    let signed = ((val << shift) as i128) >> shift;
    (signed as u128) & bit_mask(to_w)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum SymVal {
    Const { val: u128, width: u8 },
    Node { id: NodeId, width: u8 },
}

impl SymVal {
    #[inline]
    const fn konst(val: u128, width: u8) -> Self {
        Self::Const {
            val: val & bit_mask(width),
            width,
        }
    }

    #[inline]
    const fn width(self) -> u8 {
        match self {
            Self::Const { width, .. } | Self::Node { width, .. } => width,
        }
    }

    #[inline]
    const fn as_const(self) -> Option<u128> {
        match self {
            Self::Const { val, .. } => Some(val),
            Self::Node { .. } => None,
        }
    }

    #[inline]
    const fn as_node(self) -> Option<NodeId> {
        match self {
            Self::Node { id, .. } => Some(id),
            Self::Const { .. } => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum BvNode {
    SymByte(u32),
    Not(NodeId, u8),
    And(SymVal, SymVal, u8),
    Or(SymVal, SymVal, u8),
    Xor(SymVal, SymVal, u8),
    Add(SymVal, SymVal, u8),
    Sub(SymVal, SymVal, u8),
    Mul(SymVal, SymVal, u8),
    UDiv(SymVal, SymVal, u8),
    URem(SymVal, SymVal, u8),
    SDiv(SymVal, SymVal, u8),
    SRem(SymVal, SymVal, u8),
    Shl(SymVal, SymVal, u8),
    Lshr(SymVal, SymVal, u8),
    Ashr(SymVal, SymVal, u8),
    Rotl(SymVal, SymVal, u8),
    Rotr(SymVal, SymVal, u8),
    Extract {
        src: NodeId,
        lo: u8,
        width: u8,
    },
    Concat {
        lo: SymVal,
        hi: SymVal,
    },
    Zext {
        src: NodeId,
        width: u8,
    },
    Sext {
        src: NodeId,
        width: u8,
    },
    Ite {
        cond: NodeId,
        t: SymVal,
        e: SymVal,
        width: u8,
    },
    Eq(SymVal, SymVal),
    Ult(SymVal, SymVal),
    Slt(SymVal, SymVal),
    TableLookup {
        table_id: u16,
        idx: NodeId,
    },
}

#[derive(Clone)]
struct TableInfo {
    va: Option<u64>,
    len: u32,
    bytes: [u8; 256],
    bijective: bool,
    inv: [u8; 256],
}

impl TableInfo {
    fn from_bytes(va: Option<u64>, len: u32, bytes: [u8; 256]) -> Self {
        let mut seen = [false; 256];
        let mut inv = [0u8; 256];
        let mut bijective = len == 256;
        if bijective {
            for (i, &b) in bytes.iter().enumerate() {
                if seen[b as usize] {
                    bijective = false;
                    break;
                }
                seen[b as usize] = true;
                inv[b as usize] = i as u8;
            }
        }
        Self {
            va,
            len,
            bytes,
            bijective,
            inv,
        }
    }
}

struct BvArena {
    nodes: Vec<BvNode>,
    widths: Vec<u8>,
    intern: HashMap<BvNode, NodeId>,
    tables: Vec<TableInfo>,
    table_by_key: HashMap<(Option<u64>, [u8; 256]), u16>,
    overflowed: bool,
}

impl BvArena {
    fn new() -> Self {
        Self {
            nodes: Vec::with_capacity(4096),
            widths: Vec::with_capacity(4096),
            intern: HashMap::with_capacity(4096),
            tables: Vec::new(),
            table_by_key: HashMap::new(),
            overflowed: false,
        }
    }

    #[inline]
    fn node(&self, id: NodeId) -> BvNode {
        self.nodes[id as usize]
    }

    #[inline]
    fn node_width(&self, id: NodeId) -> u8 {
        self.widths[id as usize]
    }

    fn intern_node(&mut self, node: BvNode, width: u8) -> SymVal {
        if let Some(&id) = self.intern.get(&node) {
            return SymVal::Node { id, width };
        }
        if self.nodes.len() >= MAX_DAG_NODES {
            self.overflowed = true;
            return SymVal::konst(0, width);
        }
        let id = self.nodes.len() as NodeId;
        self.nodes.push(node);
        self.widths.push(width);
        self.intern.insert(node, id);
        SymVal::Node { id, width }
    }

    fn register_table(&mut self, va: Option<u64>, len: u32, bytes: [u8; 256]) -> u16 {
        let key = (va, bytes);
        if let Some(&tid) = self.table_by_key.get(&key) {
            return tid;
        }
        let tid = self.tables.len().min(usize::from(u16::MAX)) as u16;
        if usize::from(tid) == self.tables.len() {
            self.tables.push(TableInfo::from_bytes(va, len, bytes));
            self.table_by_key.insert(key, tid);
        }
        tid
    }

    fn sym_byte(&mut self, idx: u32) -> SymVal {
        self.intern_node(BvNode::SymByte(idx), 8)
    }

    fn not(&mut self, a: SymVal) -> SymVal {
        let w = a.width();
        match a {
            SymVal::Const { val, .. } => SymVal::konst(!val, w),
            SymVal::Node { id, .. } => match self.node(id) {
                BvNode::Not(inner, _) => SymVal::Node {
                    id: inner,
                    width: w,
                },
                BvNode::Ite { cond, t, e, .. }
                    if t.as_const().is_some() && e.as_const().is_some() =>
                {
                    let nt = self.not(t);
                    let ne = self.not(e);
                    self.ite(SymVal::Node { id: cond, width: 1 }, nt, ne)
                }
                _ => self.intern_node(BvNode::Not(id, w), w),
            },
        }
    }

    fn and(&mut self, mut a: SymVal, mut b: SymVal) -> SymVal {
        let w = a.width();
        debug_assert_eq!(w, b.width());
        if a.as_const().is_some() && b.as_const().is_none() {
            std::mem::swap(&mut a, &mut b);
        }
        if let (Some(ca), Some(cb)) = (a.as_const(), b.as_const()) {
            return SymVal::konst(ca & cb, w);
        }
        if a == b {
            return a;
        }
        if let Some(cb) = b.as_const() {
            let m = bit_mask(w);
            if cb == 0 {
                return SymVal::konst(0, w);
            }
            if cb == m {
                return a;
            }
            if cb == 1 && w > 1 {
                let bit0 = self.extract(a, 0, 1);
                return self.zext(bit0, w);
            }
            if let Some(aid) = a.as_node() {
                match self.node(aid) {
                    BvNode::And(x, SymVal::Const { val: c1, .. }, _) => {
                        return self.and(x, SymVal::konst(c1 & cb, w));
                    }
                    BvNode::Zext { src, .. } => {
                        let sw = self.node_width(src);
                        let sm = bit_mask(sw);
                        if (cb & sm) == sm {
                            return a;
                        }
                        let masked =
                            self.and(SymVal::Node { id: src, width: sw }, SymVal::konst(cb, sw));
                        return self.zext(masked, w);
                    }
                    BvNode::Ite { cond, t, e, .. }
                        if t.as_const().is_some() && e.as_const().is_some() =>
                    {
                        let nt = self.and(t, b);
                        let ne = self.and(e, b);
                        return self.ite(SymVal::Node { id: cond, width: 1 }, nt, ne);
                    }
                    _ => {}
                }
            }
        }
        if let (Some(aid), Some(bid)) = (a.as_node(), b.as_node())
            && aid > bid
        {
            std::mem::swap(&mut a, &mut b);
        }
        self.intern_node(BvNode::And(a, b, w), w)
    }

    fn or(&mut self, mut a: SymVal, mut b: SymVal) -> SymVal {
        let w = a.width();
        debug_assert_eq!(w, b.width());
        if a.as_const().is_some() && b.as_const().is_none() {
            std::mem::swap(&mut a, &mut b);
        }
        if let (Some(ca), Some(cb)) = (a.as_const(), b.as_const()) {
            return SymVal::konst(ca | cb, w);
        }
        if a == b {
            return a;
        }
        if let Some(cb) = b.as_const() {
            let m = bit_mask(w);
            if cb == 0 {
                return a;
            }
            if cb == m {
                return SymVal::konst(m, w);
            }
            if let Some(aid) = a.as_node() {
                match self.node(aid) {
                    BvNode::Or(x, SymVal::Const { val: c1, .. }, _) => {
                        return self.or(x, SymVal::konst(c1 | cb, w));
                    }
                    BvNode::Ite { cond, t, e, .. }
                        if t.as_const().is_some() && e.as_const().is_some() =>
                    {
                        let nt = self.or(t, b);
                        let ne = self.or(e, b);
                        return self.ite(SymVal::Node { id: cond, width: 1 }, nt, ne);
                    }
                    _ => {}
                }
            }
        }
        // Recognize rotate idiom `(x << s) | (x >> (w - s))`.
        if let (Some(aid), Some(bid)) = (a.as_node(), b.as_node()) {
            match (self.node(aid), self.node(bid)) {
                (
                    BvNode::Shl(x1, SymVal::Const { val: s1, .. }, _),
                    BvNode::Lshr(x2, SymVal::Const { val: s2, .. }, _),
                ) if x1 == x2 && s1 + s2 == u128::from(w) && s1 > 0 && s1 < u128::from(w) => {
                    return self.rotl(x1, SymVal::konst(s1, w));
                }
                (
                    BvNode::Lshr(x1, SymVal::Const { val: s1, .. }, _),
                    BvNode::Shl(x2, SymVal::Const { val: s2, .. }, _),
                ) if x1 == x2 && s1 + s2 == u128::from(w) && s1 > 0 && s1 < u128::from(w) => {
                    return self.rotr(x1, SymVal::konst(s1, w));
                }
                _ => {}
            }
            if aid > bid {
                std::mem::swap(&mut a, &mut b);
            }
        }
        self.intern_node(BvNode::Or(a, b, w), w)
    }

    fn xor(&mut self, mut a: SymVal, mut b: SymVal) -> SymVal {
        let w = a.width();
        debug_assert_eq!(w, b.width());
        if a.as_const().is_some() && b.as_const().is_none() {
            std::mem::swap(&mut a, &mut b);
        }
        if let (Some(ca), Some(cb)) = (a.as_const(), b.as_const()) {
            return SymVal::konst(ca ^ cb, w);
        }
        if a == b {
            return SymVal::konst(0, w);
        }
        if let Some(cb) = b.as_const() {
            let m = bit_mask(w);
            if cb == 0 {
                return a;
            }
            if cb == m {
                return self.not(a);
            }
            if let Some(aid) = a.as_node() {
                match self.node(aid) {
                    BvNode::Xor(x, SymVal::Const { val: c1, .. }, _) => {
                        return self.xor(x, SymVal::konst(c1 ^ cb, w));
                    }
                    BvNode::Not(inner, _) => {
                        return self.xor(
                            SymVal::Node {
                                id: inner,
                                width: w,
                            },
                            SymVal::konst((!cb) & m, w),
                        );
                    }
                    BvNode::Ite { cond, t, e, .. }
                        if t.as_const().is_some() && e.as_const().is_some() =>
                    {
                        let nt = self.xor(t, b);
                        let ne = self.xor(e, b);
                        return self.ite(SymVal::Node { id: cond, width: 1 }, nt, ne);
                    }
                    _ => {}
                }
            }
        }
        if let (Some(aid), Some(bid)) = (a.as_node(), b.as_node())
            && aid > bid
        {
            std::mem::swap(&mut a, &mut b);
        }
        self.intern_node(BvNode::Xor(a, b, w), w)
    }

    fn add(&mut self, mut a: SymVal, mut b: SymVal) -> SymVal {
        let w = a.width();
        debug_assert_eq!(w, b.width());
        if a.as_const().is_some() && b.as_const().is_none() {
            std::mem::swap(&mut a, &mut b);
        }
        if let (Some(ca), Some(cb)) = (a.as_const(), b.as_const()) {
            return SymVal::konst(ca.wrapping_add(cb), w);
        }
        if let Some(cb) = b.as_const() {
            if cb == 0 {
                return a;
            }
            if let Some(aid) = a.as_node()
                && let BvNode::Add(x, SymVal::Const { val: c1, .. }, _) = self.node(aid)
            {
                return self.add(x, SymVal::konst(c1.wrapping_add(cb), w));
            }
        }
        // Recognize rotate idiom `(x << s) + (x >> (w - s))` (e.g. AArch64 NEON `shl` + `usra`).
        if let (Some(aid), Some(bid)) = (a.as_node(), b.as_node()) {
            match (self.node(aid), self.node(bid)) {
                (
                    BvNode::Shl(x1, SymVal::Const { val: s1, .. }, _),
                    BvNode::Lshr(x2, SymVal::Const { val: s2, .. }, _),
                ) if x1 == x2 && s1 + s2 == u128::from(w) && s1 > 0 && s1 < u128::from(w) => {
                    return self.rotl(x1, SymVal::konst(s1, w));
                }
                (
                    BvNode::Lshr(x1, SymVal::Const { val: s1, .. }, _),
                    BvNode::Shl(x2, SymVal::Const { val: s2, .. }, _),
                ) if x1 == x2 && s1 + s2 == u128::from(w) && s1 > 0 && s1 < u128::from(w) => {
                    return self.rotr(x1, SymVal::konst(s1, w));
                }
                _ => {}
            }
            if aid > bid {
                std::mem::swap(&mut a, &mut b);
            }
        }
        self.intern_node(BvNode::Add(a, b, w), w)
    }

    fn sub(&mut self, a: SymVal, b: SymVal) -> SymVal {
        let w = a.width();
        debug_assert_eq!(w, b.width());
        if let (Some(ca), Some(cb)) = (a.as_const(), b.as_const()) {
            return SymVal::konst(ca.wrapping_sub(cb), w);
        }
        if a == b {
            return SymVal::konst(0, w);
        }
        if let Some(cb) = b.as_const() {
            let neg = (0u128.wrapping_sub(cb)) & bit_mask(w);
            return self.add(a, SymVal::konst(neg, w));
        }
        self.intern_node(BvNode::Sub(a, b, w), w)
    }

    fn neg(&mut self, a: SymVal) -> SymVal {
        let zero = SymVal::konst(0, a.width());
        self.sub(zero, a)
    }

    fn mul(&mut self, mut a: SymVal, mut b: SymVal) -> SymVal {
        let w = a.width();
        debug_assert_eq!(w, b.width());
        if a.as_const().is_some() && b.as_const().is_none() {
            std::mem::swap(&mut a, &mut b);
        }
        if let (Some(ca), Some(cb)) = (a.as_const(), b.as_const()) {
            return SymVal::konst(ca.wrapping_mul(cb), w);
        }
        if let Some(cb) = b.as_const() {
            if cb == 0 {
                return SymVal::konst(0, w);
            }
            if cb == 1 {
                return a;
            }
            if let Some(aid) = a.as_node() {
                match self.node(aid) {
                    BvNode::Mul(x, SymVal::Const { val: c1, .. }, _) => {
                        return self.mul(x, SymVal::konst(c1.wrapping_mul(cb), w));
                    }
                    // `zext(bit_1, w) * c == ite(bit_1, c, 0)` (used by SLEIGH `pcmpeqb` / `cmeq`).
                    BvNode::Zext { src, .. } if self.node_width(src) == 1 => {
                        return self.ite(
                            SymVal::Node { id: src, width: 1 },
                            SymVal::konst(cb, w),
                            SymVal::konst(0, w),
                        );
                    }
                    _ => {}
                }
            }
        }
        if let (Some(aid), Some(bid)) = (a.as_node(), b.as_node())
            && aid > bid
        {
            std::mem::swap(&mut a, &mut b);
        }
        self.intern_node(BvNode::Mul(a, b, w), w)
    }

    fn udiv(&mut self, a: SymVal, b: SymVal) -> SymVal {
        let w = a.width();
        if let (Some(ca), Some(cb)) = (a.as_const(), b.as_const()) {
            return SymVal::konst(ca.checked_div(cb).unwrap_or(0), w);
        }
        if b.as_const() == Some(1) {
            return a;
        }
        self.intern_node(BvNode::UDiv(a, b, w), w)
    }

    fn urem(&mut self, a: SymVal, b: SymVal) -> SymVal {
        let w = a.width();
        if let (Some(ca), Some(cb)) = (a.as_const(), b.as_const()) {
            return SymVal::konst(if cb == 0 { 0 } else { ca % cb }, w);
        }
        self.intern_node(BvNode::URem(a, b, w), w)
    }

    fn sdiv(&mut self, a: SymVal, b: SymVal) -> SymVal {
        let w = a.width();
        if let (Some(ca), Some(cb)) = (a.as_const(), b.as_const()) {
            let sa = sign_extend_u128(ca, w, 128) as i128;
            let sb = sign_extend_u128(cb, w, 128) as i128;
            let r = if sb == 0 {
                0
            } else {
                sa.wrapping_div(sb) as u128
            };
            return SymVal::konst(r, w);
        }
        self.intern_node(BvNode::SDiv(a, b, w), w)
    }

    fn srem(&mut self, a: SymVal, b: SymVal) -> SymVal {
        let w = a.width();
        if let (Some(ca), Some(cb)) = (a.as_const(), b.as_const()) {
            let sa = sign_extend_u128(ca, w, 128) as i128;
            let sb = sign_extend_u128(cb, w, 128) as i128;
            let r = if sb == 0 {
                0
            } else {
                sa.wrapping_rem(sb) as u128
            };
            return SymVal::konst(r, w);
        }
        self.intern_node(BvNode::SRem(a, b, w), w)
    }

    fn shl(&mut self, a: SymVal, b: SymVal) -> SymVal {
        let w = a.width();
        if let (Some(ca), Some(cb)) = (a.as_const(), b.as_const()) {
            let r = if cb >= u128::from(w) { 0 } else { ca << cb };
            return SymVal::konst(r, w);
        }
        if let Some(cb) = b.as_const() {
            if cb == 0 {
                return a;
            }
            if cb >= u128::from(w) {
                return SymVal::konst(0, w);
            }
        }
        if a.as_const() == Some(0) {
            return SymVal::konst(0, w);
        }
        self.intern_node(BvNode::Shl(a, b, w), w)
    }

    fn lshr(&mut self, a: SymVal, b: SymVal) -> SymVal {
        let w = a.width();
        if let (Some(ca), Some(cb)) = (a.as_const(), b.as_const()) {
            let r = if cb >= u128::from(w) { 0 } else { ca >> cb };
            return SymVal::konst(r, w);
        }
        if let Some(cb) = b.as_const() {
            if cb == 0 {
                return a;
            }
            if cb >= u128::from(w) {
                return SymVal::konst(0, w);
            }
        }
        if a.as_const() == Some(0) {
            return SymVal::konst(0, w);
        }
        self.intern_node(BvNode::Lshr(a, b, w), w)
    }

    fn ashr(&mut self, a: SymVal, b: SymVal) -> SymVal {
        let w = a.width();
        if let (Some(ca), Some(cb)) = (a.as_const(), b.as_const()) {
            let sa = sign_extend_u128(ca, w, 128) as i128;
            let sh = cb.min(u128::from(w.saturating_sub(1))) as u32;
            return SymVal::konst((sa >> sh) as u128, w);
        }
        if b.as_const() == Some(0) {
            return a;
        }
        self.intern_node(BvNode::Ashr(a, b, w), w)
    }

    fn rotl(&mut self, a: SymVal, b: SymVal) -> SymVal {
        let w = a.width();
        if let Some(cb) = b.as_const() {
            let s = (cb % u128::from(w)) as u32;
            if s == 0 {
                return a;
            }
            if let Some(ca) = a.as_const() {
                let r = ((ca << s) | (ca >> (u32::from(w) - s))) & bit_mask(w);
                return SymVal::konst(r, w);
            }
            return self.intern_node(BvNode::Rotl(a, SymVal::konst(u128::from(s), w), w), w);
        }
        self.intern_node(BvNode::Rotl(a, b, w), w)
    }

    fn rotr(&mut self, a: SymVal, b: SymVal) -> SymVal {
        let w = a.width();
        if let Some(cb) = b.as_const() {
            let s = (cb % u128::from(w)) as u32;
            if s == 0 {
                return a;
            }
            if let Some(ca) = a.as_const() {
                let r = ((ca >> s) | (ca << (u32::from(w) - s))) & bit_mask(w);
                return SymVal::konst(r, w);
            }
            return self.intern_node(BvNode::Rotr(a, SymVal::konst(u128::from(s), w), w), w);
        }
        self.intern_node(BvNode::Rotr(a, b, w), w)
    }

    fn zext(&mut self, a: SymVal, new_w: u8) -> SymVal {
        let aw = a.width();
        if new_w == aw {
            return a;
        }
        if new_w < aw {
            return self.extract(a, 0, new_w);
        }
        match a {
            SymVal::Const { val, .. } => SymVal::konst(val, new_w),
            SymVal::Node { id, .. } => match self.node(id) {
                BvNode::Zext { src, .. } => {
                    self.intern_node(BvNode::Zext { src, width: new_w }, new_w)
                }
                BvNode::Ite { cond, t, e, .. }
                    if t.as_const().is_some() && e.as_const().is_some() =>
                {
                    let zt = self.zext(t, new_w);
                    let ze = self.zext(e, new_w);
                    self.ite(SymVal::Node { id: cond, width: 1 }, zt, ze)
                }
                _ => self.intern_node(
                    BvNode::Zext {
                        src: id,
                        width: new_w,
                    },
                    new_w,
                ),
            },
        }
    }

    fn sext(&mut self, a: SymVal, new_w: u8) -> SymVal {
        let aw = a.width();
        if new_w == aw {
            return a;
        }
        if new_w < aw {
            return self.extract(a, 0, new_w);
        }
        match a {
            SymVal::Const { val, .. } => SymVal::konst(sign_extend_u128(val, aw, new_w), new_w),
            SymVal::Node { id, .. } => self.intern_node(
                BvNode::Sext {
                    src: id,
                    width: new_w,
                },
                new_w,
            ),
        }
    }

    fn extract(&mut self, a: SymVal, lo: u8, w: u8) -> SymVal {
        let aw = a.width();
        debug_assert!(lo + w <= aw);
        if lo == 0 && w == aw {
            return a;
        }
        match a {
            SymVal::Const { val, .. } => SymVal::konst(val >> lo, w),
            SymVal::Node { id, .. } => match self.node(id) {
                BvNode::Extract { src, lo: lo1, .. } => {
                    let src_w = self.node_width(src);
                    self.extract(
                        SymVal::Node {
                            id: src,
                            width: src_w,
                        },
                        lo1 + lo,
                        w,
                    )
                }
                BvNode::Zext { src, .. } => {
                    let sw = self.node_width(src);
                    if lo >= sw {
                        SymVal::konst(0, w)
                    } else if lo + w <= sw {
                        self.extract(SymVal::Node { id: src, width: sw }, lo, w)
                    } else {
                        let part = self.extract(SymVal::Node { id: src, width: sw }, lo, sw - lo);
                        self.zext(part, w)
                    }
                }
                BvNode::Sext { src, .. } if lo + w <= self.node_width(src) => {
                    let sw = self.node_width(src);
                    self.extract(SymVal::Node { id: src, width: sw }, lo, w)
                }
                BvNode::Concat { lo: lo_v, hi: hi_v } => {
                    let lw = lo_v.width();
                    if lo + w <= lw {
                        self.extract(lo_v, lo, w)
                    } else if lo >= lw {
                        self.extract(hi_v, lo - lw, w)
                    } else {
                        let p1 = self.extract(lo_v, lo, lw - lo);
                        let p2 = self.extract(hi_v, 0, lo + w - lw);
                        self.concat(p1, p2)
                    }
                }
                BvNode::Lshr(x, SymVal::Const { val: s, .. }, _) => {
                    let xw = u128::from(x.width());
                    let start = s.saturating_add(u128::from(lo));
                    if start >= xw {
                        SymVal::konst(0, w)
                    } else if start + u128::from(w) <= xw {
                        self.extract(x, start as u8, w)
                    } else {
                        let avail = (xw - start) as u8;
                        let part = self.extract(x, start as u8, avail);
                        self.zext(part, w)
                    }
                }
                BvNode::Shl(x, SymVal::Const { val: s, .. }, _) => {
                    let s = s as u8;
                    if lo >= s {
                        self.extract(x, lo - s, w)
                    } else if lo + w <= s {
                        SymVal::konst(0, w)
                    } else {
                        let ex = self.extract(x, 0, w);
                        self.shl(ex, SymVal::konst(u128::from(s - lo), w))
                    }
                }
                BvNode::Not(src, _) => {
                    let sw = self.node_width(src);
                    let e = self.extract(SymVal::Node { id: src, width: sw }, lo, w);
                    self.not(e)
                }
                BvNode::And(x, SymVal::Const { val: c, .. }, _) => {
                    let ex = self.extract(x, lo, w);
                    self.and(ex, SymVal::konst(c >> lo, w))
                }
                BvNode::Or(x, SymVal::Const { val: c, .. }, _) => {
                    let ex = self.extract(x, lo, w);
                    self.or(ex, SymVal::konst(c >> lo, w))
                }
                BvNode::Xor(x, SymVal::Const { val: c, .. }, _) => {
                    let ex = self.extract(x, lo, w);
                    self.xor(ex, SymVal::konst(c >> lo, w))
                }
                // Split wide SIMD bitwise ops into lane ops when extracting byte slices.
                BvNode::Xor(x, y, bw) if bw > 64 && w <= 8 => {
                    let ex = self.extract(x, lo, w);
                    let ey = self.extract(y, lo, w);
                    self.xor(ex, ey)
                }
                BvNode::And(x, y, bw) if bw > 64 && w <= 8 => {
                    let ex = self.extract(x, lo, w);
                    let ey = self.extract(y, lo, w);
                    self.and(ex, ey)
                }
                BvNode::Or(x, y, bw)
                    if (bw > 64 && w <= 8) || (w == 8 && lo.is_multiple_of(8) && bw <= 32) =>
                {
                    let ex = self.extract(x, lo, w);
                    let ey = self.extract(y, lo, w);
                    self.or(ex, ey)
                }
                BvNode::Ite { cond, t, e, .. }
                    if t.as_const().is_some() && e.as_const().is_some() =>
                {
                    let et = self.extract(t, lo, w);
                    let ee = self.extract(e, lo, w);
                    self.ite(SymVal::Node { id: cond, width: 1 }, et, ee)
                }
                _ => self.intern_node(
                    BvNode::Extract {
                        src: id,
                        lo,
                        width: w,
                    },
                    w,
                ),
            },
        }
    }

    fn concat(&mut self, lo: SymVal, hi: SymVal) -> SymVal {
        let lw = lo.width();
        let hw = hi.width();
        let total = lw + hw;
        if let (Some(clo), Some(chi)) = (lo.as_const(), hi.as_const()) {
            return SymVal::konst(clo | (chi << lw), total);
        }
        if hi.as_const() == Some(0) {
            return self.zext(lo, total);
        }
        // Coalesce adjacent extracts from the same source back into a single slice/node.
        if let (Some(lid), Some(hid)) = (lo.as_node(), hi.as_node()) {
            let l_src = match self.node(lid) {
                BvNode::Extract { src, lo: l0, width } => Some((src, l0, width)),
                _ => Some((lid, 0, lw)),
            };
            let h_src = match self.node(hid) {
                BvNode::Extract { src, lo: l0, width } => Some((src, l0, width)),
                _ => Some((hid, 0, hw)),
            };
            if let (Some((s1, o1, w1)), Some((s2, o2, w2))) = (l_src, h_src)
                && s1 == s2
                && o1 + w1 == o2
            {
                let sw = self.node_width(s1);
                return self.extract(SymVal::Node { id: s1, width: sw }, o1, w1 + w2);
            }
        }
        self.intern_node(BvNode::Concat { lo, hi }, total)
    }

    fn concat_bytes(&mut self, bytes: &[SymVal]) -> SymVal {
        debug_assert!(!bytes.is_empty() && bytes.len() <= 16);
        let mut acc = bytes[0];
        for &b in &bytes[1..] {
            acc = self.concat(acc, b);
        }
        acc
    }

    fn ite(&mut self, cond: SymVal, t: SymVal, e: SymVal) -> SymVal {
        let w = t.width();
        debug_assert_eq!(cond.width(), 1);
        debug_assert_eq!(w, e.width());
        if let Some(c) = cond.as_const() {
            return if c != 0 { t } else { e };
        }
        if t == e {
            return t;
        }
        if w == 1 {
            if t.as_const() == Some(1) && e.as_const() == Some(0) {
                return cond;
            }
            if t.as_const() == Some(0) && e.as_const() == Some(1) {
                return self.not(cond);
            }
            if t.as_const() == Some(1) {
                return self.or(cond, e);
            }
            if e.as_const() == Some(0) {
                return self.and(cond, t);
            }
            if t.as_const() == Some(0) {
                let nc = self.not(cond);
                return self.and(nc, e);
            }
            if e.as_const() == Some(1) {
                let nc = self.not(cond);
                return self.or(nc, t);
            }
        }
        let cid = cond.as_node().unwrap();
        if let BvNode::Not(inner, 1) = self.node(cid) {
            return self.ite(
                SymVal::Node {
                    id: inner,
                    width: 1,
                },
                e,
                t,
            );
        }
        self.intern_node(
            BvNode::Ite {
                cond: cid,
                t,
                e,
                width: w,
            },
            w,
        )
    }

    fn eq(&mut self, mut a: SymVal, mut b: SymVal) -> SymVal {
        let w = a.width();
        debug_assert_eq!(w, b.width());
        if a.as_const().is_some() && b.as_const().is_none() {
            std::mem::swap(&mut a, &mut b);
        }
        if let (Some(ca), Some(cb)) = (a.as_const(), b.as_const()) {
            return SymVal::konst(u128::from(ca == cb), 1);
        }
        if a == b {
            return SymVal::konst(1, 1);
        }
        if let Some(cb) = b.as_const() {
            if w == 1 {
                return if cb == 1 { a } else { self.not(a) };
            }
            if let Some(aid) = a.as_node() {
                match self.node(aid) {
                    BvNode::Zext { src, .. } => {
                        let sw = self.node_width(src);
                        if (cb >> sw) != 0 {
                            return SymVal::konst(0, 1);
                        }
                        return self.eq(SymVal::Node { id: src, width: sw }, SymVal::konst(cb, sw));
                    }
                    BvNode::Not(inner, _) => {
                        return self.eq(
                            SymVal::Node {
                                id: inner,
                                width: w,
                            },
                            SymVal::konst((!cb) & bit_mask(w), w),
                        );
                    }
                    BvNode::Xor(x, SymVal::Const { val: k, .. }, _) => {
                        return self.eq(x, SymVal::konst(cb ^ k, w));
                    }
                    BvNode::Add(x, SymVal::Const { val: k, .. }, _) => {
                        return self.eq(x, SymVal::konst(cb.wrapping_sub(k), w));
                    }
                    BvNode::Sub(x, y, _) if cb == 0 => {
                        return self.eq(x, y);
                    }
                    BvNode::Xor(x, y, _) if cb == 0 => {
                        return self.eq(x, y);
                    }
                    BvNode::Ite { cond, t, e, .. } => {
                        if let (Some(ct), Some(ce)) = (t.as_const(), e.as_const()) {
                            return match (ct == cb, ce == cb) {
                                (true, true) => SymVal::konst(1, 1),
                                (false, false) => SymVal::konst(0, 1),
                                (true, false) => SymVal::Node { id: cond, width: 1 },
                                (false, true) => self.not(SymVal::Node { id: cond, width: 1 }),
                            };
                        }
                    }
                    _ => {}
                }
            }
        }
        if let (Some(aid), Some(bid)) = (a.as_node(), b.as_node()) {
            if let (BvNode::Zext { src: sa, .. }, BvNode::Zext { src: sb, .. }) =
                (self.node(aid), self.node(bid))
            {
                let wa = self.node_width(sa);
                let wb = self.node_width(sb);
                if wa == wb {
                    return self.eq(
                        SymVal::Node { id: sa, width: wa },
                        SymVal::Node { id: sb, width: wb },
                    );
                }
            }
            if aid > bid {
                std::mem::swap(&mut a, &mut b);
            }
        }
        self.intern_node(BvNode::Eq(a, b), 1)
    }

    fn ult(&mut self, a: SymVal, b: SymVal) -> SymVal {
        debug_assert_eq!(a.width(), b.width());
        if let (Some(ca), Some(cb)) = (a.as_const(), b.as_const()) {
            return SymVal::konst(u128::from(ca < cb), 1);
        }
        if a == b || b.as_const() == Some(0) {
            return SymVal::konst(0, 1);
        }
        if let (Some(aid), Some(cb)) = (a.as_node(), b.as_const())
            && let BvNode::Ite { cond, t, e, .. } = self.node(aid)
            && let (Some(ct), Some(ce)) = (t.as_const(), e.as_const())
        {
            return self.ite(
                SymVal::Node { id: cond, width: 1 },
                SymVal::konst(u128::from(ct < cb), 1),
                SymVal::konst(u128::from(ce < cb), 1),
            );
        }
        if let (Some(ca), Some(bid)) = (a.as_const(), b.as_node())
            && let BvNode::Ite { cond, t, e, .. } = self.node(bid)
            && let (Some(ct), Some(ce)) = (t.as_const(), e.as_const())
        {
            return self.ite(
                SymVal::Node { id: cond, width: 1 },
                SymVal::konst(u128::from(ca < ct), 1),
                SymVal::konst(u128::from(ca < ce), 1),
            );
        }
        self.intern_node(BvNode::Ult(a, b), 1)
    }

    fn slt(&mut self, a: SymVal, b: SymVal) -> SymVal {
        let w = a.width();
        debug_assert_eq!(w, b.width());
        if let (Some(ca), Some(cb)) = (a.as_const(), b.as_const()) {
            let sa = sign_extend_u128(ca, w, 128) as i128;
            let sb = sign_extend_u128(cb, w, 128) as i128;
            return SymVal::konst(u128::from(sa < sb), 1);
        }
        if a == b {
            return SymVal::konst(0, 1);
        }
        if let (Some(aid), Some(cb)) = (a.as_node(), b.as_const())
            && let BvNode::Ite { cond, t, e, .. } = self.node(aid)
            && let (Some(ct), Some(ce)) = (t.as_const(), e.as_const())
        {
            let st = sign_extend_u128(ct, w, 128) as i128;
            let se = sign_extend_u128(ce, w, 128) as i128;
            let sb = sign_extend_u128(cb, w, 128) as i128;
            return self.ite(
                SymVal::Node { id: cond, width: 1 },
                SymVal::konst(u128::from(st < sb), 1),
                SymVal::konst(u128::from(se < sb), 1),
            );
        }
        self.intern_node(BvNode::Slt(a, b), 1)
    }

    fn table_lookup(&mut self, table_id: u16, idx: SymVal) -> SymVal {
        debug_assert_eq!(idx.width(), 8);
        match idx {
            SymVal::Const { val, .. } => {
                let b = self.tables[usize::from(table_id)].bytes[(val as usize) & 0xff];
                SymVal::konst(u128::from(b), 8)
            }
            SymVal::Node { id, .. } => {
                self.intern_node(BvNode::TableLookup { table_id, idx: id }, 8)
            }
        }
    }

    /// Evaluate `val` concretely with optional `node_overrides` (cut nodes) and `sym_bytes`.
    /// Uses an explicit heap stack and returns `None` if expression depth exceeds [`MAX_EXPR_DEPTH`].
    fn eval_concrete(
        &self,
        val: SymVal,
        sym_bytes: &[u8],
        overrides: &HashMap<NodeId, u128>,
        memo: &mut HashMap<NodeId, u128>,
    ) -> Option<u128> {
        let root_id = match val {
            SymVal::Const { val, .. } => return Some(val),
            SymVal::Node { id, width } => {
                if let Some(&v) = overrides.get(&id) {
                    return Some(v & bit_mask(width));
                }
                if let Some(&v) = memo.get(&id) {
                    return Some(v);
                }
                id
            }
        };

        enum Frame {
            Visit(NodeId, usize),
            IteBranch {
                id: NodeId,
                cond: NodeId,
                t: SymVal,
                e: SymVal,
                depth: usize,
            },
            Eval(NodeId),
        }

        let lookup = |sv: SymVal, memo: &HashMap<NodeId, u128>| -> u128 {
            match sv {
                SymVal::Const { val, .. } => val,
                SymVal::Node { id, width } => {
                    if let Some(&v) = overrides.get(&id) {
                        v & bit_mask(width)
                    } else {
                        memo[&id]
                    }
                }
            }
        };

        let mut stack = vec![Frame::Visit(root_id, 0)];
        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Visit(id, depth) => {
                    if depth > MAX_EXPR_DEPTH {
                        return None;
                    }
                    if overrides.contains_key(&id) || memo.contains_key(&id) {
                        continue;
                    }
                    let next = depth + 1;
                    match self.node(id) {
                        BvNode::Ite { cond, t, e, .. } => {
                            stack.push(Frame::IteBranch {
                                id,
                                cond,
                                t,
                                e,
                                depth,
                            });
                            stack.push(Frame::Visit(cond, next));
                        }
                        node => {
                            stack.push(Frame::Eval(id));
                            for child in node_children(node) {
                                stack.push(Frame::Visit(child, next));
                            }
                        }
                    }
                }
                Frame::IteBranch {
                    id,
                    cond,
                    t,
                    e,
                    depth,
                } => {
                    if overrides.contains_key(&id) || memo.contains_key(&id) {
                        continue;
                    }
                    let vc = lookup(SymVal::Node { id: cond, width: 1 }, memo);
                    let chosen = if vc != 0 { t } else { e };
                    match chosen {
                        SymVal::Const { val, .. } => {
                            memo.insert(id, val);
                        }
                        SymVal::Node { id: cid, width } => {
                            if let Some(&v) = overrides.get(&cid) {
                                memo.insert(id, v & bit_mask(width));
                            } else if let Some(&v) = memo.get(&cid) {
                                memo.insert(id, v);
                            } else {
                                stack.push(Frame::Eval(id));
                                stack.push(Frame::Visit(cid, depth + 1));
                            }
                        }
                    }
                }
                Frame::Eval(id) => {
                    if overrides.contains_key(&id) || memo.contains_key(&id) {
                        continue;
                    }
                    let width = self.node_width(id);
                    let m = bit_mask(width);
                    let out = match self.node(id) {
                        BvNode::SymByte(i) => {
                            u128::from(sym_bytes.get(i as usize).copied().unwrap_or(0))
                        }
                        BvNode::Not(x, w) => {
                            let vx = lookup(SymVal::Node { id: x, width: w }, memo);
                            (!vx) & m
                        }
                        BvNode::And(a, b, _) => lookup(a, memo) & lookup(b, memo),
                        BvNode::Or(a, b, _) => lookup(a, memo) | lookup(b, memo),
                        BvNode::Xor(a, b, _) => lookup(a, memo) ^ lookup(b, memo),
                        BvNode::Add(a, b, _) => lookup(a, memo).wrapping_add(lookup(b, memo)) & m,
                        BvNode::Sub(a, b, _) => lookup(a, memo).wrapping_sub(lookup(b, memo)) & m,
                        BvNode::Mul(a, b, _) => lookup(a, memo).wrapping_mul(lookup(b, memo)) & m,
                        BvNode::UDiv(a, b, _) => {
                            lookup(a, memo).checked_div(lookup(b, memo)).unwrap_or(0) & m
                        }
                        BvNode::URem(a, b, _) => {
                            let va = lookup(a, memo);
                            let vb = lookup(b, memo);
                            if vb == 0 { 0 } else { (va % vb) & m }
                        }
                        BvNode::SDiv(a, b, w) => {
                            let va = sign_extend_u128(lookup(a, memo), w, 128) as i128;
                            let vb = sign_extend_u128(lookup(b, memo), w, 128) as i128;
                            if vb == 0 {
                                0
                            } else {
                                (va.wrapping_div(vb) as u128) & m
                            }
                        }
                        BvNode::SRem(a, b, w) => {
                            let va = sign_extend_u128(lookup(a, memo), w, 128) as i128;
                            let vb = sign_extend_u128(lookup(b, memo), w, 128) as i128;
                            if vb == 0 {
                                0
                            } else {
                                (va.wrapping_rem(vb) as u128) & m
                            }
                        }
                        BvNode::Shl(a, b, w) => {
                            let va = lookup(a, memo);
                            let vb = lookup(b, memo);
                            if vb >= u128::from(w) {
                                0
                            } else {
                                (va << vb) & m
                            }
                        }
                        BvNode::Lshr(a, b, w) => {
                            let va = lookup(a, memo);
                            let vb = lookup(b, memo);
                            if vb >= u128::from(w) { 0 } else { va >> vb }
                        }
                        BvNode::Ashr(a, b, w) => {
                            let va = sign_extend_u128(lookup(a, memo), w, 128) as i128;
                            let vb = lookup(b, memo).min(u128::from(w.saturating_sub(1))) as u32;
                            ((va >> vb) as u128) & m
                        }
                        BvNode::Rotl(a, b, w) => {
                            let va = lookup(a, memo);
                            let s = (lookup(b, memo) % u128::from(w)) as u32;
                            if s == 0 {
                                va
                            } else {
                                ((va << s) | (va >> (u32::from(w) - s))) & m
                            }
                        }
                        BvNode::Rotr(a, b, w) => {
                            let va = lookup(a, memo);
                            let s = (lookup(b, memo) % u128::from(w)) as u32;
                            if s == 0 {
                                va
                            } else {
                                ((va >> s) | (va << (u32::from(w) - s))) & m
                            }
                        }
                        BvNode::Extract { src, lo, width: ew } => {
                            let sw = self.node_width(src);
                            let vx = lookup(SymVal::Node { id: src, width: sw }, memo);
                            (vx >> lo) & bit_mask(ew)
                        }
                        BvNode::Concat { lo, hi } => {
                            let vlo = lookup(lo, memo);
                            let vhi = lookup(hi, memo);
                            (vlo | (vhi << lo.width())) & m
                        }
                        BvNode::Zext { src, .. } => {
                            let sw = self.node_width(src);
                            lookup(SymVal::Node { id: src, width: sw }, memo) & m
                        }
                        BvNode::Sext { src, width: tw } => {
                            let sw = self.node_width(src);
                            let vx = lookup(SymVal::Node { id: src, width: sw }, memo);
                            sign_extend_u128(vx, sw, tw)
                        }
                        BvNode::Ite { cond, t, e, .. } => {
                            let vc = lookup(SymVal::Node { id: cond, width: 1 }, memo);
                            if vc != 0 {
                                lookup(t, memo)
                            } else {
                                lookup(e, memo)
                            }
                        }
                        BvNode::Eq(a, b) => u128::from(lookup(a, memo) == lookup(b, memo)),
                        BvNode::Ult(a, b) => u128::from(lookup(a, memo) < lookup(b, memo)),
                        BvNode::Slt(a, b) => {
                            let aw = a.width();
                            let va = sign_extend_u128(lookup(a, memo), aw, 128) as i128;
                            let vb = sign_extend_u128(lookup(b, memo), aw, 128) as i128;
                            u128::from(va < vb)
                        }
                        BvNode::TableLookup { table_id, idx } => {
                            let vi = lookup(SymVal::Node { id: idx, width: 8 }, memo) as usize;
                            u128::from(self.tables[usize::from(table_id)].bytes[vi & 0xff])
                        }
                    };
                    memo.insert(id, out);
                }
            }
        }

        Some(memo[&root_id])
    }
}

// ---------------------------------------------------------------------------
// Symbolic Register File & Memory (`SymRegs`, `SymMem`)
// ---------------------------------------------------------------------------

const REG_FILE_OFFSET: isize = 0x200 * 16;

#[inline]
fn var_byte_offset(var: VarNode) -> isize {
    REG_FILE_OFFSET + (var.id as isize) * 16 + (var.offset as isize)
}

#[derive(Clone)]
struct SymRegs {
    /// Byte-addressed register/temp space matching `icicle-cpu`'s `Regs::var_offset`.
    bytes: HashMap<isize, SymVal>,
    /// Auxiliary `Op::Arg` slots for multi-operand `PcodeOp` userops.
    args: [SymVal; 4],
    /// Return register byte offset and width, used to detect 1-byte `AL` (`bool`) returns.
    ret_reg_base: isize,
    ret_reg_size: u8,
    ret_last_write_bytes: u8,
}

impl SymRegs {
    fn new(ret_reg: VarNode) -> Self {
        Self {
            bytes: HashMap::with_capacity(256),
            args: [SymVal::konst(0, 128); 4],
            ret_reg_base: var_byte_offset(ret_reg),
            ret_reg_size: ret_reg.size,
            ret_last_write_bytes: ret_reg.size,
        }
    }

    fn note_ret_write(&mut self, base: isize, sz: usize) {
        if base == self.ret_reg_base && sz == 1 {
            self.ret_last_write_bytes = 1;
        } else if base < self.ret_reg_base + isize::from(self.ret_reg_size)
            && base + sz as isize > self.ret_reg_base
        {
            self.ret_last_write_bytes = self.ret_reg_size;
        }
    }

    fn read_byte(&self, off: isize) -> SymVal {
        self.bytes
            .get(&off)
            .copied()
            .unwrap_or_else(|| SymVal::konst(0, 8))
    }

    fn write_byte(&mut self, off: isize, val: SymVal) {
        if val == SymVal::konst(0, 8) {
            self.bytes.remove(&off);
        } else {
            self.bytes.insert(off, val);
        }
    }

    fn read_var(&self, arena: &mut BvArena, var: VarNode) -> SymVal {
        let sz = usize::from(var.size).min(16);
        if sz == 0 {
            return SymVal::konst(0, 1);
        }
        let base = var_byte_offset(var);
        let mut bs = [SymVal::konst(0, 8); 16];
        for (i, slot) in bs.iter_mut().enumerate().take(sz) {
            *slot = self.read_byte(base + i as isize);
        }
        arena.concat_bytes(&bs[..sz])
    }

    fn read_val(&self, arena: &mut BvArena, val: Value) -> SymVal {
        match val {
            Value::Var(v) => self.read_var(arena, v),
            Value::Const(c, sz) => SymVal::konst(u128::from(c), sz.min(16) * 8),
        }
    }

    fn write_var(&mut self, arena: &mut BvArena, var: VarNode, val: SymVal) {
        let sz = usize::from(var.size).min(16);
        let base = var_byte_offset(var);
        self.note_ret_write(base, sz);
        let vw = val.width();
        for i in 0..sz {
            let bit_lo = (i * 8) as u8;
            let b = if bit_lo >= vw {
                SymVal::konst(0, 8)
            } else if bit_lo + 8 <= vw {
                arena.extract(val, bit_lo, 8)
            } else {
                let part = arena.extract(val, bit_lo, vw - bit_lo);
                arena.zext(part, 8)
            };
            self.write_byte(base + i as isize, b);
        }
    }

    fn write_var_u64(&mut self, arena: &mut BvArena, var: VarNode, v: u64) {
        let w = var.size.min(16) * 8;
        self.write_var(arena, var, SymVal::konst(u128::from(v), w));
    }

    fn copy_wide(&mut self, src: Value, dst: VarNode) {
        let sz = usize::from(dst.size);
        let dst_base = var_byte_offset(dst);
        self.note_ret_write(dst_base, sz);
        match src {
            Value::Var(sv) => {
                let src_base = var_byte_offset(sv);
                let mut tmp = Vec::with_capacity(sz);
                for i in 0..sz {
                    tmp.push(self.read_byte(src_base + i as isize));
                }
                for (i, b) in tmp.into_iter().enumerate() {
                    self.write_byte(dst_base + i as isize, b);
                }
            }
            Value::Const(c, _) => {
                for i in 0..sz {
                    let byte = if i < 8 { (c >> (i * 8)) & 0xff } else { 0 };
                    self.write_byte(dst_base + i as isize, SymVal::konst(u128::from(byte), 8));
                }
            }
        }
    }
}

struct SymMem<'a> {
    target: &'a ParsedTarget,
    /// Sparse byte overlay (stack, buffers, `.data`/`.bss` writes).
    overlay: HashMap<u64, SymVal>,
    /// Optional secondary write-capture overlay used during branch probing.
    probe_overlay: Option<HashMap<u64, SymVal>>,
    /// Concrete `.rodata` slices read during execution, for `target_va` attribution.
    rodata_reads: Vec<(u64, Vec<u8>)>,
    /// Concrete `.rodata` bytes read (including 1/2-byte loads), for contiguous `target_va` lookup.
    rodata_bytes: BTreeMap<u64, u8>,
    is_big_endian: bool,
}

impl<'a> SymMem<'a> {
    fn new(target: &'a ParsedTarget, is_big_endian: bool) -> Self {
        Self {
            target,
            overlay: HashMap::with_capacity(1024),
            probe_overlay: None,
            rodata_reads: Vec::new(),
            rodata_bytes: BTreeMap::new(),
            is_big_endian,
        }
    }

    fn read_target_byte(&self, va: u64) -> Option<u8> {
        for seg in &self.target.target_segments {
            if va >= seg.va && va < seg.va.saturating_add(seg.mem_size) {
                let off = (va - seg.va) as usize;
                return Some(seg.data.get(off).copied().unwrap_or(0));
            }
        }
        None
    }

    fn is_in_rodata(&self, va: u64) -> bool {
        for (base, bytes) in &self.target.data_regions {
            if va >= *base && va < base.saturating_add(bytes.len() as u64) {
                return true;
            }
        }
        for seg in &self.target.target_segments {
            if seg.read && !seg.write && va >= seg.va && va < seg.va.saturating_add(seg.mem_size) {
                return true;
            }
        }
        false
    }

    fn read_byte(&self, va: u64) -> SymVal {
        if let Some(ref po) = self.probe_overlay
            && let Some(&v) = po.get(&va)
        {
            return v;
        }
        if let Some(&v) = self.overlay.get(&va) {
            return v;
        }
        if let Some(b) = self.read_target_byte(va) {
            return SymVal::konst(u128::from(b), 8);
        }
        SymVal::konst(0, 8)
    }

    fn write_byte(&mut self, va: u64, val: SymVal) {
        if let Some(ref mut po) = self.probe_overlay {
            po.insert(va, val);
        } else {
            self.overlay.insert(va, val);
        }
    }

    fn read_concrete_bytes(&mut self, arena: &mut BvArena, va: u64, size: usize) -> SymVal {
        let mut bs = [SymVal::konst(0, 8); 16];
        let track_ro = self.probe_overlay.is_none() && self.is_in_rodata(va);
        let mut all_const_ro = track_ro && size >= 4;
        let mut ro_buf = if all_const_ro {
            Vec::with_capacity(size)
        } else {
            Vec::new()
        };
        for i in 0..size {
            let addr = va.wrapping_add(i as u64);
            let b = self.read_byte(addr);
            if track_ro && let Some(c) = b.as_const() {
                if self.rodata_bytes.len() < 4096 {
                    self.rodata_bytes.insert(addr, c as u8);
                }
                if all_const_ro {
                    ro_buf.push(c as u8);
                }
            } else {
                all_const_ro = false;
            }
            let idx = if self.is_big_endian { size - 1 - i } else { i };
            bs[idx] = b;
        }
        if all_const_ro && !ro_buf.is_empty() && self.rodata_reads.len() < 512 {
            self.rodata_reads.push((va, ro_buf));
        }
        arena.concat_bytes(&bs[..size])
    }

    fn write_concrete_bytes(&mut self, arena: &mut BvArena, va: u64, val: SymVal, size: usize) {
        let vw = val.width();
        for i in 0..size {
            let byte_idx = if self.is_big_endian { size - 1 - i } else { i };
            let bit_lo = (byte_idx * 8) as u8;
            let b = if bit_lo >= vw {
                SymVal::konst(0, 8)
            } else if bit_lo + 8 <= vw {
                arena.extract(val, bit_lo, 8)
            } else {
                let part = arena.extract(val, bit_lo, vw - bit_lo);
                arena.zext(part, 8)
            };
            self.write_byte(va.wrapping_add(i as u64), b);
        }
    }

    fn read_slice(&self, va: u64, len: usize) -> Vec<SymVal> {
        (0..len)
            .map(|i| self.read_byte(va.wrapping_add(i as u64)))
            .collect()
    }

    /// Try to interpret a symbolic `Load` address `addr_val` as `base_va + (idx << shift)` into a
    /// concrete 256-entry (or masked smaller) table in `.rodata` or concrete `SymMem`.
    fn try_symbolic_table_load(
        &self,
        arena: &mut BvArena,
        addr_val: SymVal,
        size: usize,
    ) -> Option<SymVal> {
        if size == 0 || size > 8 {
            return None;
        }
        let (base_va, idx_8, stride, max_entries) = extract_table_addr(arena, addr_val)?;
        if usize::from(stride) < size {
            return None;
        }
        let entries = max_entries.min(256);
        let mut lane_tables = vec![[0u8; 256]; size];
        for e in 0..entries {
            let ea = base_va.wrapping_add((e as u64) * u64::from(stride));
            for (b_i, tbl) in lane_tables.iter_mut().enumerate() {
                let cell = self.read_byte(ea.wrapping_add(b_i as u64));
                let c = cell.as_const()? as u8;
                tbl[e] = c;
            }
        }
        let mut out_bytes = Vec::with_capacity(size);
        for (b_i, tbl) in lane_tables.into_iter().enumerate() {
            let va_opt = if b_i == 0 { Some(base_va) } else { None };
            let tid = arena.register_table(va_opt, entries as u32, tbl);
            out_bytes.push(arena.table_lookup(tid, idx_8));
        }
        if self.is_big_endian {
            out_bytes.reverse();
        }
        Some(arena.concat_bytes(&out_bytes))
    }
}

/// Decompose a symbolic address expression into `(base_va, idx_8bit, element_stride, max_entries)`.
fn extract_table_addr(arena: &mut BvArena, addr: SymVal) -> Option<(u64, SymVal, u8, usize)> {
    let id = addr.as_node()?;
    let (base_va, off_expr) = match arena.node(id) {
        BvNode::Add(x, SymVal::Const { val: c, .. }, _) => (c as u64, x),
        BvNode::Add(SymVal::Const { val: c, .. }, x, _) => (c as u64, x),
        _ => return None,
    };

    // Unwrap optional scaling shift (`idx << k` for k in 1..=3).
    let (inner, stride) = if let Some(oid) = off_expr.as_node() {
        match arena.node(oid) {
            BvNode::Shl(x, SymVal::Const { val: s, .. }, _) if s <= 3 => (x, 1u8 << (s as u8)),
            BvNode::Mul(x, SymVal::Const { val: m, .. }, _) if matches!(m, 2 | 4 | 8) => {
                (x, m as u8)
            }
            _ => (off_expr, 1u8),
        }
    } else {
        (off_expr, 1u8)
    };

    let (idx_8, max_entries) = extract_8bit_index(arena, inner)?;
    Some((base_va, idx_8, stride, max_entries))
}

fn extract_8bit_index(arena: &mut BvArena, expr: SymVal) -> Option<(SymVal, usize)> {
    if expr.width() <= 8 {
        let max_e = 1usize << expr.width();
        let idx8 = arena.zext(expr, 8);
        return Some((idx8, max_e));
    }
    let id = expr.as_node()?;
    match arena.node(id) {
        BvNode::Zext { src, .. } => {
            let sw = arena.node_width(src);
            if sw <= 8 {
                let idx8 = arena.zext(SymVal::Node { id: src, width: sw }, 8);
                return Some((idx8, 1usize << sw));
            }
            extract_8bit_index(arena, SymVal::Node { id: src, width: sw })
        }
        BvNode::And(x, SymVal::Const { val: mask, .. }, _) if mask <= 0xff && mask > 0 => {
            let low8 = arena.extract(x, 0, 8);
            let masked = arena.and(low8, SymVal::konst(mask, 8));
            let max_e = (mask as usize) + 1;
            Some((masked, max_e))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Pure-Static SLEIGH Symbolic VM (`SymVm`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LibcStubKind {
    Memcpy,
    Memmove,
    Memset,
    Memcmp,
    Bcmp,
}

#[derive(Clone)]
struct RawCheckpoint {
    callee_va: u64,
    bytes: Vec<SymVal>,
}

#[derive(Clone)]
struct SymExecOutput {
    ret_val: SymVal,
    ret_last_write_bytes: u8,
    path_constraints: Vec<SymVal>,
    pruned_early_branch: bool,
    checkpoints: Vec<RawCheckpoint>,
    final_buf_bytes: HashMap<u8, Vec<SymVal>>,
    rodata_reads: Vec<(u64, Vec<u8>)>,
    rodata_bytes: BTreeMap<u64, u8>,
    total_sym_bytes: usize,
    insns_lifted: u32,
    libc_stubs: HashMap<u64, LibcStubKind>,
}

#[derive(Debug, Clone, Copy)]
enum SymError {
    Timeout,
    InsnLimit,
    UnstubbedCall,
    SymbolicBranch,
    UnsupportedOp,
    DecodeError,
    DagLimit,
}

#[derive(Clone, Copy)]
struct CallFrame {
    callee_va: u64,
    active_buf_va: Option<u64>,
}

#[derive(Clone)]
struct CodeRanges(Vec<(u64, u64)>);

impl CodeRanges {
    fn new(mut ranges: Vec<(u64, u64)>) -> Self {
        ranges.retain(|&(lo, hi)| lo < hi);
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (lo, hi) in ranges {
            if let Some(last) = merged.last_mut()
                && lo <= last.1
            {
                last.1 = last.1.max(hi);
            } else {
                merged.push((lo, hi));
            }
        }
        Self(merged)
    }

    fn contains(&self, va: u64) -> bool {
        let idx = self.0.partition_point(|&(lo, _)| lo <= va);
        idx > 0 && va < self.0[idx - 1].1
    }
}

struct SymVm<'a> {
    vm: &'a mut Vm,
    abi_kind: AbiKind,
    abi_regs: AbiRegs,
    req: &'a SolveTransformRequest,
    arena: BvArena,
    regs: SymRegs,
    mem: SymMem<'a>,
    closure: CodeRanges,
    userop_names: Vec<String>,
    libc_stubs: HashMap<u64, LibcStubKind>,
    call_stack: Vec<CallFrame>,
    checkpoints: Vec<RawCheckpoint>,
    path_constraints: Vec<SymVal>,
    pruned_early_branch: bool,
    all_bufs: HashMap<u8, (u64, usize)>,
    total_sym_bytes: usize,
    active_state_va: Option<u64>,
    step_budget: u32,
    steps_taken: u32,
    last_deadline_check: u32,
    insns_lifted: u32,
    deadline: Instant,
    isa_mode: u8,
}

impl<'a> SymVm<'a> {
    fn new(
        target: &'a ParsedTarget,
        vm: &'a mut Vm,
        abi_kind: AbiKind,
        abi_regs: AbiRegs,
        req: &'a SolveTransformRequest,
        step_budget: u32,
        deadline: Instant,
    ) -> Self {
        let userop_names: Vec<String> = vm
            .cpu
            .arch
            .sleigh
            .get_user_ops()
            .map(str::to_string)
            .collect();
        let is_big_endian = vm.cpu.arch.sleigh.big_endian;
        let closure = CodeRanges::new(target.closure_code_ranges.clone());
        let libc_stubs = discover_libc_stubs(target);

        let mut arena = BvArena::new();
        let mut regs = SymRegs::new(abi_regs.ret_reg);
        let mut mem = SymMem::new(target, is_big_endian);

        let mut sym_bufs = Vec::new();
        let mut all_bufs = HashMap::new();
        let mut total_sym_bytes = 0usize;

        // Assign argument values and initialize symbolic / concrete input buffers.
        let max_arg_idx = req
            .inputs
            .iter()
            .map(|i| usize::from(i.arg_idx()))
            .max()
            .map_or(0, |m| m + 1);
        let mut arg_vals = vec![0u64; max_arg_idx];

        for input in &req.inputs {
            match input {
                SolveInputSpec::SymBuf { arg_idx, len } => {
                    let va = abi_kind.input_buf_base() + u64::from(*arg_idx) * INPUT_BUF_STRIDE;
                    let n = usize::from(*len);
                    for i in 0..n {
                        let sb = arena.sym_byte((total_sym_bytes + i) as u32);
                        mem.write_byte(va + i as u64, sb);
                    }
                    total_sym_bytes += n;
                    sym_bufs.push((*arg_idx, va, n));
                    all_bufs.insert(*arg_idx, (va, n));
                    arg_vals[usize::from(*arg_idx)] = va;
                }
                SolveInputSpec::ConstU64 { arg_idx, val } => {
                    arg_vals[usize::from(*arg_idx)] = *val;
                }
                SolveInputSpec::ConstBuf { arg_idx, bytes } => {
                    let va = abi_kind.input_buf_base() + u64::from(*arg_idx) * INPUT_BUF_STRIDE;
                    for (i, &b) in bytes.iter().enumerate() {
                        mem.write_byte(va + i as u64, SymVal::konst(u128::from(b), 8));
                    }
                    all_bufs.insert(*arg_idx, (va, bytes.len()));
                    arg_vals[usize::from(*arg_idx)] = va;
                }
            }
        }

        // Also map an output buffer if `OutBufEq` targets an arg_idx not listed in `inputs`.
        if let SolveGoal::OutBufEq { arg_idx, bytes } = &req.goal
            && !all_bufs.contains_key(arg_idx)
        {
            let va = abi_kind.input_buf_base() + u64::from(*arg_idx) * INPUT_BUF_STRIDE;
            for i in 0..bytes.len() {
                mem.write_byte(va + i as u64, SymVal::konst(0, 8));
            }
            all_bufs.insert(*arg_idx, (va, bytes.len()));
            if usize::from(*arg_idx) >= arg_vals.len() {
                arg_vals.resize(usize::from(*arg_idx) + 1, 0);
            }
            arg_vals[usize::from(*arg_idx)] = va;
        }

        // Initialize registers & stack frame matching `AbiRegs::setup_call`.
        setup_sym_call(&mut arena, &mut regs, &mut mem, &abi_regs, &arg_vals);

        let active_state_va = sym_bufs.first().map(|&(_, va, _)| va);
        let isa_mode = if abi_kind == AbiKind::Arm32Aapcs && (req.entry_va & 1) == 1 {
            1
        } else {
            0
        };

        Self {
            vm,
            abi_kind,
            abi_regs,
            req,
            arena,
            regs,
            mem,
            closure,
            userop_names,
            libc_stubs,
            call_stack: Vec::new(),
            checkpoints: Vec::new(),
            path_constraints: Vec::new(),
            pruned_early_branch: false,
            all_bufs,
            total_sym_bytes,
            active_state_va,
            step_budget,
            steps_taken: 0,
            last_deadline_check: 0,
            insns_lifted: 0,
            deadline,
            isa_mode,
        }
    }

    fn run(&mut self) -> Result<SymExecOutput, SymError> {
        let mut pc = match self.abi_kind {
            AbiKind::Arm32Aapcs => (self.req.entry_va & !1) & 0xffff_ffff,
            AbiKind::X86Cdecl => self.req.entry_va & 0xffff_ffff,
            _ => self.req.entry_va,
        };
        let sentinel = self.abi_kind.return_sentinel_va();

        // Lift entry block and run until return to sentinel.
        let mut block_id = self.lift_block_id(pc)?;
        let mut prev_block_start = pc;

        loop {
            if self.arena.overflowed {
                return Err(SymError::DagLimit);
            }
            if self.steps_taken >= self.step_budget {
                return Err(SymError::InsnLimit);
            }
            if self.steps_taken.saturating_sub(self.last_deadline_check) >= 128 {
                self.last_deadline_check = self.steps_taken;
                if Instant::now() >= self.deadline {
                    return Err(SymError::Timeout);
                }
            }

            let block = self.vm.code.blocks[block_id].clone();
            self.exec_pcode_block(&block.pcode)?;
            if self.arena.overflowed {
                return Err(SymError::DagLimit);
            }

            match block.exit {
                BlockExit::Jump { target } => match target {
                    Target::Internal(id) => {
                        block_id = id;
                    }
                    Target::External(val) => {
                        let next_pc = self.eval_pc_target(val)?;
                        if next_pc == sentinel {
                            break;
                        }
                        if next_pc <= prev_block_start {
                            self.maybe_record_loop_checkpoint();
                        }
                        // Tail-call to libc stub or external address check.
                        if let Some(&stub) = self.libc_stubs.get(&next_pc) {
                            let ret_pc = self.exec_libc_stub(stub)?;
                            if ret_pc == sentinel {
                                break;
                            }
                            pc = ret_pc;
                            prev_block_start = pc;
                            block_id = self.lift_block_id(pc)?;
                            continue;
                        }
                        if !self.closure.0.is_empty() && !self.closure.contains(next_pc) {
                            return Err(SymError::UnstubbedCall);
                        }
                        pc = next_pc;
                        prev_block_start = pc;
                        block_id = self.lift_block_id(pc)?;
                    }
                    Target::Invalid(_, _) => return Err(SymError::DecodeError),
                },
                BlockExit::Call {
                    target,
                    fallthrough,
                } => {
                    let target_pc = self.eval_pc_target(target)?;
                    if target_pc == sentinel {
                        break;
                    }
                    if let Some(&stub) = self.libc_stubs.get(&target_pc) {
                        let ret_pc = self.exec_libc_stub(stub)?;
                        if ret_pc == sentinel {
                            break;
                        }
                        pc = ret_pc;
                        prev_block_start = pc;
                        block_id = self.lift_block_id(pc)?;
                        continue;
                    }
                    if !self.closure.0.is_empty() && !self.closure.contains(target_pc) {
                        return Err(SymError::UnstubbedCall);
                    }
                    if self.call_stack.len() >= 32 {
                        return Err(SymError::InsnLimit);
                    }
                    let call_buf_va = self.detect_call_state_buf();
                    self.record_state_checkpoint(target_pc, call_buf_va);
                    self.call_stack.push(CallFrame {
                        callee_va: target_pc,
                        active_buf_va: call_buf_va,
                    });
                    let _ = fallthrough;
                    pc = target_pc;
                    prev_block_start = pc;
                    block_id = self.lift_block_id(pc)?;
                }
                BlockExit::Return { target } => {
                    let ret_pc = self.eval_pc_target(target)?;
                    if let Some(frame) = self.call_stack.pop() {
                        self.record_state_checkpoint(frame.callee_va, frame.active_buf_va);
                    }
                    if ret_pc == sentinel {
                        break;
                    }
                    pc = ret_pc;
                    prev_block_start = pc;
                    block_id = self.lift_block_id(pc)?;
                }
                BlockExit::Branch {
                    cond,
                    target,
                    fallthrough,
                } => {
                    let cval = self.regs.read_val(&mut self.arena, cond);
                    let cond_bit = self.as_bool_bit(cval);
                    if let Some(c) = cond_bit.as_const() {
                        let chosen = if c != 0 { target } else { fallthrough };
                        match chosen {
                            Target::Internal(id) => {
                                block_id = id;
                            }
                            Target::External(val) => {
                                let next_pc = self.eval_pc_target(val)?;
                                if next_pc == sentinel {
                                    break;
                                }
                                if next_pc <= prev_block_start {
                                    self.maybe_record_loop_checkpoint();
                                }
                                pc = next_pc;
                                prev_block_start = pc;
                                block_id = self.lift_block_id(pc)?;
                            }
                            Target::Invalid(_, _) => return Err(SymError::DecodeError),
                        }
                    } else {
                        // Symbolic branch: try internal diamond merge, short external diamond
                        // merge, or early-exit path constraint selection.
                        match self.handle_symbolic_branch(cond_bit, target, fallthrough)? {
                            BranchResolution::ContinueBlock(next_id) => {
                                block_id = next_id;
                            }
                            BranchResolution::ContinuePc(next_pc) => {
                                if next_pc == sentinel {
                                    break;
                                }
                                pc = next_pc;
                                prev_block_start = pc;
                                block_id = self.lift_block_id(pc)?;
                            }
                            BranchResolution::Finished => {
                                break;
                            }
                        }
                    }
                }
            }
        }

        let ret_val = self.regs.read_var(&mut self.arena, self.abi_regs.ret_reg);
        let ret_last_write_bytes = self.regs.ret_last_write_bytes;
        let mut final_buf_bytes = HashMap::new();
        for (&arg_idx, &(va, len)) in &self.all_bufs {
            final_buf_bytes.insert(arg_idx, self.mem.read_slice(va, len));
        }

        Ok(SymExecOutput {
            ret_val,
            ret_last_write_bytes,
            path_constraints: self.path_constraints.clone(),
            pruned_early_branch: self.pruned_early_branch,
            checkpoints: self.checkpoints.clone(),
            final_buf_bytes,
            rodata_reads: self.mem.rodata_reads.clone(),
            rodata_bytes: self.mem.rodata_bytes.clone(),
            total_sym_bytes: self.total_sym_bytes,
            insns_lifted: self.insns_lifted,
            libc_stubs: self.libc_stubs.clone(),
        })
    }

    fn lift_block_id(&mut self, addr: u64) -> Result<usize, SymError> {
        let (clean_addr, mode) = if self.abi_kind == AbiKind::Arm32Aapcs {
            (addr & !1, self.isa_mode)
        } else {
            (addr, 0)
        };
        self.vm.cpu.set_isa_mode(mode);
        let key = self.vm.cpu.get_block_key(clean_addr);
        if let Some(group) = self.vm.code.map.get(&key) {
            return Ok(group.blocks.0);
        }
        let group = self
            .vm
            .lift(clean_addr)
            .map_err(|_| SymError::DecodeError)?;
        Ok(group.blocks.0)
    }

    fn eval_pc_target(&mut self, val: Value) -> Result<u64, SymError> {
        let sv = self.regs.read_val(&mut self.arena, val);
        let Some(c) = sv.as_const() else {
            return Err(SymError::SymbolicBranch);
        };
        let raw = c as u64;
        match self.abi_kind {
            AbiKind::Arm32Aapcs => {
                let raw32 = raw & 0xffff_ffff;
                if raw32 == self.abi_kind.return_sentinel_va() {
                    Ok(raw32)
                } else {
                    self.isa_mode = (raw32 & 1) as u8;
                    Ok(raw32 & !1)
                }
            }
            AbiKind::X86Cdecl => Ok(raw & 0xffff_ffff),
            _ => Ok(raw),
        }
    }

    fn as_bool_bit(&mut self, v: SymVal) -> SymVal {
        if v.width() == 1 {
            return v;
        }
        let zero = SymVal::konst(0, v.width());
        let is_zero = self.arena.eq(v, zero);
        self.arena.not(is_zero)
    }

    fn exec_pcode_block(&mut self, block: &pcode::Block) -> Result<(), SymError> {
        let reg_pc = self.vm.cpu.arch.reg_pc;
        let reg_next_pc = self.vm.cpu.arch.reg_next_pc;

        for stmt in &block.instructions {
            self.steps_taken = self.steps_taken.saturating_add(1);
            if self.steps_taken >= self.step_budget {
                return Err(SymError::InsnLimit);
            }
            let out = stmt.output;
            let [a, b] = stmt.inputs.get();

            match stmt.op {
                Op::InstructionMarker => {
                    let insn_va = a.as_u64();
                    let insn_len = b.as_u64();
                    self.insns_lifted = self.insns_lifted.saturating_add(1);
                    if !reg_pc.is_invalid() {
                        self.regs.write_var_u64(&mut self.arena, reg_pc, insn_va);
                    }
                    if !reg_next_pc.is_invalid() {
                        self.regs.write_var_u64(
                            &mut self.arena,
                            reg_next_pc,
                            insn_va.wrapping_add(insn_len),
                        );
                    }
                }
                Op::Copy => {
                    if out.size > 16 {
                        self.regs.copy_wide(a, out);
                    } else {
                        let va = self.regs.read_val(&mut self.arena, a);
                        self.regs.write_var(&mut self.arena, out, va);
                    }
                }
                Op::ZeroExtend => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let w = out.size.min(16) * 8;
                    let res = self.arena.zext(va, w);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::SignExtend => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let w = out.size.min(16) * 8;
                    let res = self.arena.sext(va, w);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::Subpiece(off) => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let w = out.size.min(16) * 8;
                    let lo = off.saturating_mul(8);
                    let res = if lo + w <= va.width() {
                        self.arena.extract(va, lo, w)
                    } else {
                        let shifted = self
                            .arena
                            .lshr(va, SymVal::konst(u128::from(lo), va.width()));
                        self.arena.zext(shifted, w)
                    };
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntAdd => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let res = self.arena.add(va, vb);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntSub => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let res = self.arena.sub(va, vb);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntMul => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let res = self.arena.mul(va, vb);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntDiv => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let res = self.arena.udiv(va, vb);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntSignedDiv => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let res = self.arena.sdiv(va, vb);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntRem => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let res = self.arena.urem(va, vb);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntSignedRem => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let res = self.arena.srem(va, vb);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntAnd => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let res = self.arena.and(va, vb);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntOr => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let res = self.arena.or(va, vb);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntXor => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let res = self.arena.xor(va, vb);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntNot => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let res = self.arena.not(va);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntNegate => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let res = self.arena.neg(va);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntLeft => {
                    let w = out.size.min(16) * 8;
                    let va = self.regs.read_val(&mut self.arena, a);
                    let va = self.arena.zext(va, w);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let vb = self.arena.zext(vb, w);
                    let res = self.arena.shl(va, vb);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntRight => {
                    let w = out.size.min(16) * 8;
                    let va = self.regs.read_val(&mut self.arena, a);
                    let va = self.arena.zext(va, w);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let vb = self.arena.zext(vb, w);
                    let res = self.arena.lshr(va, vb);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntSignedRight => {
                    let w = out.size.min(16) * 8;
                    let va = self.regs.read_val(&mut self.arena, a);
                    let va = self.arena.sext(va, w);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let vb = self.arena.zext(vb, w);
                    let res = self.arena.ashr(va, vb);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntRotateLeft => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let res = self.arena.rotl(va, vb);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntRotateRight => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let res = self.arena.rotr(va, vb);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntEqual => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let bit = self.arena.eq(va, vb);
                    let res = self.arena.zext(bit, 8);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntNotEqual => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let eq = self.arena.eq(va, vb);
                    let ne = self.arena.not(eq);
                    let res = self.arena.zext(ne, 8);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntLess => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let bit = self.arena.ult(va, vb);
                    let res = self.arena.zext(bit, 8);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntLessEqual => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let gt = self.arena.ult(vb, va);
                    let le = self.arena.not(gt);
                    let res = self.arena.zext(le, 8);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntSignedLess => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let bit = self.arena.slt(va, vb);
                    let res = self.arena.zext(bit, 8);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntSignedLessEqual => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let gt = self.arena.slt(vb, va);
                    let le = self.arena.not(gt);
                    let res = self.arena.zext(le, 8);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntCarry => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let sum = self.arena.add(va, vb);
                    let bit = self.arena.ult(sum, va);
                    let res = self.arena.zext(bit, 8);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntSignedCarry => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let w = va.width();
                    let sum = self.arena.add(va, vb);
                    let x1 = self.arena.xor(va, sum);
                    let x2 = self.arena.xor(vb, sum);
                    let both = self.arena.and(x1, x2);
                    let bit = self.arena.extract(both, w - 1, 1);
                    let res = self.arena.zext(bit, 8);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntSignedBorrow => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let w = va.width();
                    let diff = self.arena.sub(va, vb);
                    let x1 = self.arena.xor(va, vb);
                    let x2 = self.arena.xor(va, diff);
                    let both = self.arena.and(x1, x2);
                    let bit = self.arena.extract(both, w - 1, 1);
                    let res = self.arena.zext(bit, 8);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::IntCountOnes => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let ow = out.size.min(16) * 8;
                    if let Some(ca) = va.as_const() {
                        self.regs.write_var(
                            &mut self.arena,
                            out,
                            SymVal::konst(u128::from(ca.count_ones()), ow),
                        );
                    } else {
                        let mut acc = SymVal::konst(0, ow);
                        for bit_i in 0..va.width() {
                            let bit = self.arena.extract(va, bit_i, 1);
                            let z = self.arena.zext(bit, ow);
                            acc = self.arena.add(acc, z);
                        }
                        self.regs.write_var(&mut self.arena, out, acc);
                    }
                }
                Op::IntCountLeadingZeroes => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let ow = out.size.min(16) * 8;
                    let aw = va.width();
                    if let Some(ca) = va.as_const() {
                        let clz = if ca == 0 {
                            u32::from(aw)
                        } else {
                            ca.leading_zeros().saturating_sub(128 - u32::from(aw))
                        };
                        self.regs.write_var(
                            &mut self.arena,
                            out,
                            SymVal::konst(u128::from(clz), ow),
                        );
                    } else {
                        let mut acc = SymVal::konst(u128::from(aw), ow);
                        for bit_i in 0..aw {
                            let bit = self.arena.extract(va, bit_i, 1);
                            let idx = SymVal::konst(u128::from(aw - 1 - bit_i), ow);
                            acc = self.arena.ite(bit, idx, acc);
                        }
                        self.regs.write_var(&mut self.arena, out, acc);
                    }
                }
                Op::BoolAnd => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let ba = self.as_bool_bit(va);
                    let bb = self.as_bool_bit(vb);
                    let bit = self.arena.and(ba, bb);
                    let res = self.arena.zext(bit, 8);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::BoolOr => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let ba = self.as_bool_bit(va);
                    let bb = self.as_bool_bit(vb);
                    let bit = self.arena.or(ba, bb);
                    let res = self.arena.zext(bit, 8);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::BoolXor => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let ba = self.as_bool_bit(va);
                    let bb = self.as_bool_bit(vb);
                    let bit = self.arena.xor(ba, bb);
                    let res = self.arena.zext(bit, 8);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::BoolNot => {
                    let va = self.regs.read_val(&mut self.arena, a);
                    let ba = self.as_bool_bit(va);
                    let bit = self.arena.not(ba);
                    let res = self.arena.zext(bit, 8);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::Select(cond_var) => {
                    let cv = self
                        .regs
                        .read_var(&mut self.arena, VarNode::new(cond_var, 1));
                    let cb = self.as_bool_bit(cv);
                    let va = self.regs.read_val(&mut self.arena, a);
                    let vb = self.regs.read_val(&mut self.arena, b);
                    let res = self.arena.ite(cb, va, vb);
                    self.regs.write_var(&mut self.arena, out, res);
                }
                Op::Load(mem_id) => {
                    let _ = mem_id;
                    let addr_val = self.regs.read_val(&mut self.arena, a);
                    let sz = usize::from(out.size);
                    if let Some(addr_c) = addr_val.as_const() {
                        let addr = addr_c as u64;
                        if sz <= 16 {
                            let val = self.mem.read_concrete_bytes(&mut self.arena, addr, sz);
                            self.regs.write_var(&mut self.arena, out, val);
                        } else {
                            let base = var_byte_offset(out);
                            for i in 0..sz {
                                let b = self.mem.read_byte(addr.wrapping_add(i as u64));
                                self.regs.write_byte(base + i as isize, b);
                            }
                        }
                    } else if let Some(tbl_val) =
                        self.mem
                            .try_symbolic_table_load(&mut self.arena, addr_val, sz)
                    {
                        self.regs.write_var(&mut self.arena, out, tbl_val);
                    } else {
                        return Err(SymError::SymbolicBranch);
                    }
                }
                Op::Store(mem_id) => {
                    let _ = mem_id;
                    let addr_val = self.regs.read_val(&mut self.arena, a);
                    let Some(addr_c) = addr_val.as_const() else {
                        return Err(SymError::SymbolicBranch);
                    };
                    let addr = addr_c as u64;
                    let sz = usize::from(b.size());
                    if sz <= 16 {
                        let val = self.regs.read_val(&mut self.arena, b);
                        self.mem
                            .write_concrete_bytes(&mut self.arena, addr, val, sz);
                    } else if let Value::Var(bv) = b {
                        let src_base = var_byte_offset(bv);
                        for i in 0..sz {
                            let byte = self.regs.read_byte(src_base + i as isize);
                            self.mem.write_byte(addr.wrapping_add(i as u64), byte);
                        }
                    }
                }
                Op::Arg(slot) => {
                    let val = self.regs.read_val(&mut self.arena, a);
                    let z = self.arena.zext(val, 128);
                    if usize::from(slot) < self.regs.args.len() {
                        self.regs.args[usize::from(slot)] = z;
                    }
                }
                Op::PcodeOp(op_id) => {
                    self.exec_userop(op_id, out, [a, b])?;
                }
                Op::Hook(_) | Op::HookIf(_) => {}
                Op::Exception | Op::Invalid => return Err(SymError::UnsupportedOp),
                _ => return Err(SymError::UnsupportedOp),
            }
        }
        Ok(())
    }

    fn exec_userop(&mut self, op_id: u16, dst: VarNode, args: [Value; 2]) -> Result<(), SymError> {
        let name = self
            .userop_names
            .get(usize::from(op_id))
            .cloned()
            .unwrap_or_default();
        let name = name.as_str();

        match name {
            "LOCK" | "UNLOCK" => Ok(()),
            "rdtsc" => {
                self.regs.write_var_u64(&mut self.arena, dst, 0);
                Ok(())
            }
            "cpuid"
            | "cpuid_basic_info"
            | "cpuid_Version_info"
            | "cpuid_Extended_Feature_Enumeration_info" => {
                self.regs
                    .write_var(&mut self.arena, dst, SymVal::konst(0, dst.size.min(16) * 8));
                Ok(())
            }
            "pshuflw" | "pshufhw" => {
                let count = self.regs.args[0].as_const().unwrap_or(0) as u64;
                let src_lo = self.regs.read_val(&mut self.arena, args[1].slice(0, 8));
                let src_hi = self.regs.read_val(&mut self.arena, args[1].slice(8, 8));
                let (target_half, keep_half, is_lo) = if name == "pshuflw" {
                    (src_lo, src_hi, true)
                } else {
                    (src_hi, src_lo, false)
                };
                let mut words = Vec::with_capacity(4);
                for lane in 0..4u8 {
                    let sel = ((count >> (lane * 2)) & 0b11) as u8;
                    words.push(self.arena.extract(target_half, sel * 16, 16));
                }
                let mut shuffled = words[0];
                for &w in &words[1..] {
                    shuffled = self.arena.concat(shuffled, w);
                }
                let full = if is_lo {
                    self.arena.concat(shuffled, keep_half)
                } else {
                    self.arena.concat(keep_half, shuffled)
                };
                self.regs.write_var(&mut self.arena, dst, full);
                Ok(())
            }
            "pinsrw" => {
                let off = 2 * (self.regs.args[0].as_const().unwrap_or(0) as u8).min(7);
                let src = self.regs.read_val(&mut self.arena, args[1]);
                let w16 = self.arena.zext(src, 16);
                self.regs.write_var(&mut self.arena, dst.slice(off, 2), w16);
                Ok(())
            }
            "shufpd" => {
                let idx = self.regs.args[0].as_const().unwrap_or(0) as u64;
                let a_off = if (idx & 1) == 0 { 0 } else { 8 };
                let b_off = if (idx & 2) == 0 { 0 } else { 8 };
                let lo = self.regs.read_val(&mut self.arena, args[0].slice(a_off, 8));
                let hi = self.regs.read_val(&mut self.arena, args[1].slice(b_off, 8));
                let full = self.arena.concat(lo, hi);
                self.regs.write_var(&mut self.arena, dst, full);
                Ok(())
            }
            // AArch64 NEON vector comparisons (`cmeq`, `cmhs`, `cmhi`, `cmge`, `cmgt`)
            "NEON_cmeq" | "NEON_cmhs" | "NEON_cmhi" | "NEON_cmge" | "NEON_cmgt" => {
                let esize = self.regs.args[0].as_const().unwrap_or(1) as u8;
                if !matches!(esize, 1 | 2 | 4 | 8) {
                    return Err(SymError::UnsupportedOp);
                }
                let ebits = esize * 8;
                let all1 = SymVal::konst(bit_mask(ebits), ebits);
                let zero = SymVal::konst(0, ebits);
                let mut off = 0u8;
                while off < dst.size {
                    let la = self
                        .regs
                        .read_val(&mut self.arena, args[0].slice(off, esize));
                    let lb = self
                        .regs
                        .read_val(&mut self.arena, args[1].slice(off, esize));
                    let pred = match name {
                        "NEON_cmeq" => self.arena.eq(la, lb),
                        "NEON_cmhs" => {
                            let lt = self.arena.ult(la, lb);
                            self.arena.not(lt)
                        }
                        "NEON_cmhi" => self.arena.ult(lb, la),
                        "NEON_cmge" => {
                            let lt = self.arena.slt(la, lb);
                            self.arena.not(lt)
                        }
                        "NEON_cmgt" => self.arena.slt(lb, la),
                        _ => unreachable!(),
                    };
                    let res = self.arena.ite(pred, all1, zero);
                    self.regs
                        .write_var(&mut self.arena, dst.slice(off, esize), res);
                    off += esize;
                }
                Ok(())
            }
            // AArch64 NEON horizontal min/max reductions (`uminv`, `sminv`, `umaxv`, `smaxv`)
            "NEON_uminv" | "NEON_sminv" | "NEON_umaxv" | "NEON_smaxv" => {
                let esize = self
                    .regs
                    .read_val(&mut self.arena, args[1])
                    .as_const()
                    .unwrap_or(1) as u8;
                if !matches!(esize, 1 | 2 | 4 | 8) {
                    return Err(SymError::UnsupportedOp);
                }
                let src_sz = args[0].size();
                let mut lanes = Vec::new();
                let mut off = 0u8;
                while off < src_sz {
                    lanes.push(
                        self.regs
                            .read_val(&mut self.arena, args[0].slice(off, esize)),
                    );
                    off += esize;
                }
                if lanes.is_empty() {
                    return Err(SymError::UnsupportedOp);
                }
                let mut acc = lanes[0];
                for &lane in &lanes[1..] {
                    acc = match name {
                        "NEON_uminv" => fold_neon_minmax_u(&mut self.arena, acc, lane, true),
                        "NEON_umaxv" => fold_neon_minmax_u(&mut self.arena, acc, lane, false),
                        "NEON_sminv" => {
                            let lt = self.arena.slt(lane, acc);
                            self.arena.ite(lt, lane, acc)
                        }
                        "NEON_smaxv" => {
                            let gt = self.arena.slt(acc, lane);
                            self.arena.ite(gt, lane, acc)
                        }
                        _ => unreachable!(),
                    };
                }
                let dw = dst.size.min(16) * 8;
                let z = self.arena.zext(acc, dw);
                self.regs.write_var(&mut self.arena, dst, z);
                Ok(())
            }
            // Hardware AES-NI / ARMv8 AES rounds
            "aesenc" | "vaesenc_vaes" | "aesenclast" | "vaesenclast_vaes" | "aesdec"
            | "vaesdec_vaes" | "aesdeclast" | "vaesdeclast_vaes" | "NEON_aese" | "NEON_aesd" => {
                self.exec_symbolic_aes_binary(name, dst, args)
            }
            "aesimc" => self.exec_symbolic_aes_unary(name, dst, args[0]),
            // Ghidra `AARCH64neon.sinc` lifts `Rd = NEON_aes{i}mc(Rd, Rn)` with source in `args[1]`.
            "NEON_aesmc" | "NEON_aesimc" => self.exec_symbolic_aes_unary(name, dst, args[1]),
            "aeskeygenassist" => {
                let s = self.regs.read_val(&mut self.arena, args[0]);
                let rc = self.regs.read_val(&mut self.arena, args[1]);
                if let (Some(sc), Some(rcc)) = (s.as_const(), rc.as_const()) {
                    let out = crypto_isa::aeskeygenassist(sc.to_le_bytes(), rcc as u8);
                    self.regs.write_var(
                        &mut self.arena,
                        dst,
                        SymVal::konst(u128::from_le_bytes(out), 128),
                    );
                    Ok(())
                } else {
                    Err(SymError::UnsupportedOp)
                }
            }
            // Hardware CRC32 / CRC32C
            "crc32" | "crc32b" | "crc32h" | "crc32w" | "crc32x" | "crc32cb" | "crc32ch"
            | "crc32cw" | "crc32cx" => self.exec_symbolic_crc32(name, dst, args),
            // Carry-less multiply
            "pclmulqdq" | "vpclmulqdq_vpclmulqdq" | "NEON_pmull" | "NEON_pmull2" => {
                self.exec_symbolic_clmul(name, dst, args)
            }
            // x86 SSE2 / SSSE3 / SSE4.1 integer SIMD
            "psllw" | "psraw" => self.exec_symbolic_x86_pshiftw(name, dst, args),
            "pshufb" => self.exec_symbolic_x86_pshufb(dst, args),
            "pmovzxbw" | "pmovzxbd" | "pmovzxbq" | "pmovzxwd" | "pmovzxwq" | "pmovzxdq"
            | "pmovsxbw" | "pmovsxbd" | "pmovsxbq" | "pmovsxwd" | "pmovsxwq" | "pmovsxdq" => {
                self.exec_symbolic_x86_pmov_ext(name, dst, args)
            }
            "pmulld" | "pmuldq" | "pmulhw" | "pmulhuw" => {
                self.exec_symbolic_x86_pmul(name, dst, args)
            }
            "packsswb" | "packssdw" | "packusdw" => self.exec_symbolic_x86_pack(name, dst, args),
            "pblendw" | "pblendvb" => self.exec_symbolic_x86_pblend(name, dst, args),
            _ => Err(SymError::UnsupportedOp),
        }
    }

    fn exec_symbolic_x86_pshiftw(
        &mut self,
        name: &str,
        dst: VarNode,
        args: [Value; 2],
    ) -> Result<(), SymError> {
        if !matches!(dst.size, 8 | 16) || args[0].size() != dst.size {
            return Err(SymError::UnsupportedOp);
        }
        let nlanes = usize::from(dst.size / 2);
        let cnt64 = if args[1].size() > 8 {
            self.regs.read_val(&mut self.arena, args[1].slice(0, 8))
        } else {
            let raw = self.regs.read_val(&mut self.arena, args[1]);
            self.arena.zext(raw, 64)
        };
        let mut lanes = [SymVal::konst(0, 16); 8];
        for (i, slot) in lanes.iter_mut().enumerate().take(nlanes) {
            *slot = self
                .regs
                .read_val(&mut self.arena, args[0].slice((i * 2) as u8, 2));
        }

        let is_arith = name == "psraw";
        if let Some(c) = cnt64.as_const() {
            if !is_arith && c >= 16 {
                self.regs
                    .write_var(&mut self.arena, dst, SymVal::konst(0, dst.size * 8));
                return Ok(());
            }
            let sh = if is_arith { c.min(15) } else { c };
            let sh_val = SymVal::konst(sh, 16);
            for (i, &lane) in lanes.iter().enumerate().take(nlanes) {
                let out = if sh == 0 {
                    lane
                } else if is_arith {
                    self.arena.ashr(lane, sh_val)
                } else {
                    self.arena.shl(lane, sh_val)
                };
                self.regs
                    .write_var(&mut self.arena, dst.slice((i * 2) as u8, 2), out);
            }
        } else if is_arith {
            let lt15 = self.arena.ult(cnt64, SymVal::konst(15, 64));
            let cnt16_lo = self.arena.extract(cnt64, 0, 16);
            let clamped = self.arena.ite(lt15, cnt16_lo, SymVal::konst(15, 16));
            for (i, &lane) in lanes.iter().enumerate().take(nlanes) {
                let out = self.arena.ashr(lane, clamped);
                self.regs
                    .write_var(&mut self.arena, dst.slice((i * 2) as u8, 2), out);
            }
        } else {
            let lt16 = self.arena.ult(cnt64, SymVal::konst(16, 64));
            let cnt16 = self.arena.extract(cnt64, 0, 16);
            let zero16 = SymVal::konst(0, 16);
            for (i, &lane) in lanes.iter().enumerate().take(nlanes) {
                let shifted = self.arena.shl(lane, cnt16);
                let out = self.arena.ite(lt16, shifted, zero16);
                self.regs
                    .write_var(&mut self.arena, dst.slice((i * 2) as u8, 2), out);
            }
        }
        if self.arena.overflowed {
            return Err(SymError::DagLimit);
        }
        Ok(())
    }

    fn exec_symbolic_x86_pshufb(&mut self, dst: VarNode, args: [Value; 2]) -> Result<(), SymError> {
        if !matches!(dst.size, 8 | 16) || args[0].size() != dst.size || args[1].size() != dst.size {
            return Err(SymError::UnsupportedOp);
        }
        let n = usize::from(dst.size);
        let index_bits: u8 = if n == 8 { 3 } else { 4 };
        let index_mask = n - 1;
        let mut src_bytes = [SymVal::konst(0, 8); 16];
        let mut ctrl_bytes = [SymVal::konst(0, 8); 16];
        for i in 0..n {
            src_bytes[i] = self
                .regs
                .read_val(&mut self.arena, args[0].slice(i as u8, 1));
            ctrl_bytes[i] = self
                .regs
                .read_val(&mut self.arena, args[1].slice(i as u8, 1));
        }

        let zero8 = SymVal::konst(0, 8);
        let mut out_bytes = [zero8; 16];
        for i in 0..n {
            if let Some(c) = ctrl_bytes[i].as_const() {
                out_bytes[i] = if (c & 0x80) != 0 {
                    zero8
                } else {
                    src_bytes[(c as usize) & index_mask]
                };
            } else {
                // Exact balanced binary ITE mux tree over bits `0..index_bits`, then bit-7 zeroing.
                let mut cur = [zero8; 16];
                cur[..n].copy_from_slice(&src_bytes[..n]);
                let mut len = n;
                for bit_idx in 0..index_bits {
                    let sel = self.arena.extract(ctrl_bytes[i], bit_idx, 1);
                    let half = len / 2;
                    for k in 0..half {
                        cur[k] = self.arena.ite(sel, cur[2 * k + 1], cur[2 * k]);
                    }
                    len = half;
                }
                let hi_bit = self.arena.extract(ctrl_bytes[i], 7, 1);
                out_bytes[i] = self.arena.ite(hi_bit, zero8, cur[0]);
            }
            if self.arena.overflowed {
                return Err(SymError::DagLimit);
            }
        }

        for (i, &b) in out_bytes.iter().enumerate().take(n) {
            self.regs
                .write_var(&mut self.arena, dst.slice(i as u8, 1), b);
        }
        Ok(())
    }

    fn exec_symbolic_x86_pmov_ext(
        &mut self,
        name: &str,
        dst: VarNode,
        args: [Value; 2],
    ) -> Result<(), SymError> {
        if dst.size != 16 {
            return Err(SymError::UnsupportedOp);
        }
        let (src_lane_bytes, dst_lane_bytes, signed): (u8, u8, bool) = match name {
            "pmovzxbw" => (1, 2, false),
            "pmovzxbd" => (1, 4, false),
            "pmovzxbq" => (1, 8, false),
            "pmovzxwd" => (2, 4, false),
            "pmovzxwq" => (2, 8, false),
            "pmovzxdq" => (4, 8, false),
            "pmovsxbw" => (1, 2, true),
            "pmovsxbd" => (1, 4, true),
            "pmovsxbq" => (1, 8, true),
            "pmovsxwd" => (2, 4, true),
            "pmovsxwq" => (2, 8, true),
            "pmovsxdq" => (4, 8, true),
            _ => return Err(SymError::UnsupportedOp),
        };
        let nlanes = 16 / dst_lane_bytes;
        let needed_bytes = nlanes * src_lane_bytes;
        // Ghidra `ia.sinc` lifts `XmmReg = pmov{z,s}x*(XmmReg, src)` with source in `args[1]`.
        let src_sz = args[1].size();
        if src_sz != needed_bytes && src_sz != 16 {
            return Err(SymError::UnsupportedOp);
        }
        let src_val = if src_sz > needed_bytes {
            self.regs
                .read_val(&mut self.arena, args[1].slice(0, needed_bytes))
        } else {
            self.regs.read_val(&mut self.arena, args[1])
        };
        let src_bits = src_lane_bytes * 8;
        let dst_bits = dst_lane_bytes * 8;
        let mut out_lanes = [SymVal::konst(0, dst_bits); 8];
        for i in 0..nlanes {
            let lane = self.arena.extract(src_val, i * src_bits, src_bits);
            out_lanes[usize::from(i)] = if signed {
                self.arena.sext(lane, dst_bits)
            } else {
                self.arena.zext(lane, dst_bits)
            };
        }
        for i in 0..nlanes {
            self.regs.write_var(
                &mut self.arena,
                dst.slice(i * dst_lane_bytes, dst_lane_bytes),
                out_lanes[usize::from(i)],
            );
        }
        if self.arena.overflowed {
            return Err(SymError::DagLimit);
        }
        Ok(())
    }

    fn exec_symbolic_x86_pmul(
        &mut self,
        name: &str,
        dst: VarNode,
        args: [Value; 2],
    ) -> Result<(), SymError> {
        if args[0].size() != dst.size || args[1].size() != dst.size {
            return Err(SymError::UnsupportedOp);
        }
        match name {
            "pmulld" => {
                if dst.size != 16 {
                    return Err(SymError::UnsupportedOp);
                }
                let mut out = [SymVal::konst(0, 32); 4];
                for (i, slot) in out.iter_mut().enumerate() {
                    let off = (i * 4) as u8;
                    let la = self.regs.read_val(&mut self.arena, args[0].slice(off, 4));
                    let lb = self.regs.read_val(&mut self.arena, args[1].slice(off, 4));
                    *slot = self.arena.mul(la, lb);
                }
                for (i, &w) in out.iter().enumerate() {
                    self.regs
                        .write_var(&mut self.arena, dst.slice((i * 4) as u8, 4), w);
                }
            }
            "pmuldq" => {
                if dst.size != 16 {
                    return Err(SymError::UnsupportedOp);
                }
                // Even 32-bit lanes (dword 0 at byte 0, dword 2 at byte 8), sign-extended to 64.
                let a0 = self.regs.read_val(&mut self.arena, args[0].slice(0, 4));
                let b0 = self.regs.read_val(&mut self.arena, args[1].slice(0, 4));
                let a2 = self.regs.read_val(&mut self.arena, args[0].slice(8, 4));
                let b2 = self.regs.read_val(&mut self.arena, args[1].slice(8, 4));
                let sa0 = self.arena.sext(a0, 64);
                let sb0 = self.arena.sext(b0, 64);
                let sa2 = self.arena.sext(a2, 64);
                let sb2 = self.arena.sext(b2, 64);
                let p0 = self.arena.mul(sa0, sb0);
                let p1 = self.arena.mul(sa2, sb2);
                self.regs.write_var(&mut self.arena, dst.slice(0, 8), p0);
                self.regs.write_var(&mut self.arena, dst.slice(8, 8), p1);
            }
            "pmulhw" | "pmulhuw" => {
                if !matches!(dst.size, 8 | 16) {
                    return Err(SymError::UnsupportedOp);
                }
                let signed = name == "pmulhw";
                let nlanes = usize::from(dst.size / 2);
                let mut out = [SymVal::konst(0, 16); 8];
                for (i, slot) in out.iter_mut().enumerate().take(nlanes) {
                    let off = (i * 2) as u8;
                    let la = self.regs.read_val(&mut self.arena, args[0].slice(off, 2));
                    let lb = self.regs.read_val(&mut self.arena, args[1].slice(off, 2));
                    let (a32, b32) = if signed {
                        (self.arena.sext(la, 32), self.arena.sext(lb, 32))
                    } else {
                        (self.arena.zext(la, 32), self.arena.zext(lb, 32))
                    };
                    let prod = self.arena.mul(a32, b32);
                    *slot = self.arena.extract(prod, 16, 16);
                }
                for (i, &w) in out.iter().enumerate().take(nlanes) {
                    self.regs
                        .write_var(&mut self.arena, dst.slice((i * 2) as u8, 2), w);
                }
            }
            _ => return Err(SymError::UnsupportedOp),
        }
        if self.arena.overflowed {
            return Err(SymError::DagLimit);
        }
        Ok(())
    }

    fn exec_symbolic_x86_pack(
        &mut self,
        name: &str,
        dst: VarNode,
        args: [Value; 2],
    ) -> Result<(), SymError> {
        if args[0].size() != dst.size || args[1].size() != dst.size {
            return Err(SymError::UnsupportedOp);
        }
        match name {
            "packsswb" => {
                if !matches!(dst.size, 8 | 16) {
                    return Err(SymError::UnsupportedOp);
                }
                let half = usize::from(dst.size / 2);
                let mut src = [SymVal::konst(0, 16); 16];
                for i in 0..half {
                    let off = (i * 2) as u8;
                    src[i] = self.regs.read_val(&mut self.arena, args[0].slice(off, 2));
                    src[half + i] = self.regs.read_val(&mut self.arena, args[1].slice(off, 2));
                }
                let min_v = SymVal::konst(u128::from((-128i16) as u16), 16);
                let max_v = SymVal::konst(127, 16);
                let sat_lo = SymVal::konst(0x80, 8);
                let sat_hi = SymVal::konst(0x7f, 8);
                for (i, &lane) in src.iter().enumerate().take(half * 2) {
                    let res = if let Some(nid) = lane.as_node()
                        && let BvNode::Sext { src: inner, .. } = self.arena.node(nid)
                        && self.arena.node_width(inner) <= 8
                    {
                        let sw = self.arena.node_width(inner);
                        self.arena.sext(
                            SymVal::Node {
                                id: inner,
                                width: sw,
                            },
                            8,
                        )
                    } else {
                        let lt_min = self.arena.slt(lane, min_v);
                        let gt_max = self.arena.slt(max_v, lane);
                        let trunc = self.arena.extract(lane, 0, 8);
                        let clamped_hi = self.arena.ite(gt_max, sat_hi, trunc);
                        self.arena.ite(lt_min, sat_lo, clamped_hi)
                    };
                    self.regs
                        .write_var(&mut self.arena, dst.slice(i as u8, 1), res);
                }
            }
            "packssdw" => {
                if !matches!(dst.size, 8 | 16) {
                    return Err(SymError::UnsupportedOp);
                }
                let half = usize::from(dst.size / 4);
                let mut src = [SymVal::konst(0, 32); 8];
                for i in 0..half {
                    let off = (i * 4) as u8;
                    src[i] = self.regs.read_val(&mut self.arena, args[0].slice(off, 4));
                    src[half + i] = self.regs.read_val(&mut self.arena, args[1].slice(off, 4));
                }
                let min_v = SymVal::konst(u128::from((-32_768i32) as u32), 32);
                let max_v = SymVal::konst(32_767, 32);
                let sat_lo = SymVal::konst(0x8000, 16);
                let sat_hi = SymVal::konst(0x7fff, 16);
                for (i, &lane) in src.iter().enumerate().take(half * 2) {
                    let res = if let Some(nid) = lane.as_node()
                        && let BvNode::Sext { src: inner, .. } = self.arena.node(nid)
                        && self.arena.node_width(inner) <= 16
                    {
                        let sw = self.arena.node_width(inner);
                        self.arena.sext(
                            SymVal::Node {
                                id: inner,
                                width: sw,
                            },
                            16,
                        )
                    } else {
                        let lt_min = self.arena.slt(lane, min_v);
                        let gt_max = self.arena.slt(max_v, lane);
                        let trunc = self.arena.extract(lane, 0, 16);
                        let clamped_hi = self.arena.ite(gt_max, sat_hi, trunc);
                        self.arena.ite(lt_min, sat_lo, clamped_hi)
                    };
                    self.regs
                        .write_var(&mut self.arena, dst.slice((i * 2) as u8, 2), res);
                }
            }
            "packusdw" => {
                if dst.size != 16 {
                    return Err(SymError::UnsupportedOp);
                }
                let mut src = [SymVal::konst(0, 32); 8];
                for i in 0..4 {
                    let off = (i * 4) as u8;
                    src[i] = self.regs.read_val(&mut self.arena, args[0].slice(off, 4));
                    src[4 + i] = self.regs.read_val(&mut self.arena, args[1].slice(off, 4));
                }
                let zero32 = SymVal::konst(0, 32);
                let max32 = SymVal::konst(0xffff, 32);
                let sat_lo = SymVal::konst(0, 16);
                let sat_hi = SymVal::konst(0xffff, 16);
                for (i, &lane) in src.iter().enumerate() {
                    let res = if let Some(nid) = lane.as_node()
                        && let BvNode::Zext { src: inner, .. } = self.arena.node(nid)
                        && self.arena.node_width(inner) <= 16
                    {
                        let sw = self.arena.node_width(inner);
                        self.arena.zext(
                            SymVal::Node {
                                id: inner,
                                width: sw,
                            },
                            16,
                        )
                    } else {
                        let lt_zero = self.arena.slt(lane, zero32);
                        let gt_max = self.arena.slt(max32, lane);
                        let trunc = self.arena.extract(lane, 0, 16);
                        let clamped_hi = self.arena.ite(gt_max, sat_hi, trunc);
                        self.arena.ite(lt_zero, sat_lo, clamped_hi)
                    };
                    self.regs
                        .write_var(&mut self.arena, dst.slice((i * 2) as u8, 2), res);
                }
            }
            _ => return Err(SymError::UnsupportedOp),
        }
        if self.arena.overflowed {
            return Err(SymError::DagLimit);
        }
        Ok(())
    }

    fn exec_symbolic_x86_pblend(
        &mut self,
        name: &str,
        dst: VarNode,
        args: [Value; 2],
    ) -> Result<(), SymError> {
        if dst.size != 16 || args[0].size() != 16 || args[1].size() != 16 {
            return Err(SymError::UnsupportedOp);
        }
        let ctrl = self.regs.args[0];
        match name {
            "pblendw" => {
                let mut out = [SymVal::konst(0, 16); 8];
                for (i, slot) in out.iter_mut().enumerate() {
                    let off = (i * 2) as u8;
                    let wa = self.regs.read_val(&mut self.arena, args[0].slice(off, 2));
                    let wb = self.regs.read_val(&mut self.arena, args[1].slice(off, 2));
                    let sel = self.arena.extract(ctrl, i as u8, 1);
                    *slot = self.arena.ite(sel, wb, wa);
                }
                for (i, &w) in out.iter().enumerate() {
                    self.regs
                        .write_var(&mut self.arena, dst.slice((i * 2) as u8, 2), w);
                }
            }
            "pblendvb" => {
                let mut out = [SymVal::konst(0, 8); 16];
                for (i, slot) in out.iter_mut().enumerate() {
                    let off = i as u8;
                    let ba = self.regs.read_val(&mut self.arena, args[0].slice(off, 1));
                    let bb = self.regs.read_val(&mut self.arena, args[1].slice(off, 1));
                    let sel = self.arena.extract(ctrl, off * 8 + 7, 1);
                    *slot = self.arena.ite(sel, bb, ba);
                }
                for (i, &b) in out.iter().enumerate() {
                    self.regs
                        .write_var(&mut self.arena, dst.slice(i as u8, 1), b);
                }
            }
            _ => return Err(SymError::UnsupportedOp),
        }
        if self.arena.overflowed {
            return Err(SymError::DagLimit);
        }
        Ok(())
    }

    fn exec_symbolic_aes_binary(
        &mut self,
        name: &str,
        dst: VarNode,
        args: [Value; 2],
    ) -> Result<(), SymError> {
        if dst.size != 16 {
            return Err(SymError::UnsupportedOp);
        }
        let a = self.regs.read_val(&mut self.arena, args[0]);
        let b = self.regs.read_val(&mut self.arena, args[1]);
        if let (Some(ca), Some(cb)) = (a.as_const(), b.as_const()) {
            let ab = ca.to_le_bytes();
            let bb = cb.to_le_bytes();
            let out = match name {
                "aesenc" | "vaesenc_vaes" => crypto_isa::aesenc(ab, bb),
                "aesenclast" | "vaesenclast_vaes" => crypto_isa::aesenclast(ab, bb),
                "aesdec" | "vaesdec_vaes" => crypto_isa::aesdec(ab, bb),
                "aesdeclast" | "vaesdeclast_vaes" => crypto_isa::aesdeclast(ab, bb),
                "NEON_aese" => crypto_isa::arm_aese(ab, bb),
                "NEON_aesd" => crypto_isa::arm_aesd(ab, bb),
                _ => unreachable!(),
            };
            self.regs.write_var(
                &mut self.arena,
                dst,
                SymVal::konst(u128::from_le_bytes(out), 128),
            );
            return Ok(());
        }

        // Symbolic lowering into ShiftRows + TableLookup(FIPS-197 SBOX) + MixColumns + AddRoundKey.
        let mut s = [SymVal::konst(0, 8); 16];
        let mut k = [SymVal::konst(0, 8); 16];
        for i in 0..16u8 {
            s[usize::from(i)] = self.arena.extract(a, i * 8, 8);
            k[usize::from(i)] = self.arena.extract(b, i * 8, 8);
        }
        let is_dec = matches!(
            name,
            "aesdec" | "vaesdec_vaes" | "aesdeclast" | "vaesdeclast_vaes" | "NEON_aesd"
        );
        let is_arm = matches!(name, "NEON_aese" | "NEON_aesd");
        let do_mix = matches!(name, "aesenc" | "vaesenc_vaes" | "aesdec" | "vaesdec_vaes");

        if is_arm {
            for i in 0..16 {
                s[i] = self.arena.xor(s[i], k[i]);
            }
        }
        // ShiftRows / InvShiftRows
        let sr_perm: [usize; 16] = if is_dec {
            [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3]
        } else {
            [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]
        };
        let mut shifted = [SymVal::konst(0, 8); 16];
        for i in 0..16 {
            shifted[i] = s[sr_perm[i]];
        }
        // SubBytes / InvSubBytes
        let tbl = if is_dec { aes_inv_sbox() } else { aes_sbox() };
        let tid = self.arena.register_table(None, 256, tbl);
        let mut subbed = [SymVal::konst(0, 8); 16];
        for i in 0..16 {
            subbed[i] = self.arena.table_lookup(tid, shifted[i]);
        }
        let mut out_state = if do_mix {
            sym_aes_mix_columns(&mut self.arena, subbed, is_dec)
        } else {
            subbed
        };
        if !is_arm {
            for i in 0..16 {
                out_state[i] = self.arena.xor(out_state[i], k[i]);
            }
        }
        let packed = self.arena.concat_bytes(&out_state);
        self.regs.write_var(&mut self.arena, dst, packed);
        Ok(())
    }

    fn exec_symbolic_aes_unary(
        &mut self,
        name: &str,
        dst: VarNode,
        src: Value,
    ) -> Result<(), SymError> {
        if dst.size != 16 {
            return Err(SymError::UnsupportedOp);
        }
        let a = self.regs.read_val(&mut self.arena, src);
        let is_inv = matches!(name, "aesimc" | "NEON_aesimc");
        if let Some(ca) = a.as_const() {
            let out = if is_inv {
                crypto_isa::arm_aesimc(ca.to_le_bytes())
            } else {
                crypto_isa::arm_aesmc(ca.to_le_bytes())
            };
            self.regs.write_var(
                &mut self.arena,
                dst,
                SymVal::konst(u128::from_le_bytes(out), 128),
            );
            return Ok(());
        }
        let mut s = [SymVal::konst(0, 8); 16];
        for i in 0..16u8 {
            s[usize::from(i)] = self.arena.extract(a, i * 8, 8);
        }
        let mixed = sym_aes_mix_columns(&mut self.arena, s, is_inv);
        let packed = self.arena.concat_bytes(&mixed);
        self.regs.write_var(&mut self.arena, dst, packed);
        Ok(())
    }

    fn exec_symbolic_crc32(
        &mut self,
        name: &str,
        dst: VarNode,
        args: [Value; 2],
    ) -> Result<(), SymError> {
        let (poly, nbytes) = match name {
            "crc32" => (
                crypto_isa::CRC32C_POLY_REFLECTED,
                usize::from(args[1].size()).min(8),
            ),
            "crc32b" | "crc32h" | "crc32w" | "crc32x" => {
                // Ghidra `AARCH64base.sinc` lifts both IEEE `crc32*` and Castagnoli `crc32c*`
                // as `crc32{b,h,w,x}(Rn, Rm, crcpoly)` with normal-form poly in `regs.args[0]`.
                let Some(raw_poly) = self.regs.args[0].as_const() else {
                    return Err(SymError::UnsupportedOp);
                };
                let reflected = (raw_poly as u32).reverse_bits();
                let nb = match name {
                    "crc32b" => 1,
                    "crc32h" => 2,
                    "crc32w" => 4,
                    "crc32x" => 8,
                    _ => unreachable!(),
                };
                (reflected, nb)
            }
            "crc32cb" => (crypto_isa::CRC32C_POLY_REFLECTED, 1),
            "crc32ch" => (crypto_isa::CRC32C_POLY_REFLECTED, 2),
            "crc32cw" => (crypto_isa::CRC32C_POLY_REFLECTED, 4),
            "crc32cx" => (crypto_isa::CRC32C_POLY_REFLECTED, 8),
            _ => return Err(SymError::UnsupportedOp),
        };
        let acc_raw = self.regs.read_val(&mut self.arena, args[0]);
        let mut crc = self.arena.extract(acc_raw, 0, 32);
        let data_raw = self.regs.read_val(&mut self.arena, args[1]);
        let data = self.arena.zext(data_raw, 64);
        let poly_const = SymVal::konst(u128::from(poly), 32);
        let zero32 = SymVal::konst(0, 32);
        let one32 = SymVal::konst(1, 32);
        for i in 0..nbytes {
            let byte = self.arena.extract(data, (i * 8) as u8, 8);
            let zb = self.arena.zext(byte, 32);
            crc = self.arena.xor(crc, zb);
            for _ in 0..8 {
                let lsb = self.arena.extract(crc, 0, 1);
                let shifted = self.arena.lshr(crc, one32);
                let mask = self.arena.ite(lsb, poly_const, zero32);
                crc = self.arena.xor(shifted, mask);
            }
        }
        let dw = dst.size.min(16) * 8;
        let out = self.arena.zext(crc, dw);
        self.regs.write_var(&mut self.arena, dst, out);
        Ok(())
    }

    fn exec_symbolic_clmul(
        &mut self,
        name: &str,
        dst: VarNode,
        args: [Value; 2],
    ) -> Result<(), SymError> {
        if dst.size != 16 {
            return Err(SymError::UnsupportedOp);
        }
        let a = self.regs.read_val(&mut self.arena, args[0]);
        let b = self.regs.read_val(&mut self.arena, args[1]);
        if matches!(name, "NEON_pmull" | "NEON_pmull2") {
            let Some(esize_raw) = self.regs.args[0].as_const() else {
                return Err(SymError::UnsupportedOp);
            };
            let esize = esize_raw as u8;
            let base_bit: u8 = if name == "NEON_pmull2" { 64 } else { 0 };
            if esize == 1 {
                let x64 = self.arena.extract(a, base_bit, 64);
                let y64 = self.arena.extract(b, base_bit, 64);
                if let (Some(cx), Some(cy)) = (x64.as_const(), y64.as_const()) {
                    let out = crypto_isa::arm_pmull_8b(cx as u64, cy as u64);
                    self.regs
                        .write_var(&mut self.arena, dst, SymVal::konst(out, 128));
                    return Ok(());
                }
                // 8 lanes of 8x8 -> 16-bit carry-less multiply over GF(2)[x].
                let zero16 = SymVal::konst(0, 16);
                let mut out_bytes = [SymVal::konst(0, 8); 16];
                for lane in 0..8u8 {
                    let la = self.arena.extract(x64, lane * 8, 8);
                    let lb = self.arena.extract(y64, lane * 8, 8);
                    let (sym_op, mul_op) = if la.as_const().is_some() {
                        (lb, la)
                    } else {
                        (la, lb)
                    };
                    let sym16 = self.arena.zext(sym_op, 16);
                    let mut acc = zero16;
                    for bit_i in 0..8u8 {
                        let mb = self.arena.extract(mul_op, bit_i, 1);
                        if mb.as_const() == Some(0) {
                            continue;
                        }
                        let shifted = self.arena.shl(sym16, SymVal::konst(u128::from(bit_i), 16));
                        let term = self.arena.ite(mb, shifted, zero16);
                        acc = self.arena.xor(acc, term);
                    }
                    out_bytes[usize::from(lane) * 2] = self.arena.extract(acc, 0, 8);
                    out_bytes[usize::from(lane) * 2 + 1] = self.arena.extract(acc, 8, 8);
                }
                let packed = self.arena.concat_bytes(&out_bytes);
                self.regs.write_var(&mut self.arena, dst, packed);
                return Ok(());
            } else if esize != 8 {
                return Err(SymError::UnsupportedOp);
            }
        }
        let (x, y) = match name {
            "pclmulqdq" | "vpclmulqdq_vpclmulqdq" => {
                let imm8 = self.regs.args[0].as_const().unwrap_or(0) as u8;
                let lo_a = if (imm8 & 0x01) == 0 { 0 } else { 64 };
                let lo_b = if (imm8 & 0x10) == 0 { 0 } else { 64 };
                (
                    self.arena.extract(a, lo_a, 64),
                    self.arena.extract(b, lo_b, 64),
                )
            }
            "NEON_pmull" => (self.arena.extract(a, 0, 64), self.arena.extract(b, 0, 64)),
            "NEON_pmull2" => (self.arena.extract(a, 64, 64), self.arena.extract(b, 64, 64)),
            _ => return Err(SymError::UnsupportedOp),
        };
        if let (Some(cx), Some(cy)) = (x.as_const(), y.as_const()) {
            let p = crypto_isa::clmul64(cx as u64, cy as u64);
            self.regs
                .write_var(&mut self.arena, dst, SymVal::konst(p, 128));
            return Ok(());
        }
        // Build exact GF(2)[x] carry-less product; if one operand is constant, simplifies to GF(2) linear!
        let (sym_op, mul_op) = if x.as_const().is_some() {
            (y, x)
        } else {
            (x, y)
        };
        let sym128 = self.arena.zext(sym_op, 128);
        let zero128 = SymVal::konst(0, 128);
        let mut acc = zero128;
        for bit_i in 0..64u8 {
            let mb = self.arena.extract(mul_op, bit_i, 1);
            if mb.as_const() == Some(0) {
                continue;
            }
            let shifted = self
                .arena
                .shl(sym128, SymVal::konst(u128::from(bit_i), 128));
            let term = self.arena.ite(mb, shifted, zero128);
            acc = self.arena.xor(acc, term);
        }
        self.regs.write_var(&mut self.arena, dst, acc);
        Ok(())
    }

    fn exec_libc_stub(&mut self, kind: LibcStubKind) -> Result<u64, SymError> {
        let a0 = self.read_call_arg(0);
        let a1 = self.read_call_arg(1);
        let a2 = self.read_call_arg(2);
        let (Some(p0), Some(p1), Some(p2)) = (a0.as_const(), a1.as_const(), a2.as_const()) else {
            return Err(SymError::SymbolicBranch);
        };
        let dst = p0 as u64;
        let src = p1 as u64;
        let ret = match kind {
            LibcStubKind::Memcpy | LibcStubKind::Memmove => {
                if p2 > 4096 {
                    return Err(SymError::UnstubbedCall);
                }
                let n = p2 as usize;
                let bytes = self.mem.read_slice(src, n);
                for (i, b) in bytes.into_iter().enumerate() {
                    self.mem.write_byte(dst.wrapping_add(i as u64), b);
                }
                SymVal::konst(p0, self.abi_regs.ret_reg.size * 8)
            }
            LibcStubKind::Memset => {
                if p2 > 4096 {
                    return Err(SymError::UnstubbedCall);
                }
                let n = p2 as usize;
                let byte = SymVal::konst(p1 & 0xff, 8);
                for i in 0..n {
                    self.mem.write_byte(dst.wrapping_add(i as u64), byte);
                }
                SymVal::konst(p0, self.abi_regs.ret_reg.size * 8)
            }
            LibcStubKind::Memcmp => {
                if p2 > MAX_SOLVE_BUF_BYTES as u128 {
                    return Err(SymError::UnstubbedCall);
                }
                let len = p2 as usize;
                let mut acc = SymVal::konst(0, 32);
                for i in (0..len).rev() {
                    let ba = self.mem.read_byte(dst.wrapping_add(i as u64));
                    let bb = self.mem.read_byte(src.wrapping_add(i as u64));
                    let eq_ab = self.arena.eq(ba, bb);
                    let za = self.arena.zext(ba, 32);
                    let zb = self.arena.zext(bb, 32);
                    let diff = self.arena.sub(za, zb);
                    acc = self.arena.ite(eq_ab, acc, diff);
                }
                self.arena.zext(acc, self.abi_regs.ret_reg.size * 8)
            }
            LibcStubKind::Bcmp => {
                if p2 > MAX_SOLVE_BUF_BYTES as u128 {
                    return Err(SymError::UnstubbedCall);
                }
                let len = p2 as usize;
                let mut diff = SymVal::konst(0, 8);
                for i in 0..len {
                    let ba = self.mem.read_byte(dst.wrapping_add(i as u64));
                    let bb = self.mem.read_byte(src.wrapping_add(i as u64));
                    let x = self.arena.xor(ba, bb);
                    diff = self.arena.or(diff, x);
                }
                self.arena.zext(diff, self.abi_regs.ret_reg.size * 8)
            }
        };
        self.regs
            .write_var(&mut self.arena, self.abi_regs.ret_reg, ret);
        self.pop_return_address()
    }

    fn read_call_arg(&mut self, idx: usize) -> SymVal {
        if let Some(&reg) = self.abi_regs.arg_regs.get(idx) {
            self.regs.read_var(&mut self.arena, reg)
        } else {
            let sp = self
                .regs
                .read_var(&mut self.arena, self.abi_regs.sp_reg)
                .as_const()
                .unwrap_or(0) as u64;
            let slot_sz = self.abi_kind.ptr_size();
            let base = match self.abi_kind {
                AbiKind::SysVAmd64 => sp.wrapping_add(8),
                AbiKind::Win64 => sp.wrapping_add(40),
                AbiKind::Aapcs64 => sp,
                AbiKind::X86Cdecl => (sp & 0xffff_ffff).wrapping_add(4),
                AbiKind::Arm32Aapcs => sp & 0xffff_ffff,
            };
            let stack_idx = idx.saturating_sub(self.abi_regs.arg_regs.len());
            let addr = base.wrapping_add((stack_idx as u64) * slot_sz);
            self.mem
                .read_concrete_bytes(&mut self.arena, addr, slot_sz as usize)
        }
    }

    fn pop_return_address(&mut self) -> Result<u64, SymError> {
        match self.abi_kind {
            AbiKind::SysVAmd64 | AbiKind::Win64 => {
                let sp = self
                    .regs
                    .read_var(&mut self.arena, self.abi_regs.sp_reg)
                    .as_const()
                    .ok_or(SymError::SymbolicBranch)? as u64;
                let ra = self
                    .mem
                    .read_concrete_bytes(&mut self.arena, sp, 8)
                    .as_const()
                    .ok_or(SymError::SymbolicBranch)? as u64;
                self.regs
                    .write_var_u64(&mut self.arena, self.abi_regs.sp_reg, sp.wrapping_add(8));
                Ok(ra)
            }
            AbiKind::X86Cdecl => {
                let sp = self
                    .regs
                    .read_var(&mut self.arena, self.abi_regs.sp_reg)
                    .as_const()
                    .ok_or(SymError::SymbolicBranch)? as u64
                    & 0xffff_ffff;
                let ra = self
                    .mem
                    .read_concrete_bytes(&mut self.arena, sp, 4)
                    .as_const()
                    .ok_or(SymError::SymbolicBranch)? as u64
                    & 0xffff_ffff;
                self.regs.write_var_u64(
                    &mut self.arena,
                    self.abi_regs.sp_reg,
                    sp.wrapping_add(4) & 0xffff_ffff,
                );
                Ok(ra)
            }
            AbiKind::Aapcs64 => {
                let lr = self.abi_regs.lr_reg.ok_or(SymError::UnsupportedOp)?;
                let ra = self
                    .regs
                    .read_var(&mut self.arena, lr)
                    .as_const()
                    .ok_or(SymError::SymbolicBranch)? as u64;
                Ok(ra)
            }
            AbiKind::Arm32Aapcs => {
                let lr = self.abi_regs.lr_reg.ok_or(SymError::UnsupportedOp)?;
                let raw = self
                    .regs
                    .read_var(&mut self.arena, lr)
                    .as_const()
                    .ok_or(SymError::SymbolicBranch)? as u64
                    & 0xffff_ffff;
                if raw == self.abi_kind.return_sentinel_va() {
                    Ok(raw)
                } else {
                    self.isa_mode = (raw & 1) as u8;
                    Ok(raw & !1)
                }
            }
        }
    }

    /// Detect the `N`-byte symbolic state buffer passed to an internal callee.
    fn detect_call_state_buf(&mut self) -> Option<u64> {
        let state_len = self.total_sym_bytes;
        if state_len == 0 || state_len > MAX_SOLVE_BUF_BYTES {
            return None;
        }
        // Check first two pointer arguments for a buffer containing symbolic bytes.
        for arg_i in 0..2 {
            let av = self.read_call_arg(arg_i);
            if let Some(va_c) = av.as_const() {
                let va = va_c as u64;
                if va >= 0x1000 {
                    let slice = self.mem.read_slice(va, state_len);
                    if slice.iter().any(|v| v.as_node().is_some()) {
                        self.active_state_va = Some(va);
                        return Some(va);
                    }
                }
            }
        }
        self.active_state_va
    }

    fn record_state_checkpoint(&mut self, callee_va: u64, buf_va: Option<u64>) {
        if self.checkpoints.len() >= 128 {
            return;
        }
        let Some(va) = buf_va.or(self.active_state_va) else {
            return;
        };
        if self.total_sym_bytes == 0 || self.total_sym_bytes > MAX_SOLVE_BUF_BYTES {
            return;
        }
        let bytes = self.mem.read_slice(va, self.total_sym_bytes);
        if bytes.iter().all(|b| b.as_const().is_some()) {
            return;
        }
        if self
            .checkpoints
            .last()
            .is_some_and(|prev| prev.bytes == bytes)
        {
            return;
        }
        self.checkpoints.push(RawCheckpoint { callee_va, bytes });
    }

    fn maybe_record_loop_checkpoint(&mut self) {
        // Never slice mid-loop inside an internal callee that already has CallEntry/CallReturn
        // round checkpoints.
        if !self.call_stack.is_empty() || self.checkpoints.len() >= 96 {
            return;
        }
        let Some(va) = self.active_state_va else {
            return;
        };
        if self.total_sym_bytes == 0 || self.total_sym_bytes > MAX_SOLVE_BUF_BYTES {
            return;
        }
        let bytes = self.mem.read_slice(va, self.total_sym_bytes);
        if bytes.iter().all(|b| b.as_const().is_some()) {
            return;
        }
        // Record only if all state bytes changed (avoids per-byte inner loops).
        let prev = self.checkpoints.last().map(|c| c.bytes.as_slice());
        let changed = match prev {
            Some(p) => bytes.iter().zip(p.iter()).filter(|(a, b)| a != b).count(),
            None => bytes.len(),
        };
        if changed >= self.total_sym_bytes {
            self.checkpoints.push(RawCheckpoint {
                callee_va: self.req.entry_va,
                bytes,
            });
        }
    }

    fn handle_symbolic_branch(
        &mut self,
        cond: SymVal,
        target: Target,
        fallthrough: Target,
    ) -> Result<BranchResolution, SymError> {
        // 1. Internal micro-branch diamond (e.g. CMOV, CSEL, shift-by-0 guard).
        if let (Target::Internal(t_id), Target::Internal(f_id)) = (target, fallthrough)
            && let Some(join_id) = self.try_merge_internal_diamond(cond, t_id, f_id)?
        {
            return Ok(BranchResolution::ContinueBlock(join_id));
        }

        // 2. External branch probing: check for short diamond merge or early-exit return arm.
        let t_probe = self.probe_arm(target, 28);
        let f_probe = self.probe_arm(fallthrough, 28);

        // Case 2a: Both arms return quickly -> merge return value with `Ite(cond, t_ret, f_ret)`.
        if let (
            ArmProbe::Returned {
                regs: t_regs,
                mem_writes: t_mem,
            },
            ArmProbe::Returned {
                regs: f_regs,
                mem_writes: f_mem,
            },
        ) = (&t_probe, &f_probe)
        {
            self.merge_state(cond, t_regs, t_mem, f_regs, f_mem);
            return Ok(BranchResolution::Finished);
        }

        // Case 2b: Short diamond reconvergence (e.g. `if (x & 0x80) x ^= 0x1b;`).
        if let (ArmProbe::Trace(t_trace), ArmProbe::Trace(f_trace)) = (&t_probe, &f_probe)
            && let Some((ti, fi, join_pc)) = find_earliest_reconvergence(t_trace, f_trace)
        {
            self.merge_state(
                cond,
                &t_trace[ti].1,
                &t_trace[ti].2,
                &f_trace[fi].1,
                &f_trace[fi].2,
            );
            return Ok(BranchResolution::ContinuePc(join_pc));
        }

        // Case 2c: Early-exit failure branch (`if (a[i] != b[i]) return 0;`).
        let t_returns_early = matches!(t_probe, ArmProbe::Returned { .. });
        let f_returns_early = matches!(f_probe, ArmProbe::Returned { .. });

        if t_returns_early && !f_returns_early {
            if let ArmProbe::Returned { regs: t_regs, .. } = t_probe {
                let t_ret = t_regs.read_var(&mut self.arena, self.abi_regs.ret_reg);
                if self.arm_is_failure_exit(t_ret) {
                    let keep = self.arena.not(cond);
                    self.path_constraints.push(keep);
                    self.pruned_early_branch = true;
                    return self.target_to_resolution(fallthrough);
                }
            }
        } else if f_returns_early
            && !t_returns_early
            && let ArmProbe::Returned { regs: f_regs, .. } = f_probe
        {
            let f_ret = f_regs.read_var(&mut self.arena, self.abi_regs.ret_reg);
            if self.arm_is_failure_exit(f_ret) {
                self.path_constraints.push(cond);
                self.pruned_early_branch = true;
                return self.target_to_resolution(target);
            }
        }

        if self.steps_taken >= self.step_budget {
            return Err(SymError::InsnLimit);
        }

        Err(SymError::SymbolicBranch)
    }

    fn arm_is_failure_exit(&self, ret_val: SymVal) -> bool {
        match self.req.goal {
            SolveGoal::RetEq(v) => ret_val.as_const().is_some_and(|c| c as u64 != v),
            SolveGoal::RetNe(v) => ret_val.as_const().is_some_and(|c| c as u64 == v),
            // In `Auto` / `OutBufEq`, an early return while the other arm continues looping is
            // the mismatch exit (e.g. `return 0;` or `return a[i] - b[i];`).
            SolveGoal::Auto | SolveGoal::OutBufEq { .. } => true,
        }
    }

    fn target_to_resolution(&mut self, target: Target) -> Result<BranchResolution, SymError> {
        match target {
            Target::Internal(id) => Ok(BranchResolution::ContinueBlock(id)),
            Target::External(v) => Ok(BranchResolution::ContinuePc(self.eval_pc_target(v)?)),
            Target::Invalid(_, _) => Err(SymError::DecodeError),
        }
    }

    fn try_merge_internal_diamond(
        &mut self,
        cond: SymVal,
        t_id: usize,
        f_id: usize,
    ) -> Result<Option<usize>, SymError> {
        let saved_regs = self.regs.clone();
        let t_steps = self.probe_internal_arm(t_id, 12);
        self.regs = saved_regs.clone();
        let f_steps = self.probe_internal_arm(f_id, 12);
        self.regs = saved_regs;

        for (ti, (t_blk, t_r, t_m)) in t_steps.iter().enumerate() {
            for (fi, (f_blk, f_r, f_m)) in f_steps.iter().enumerate() {
                if t_blk == f_blk {
                    let _ = (ti, fi);
                    self.merge_state(cond, t_r, t_m, f_r, f_m);
                    return Ok(Some(*t_blk));
                }
            }
        }
        Ok(None)
    }

    fn probe_internal_arm(
        &mut self,
        start_id: usize,
        max_blocks: usize,
    ) -> Vec<(usize, SymRegs, HashMap<u64, SymVal>)> {
        let mut trace = Vec::new();
        let saved_insns = self.insns_lifted;
        self.mem.probe_overlay = Some(HashMap::new());

        let mut cur = start_id;
        for _ in 0..max_blocks {
            trace.push((
                cur,
                self.regs.clone(),
                self.mem.probe_overlay.clone().unwrap_or_default(),
            ));
            let block = self.vm.code.blocks[cur].clone();
            if self.exec_pcode_block(&block.pcode).is_err() {
                break;
            }
            match block.exit {
                BlockExit::Jump {
                    target: Target::Internal(next),
                } => cur = next,
                BlockExit::Branch {
                    cond,
                    target,
                    fallthrough,
                } => {
                    let cv = self.regs.read_val(&mut self.arena, cond);
                    let cb = self.as_bool_bit(cv);
                    if let Some(c) = cb.as_const() {
                        match if c != 0 { target } else { fallthrough } {
                            Target::Internal(next) => cur = next,
                            _ => break,
                        }
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }

        self.mem.probe_overlay = None;
        self.insns_lifted = saved_insns;
        trace
    }

    fn probe_arm(&mut self, target: Target, max_blocks: usize) -> ArmProbe {
        let saved_regs = self.regs.clone();
        let saved_insns = self.insns_lifted;
        let saved_mode = self.isa_mode;
        let sentinel = self.abi_kind.return_sentinel_va();

        self.mem.probe_overlay = Some(HashMap::new());
        let mut trace: Vec<(u64, SymRegs, HashMap<u64, SymVal>)> = Vec::new();
        let mut result = ArmProbe::Failed;

        let mut next_block = match target {
            Target::Internal(id) => Some(id),
            Target::External(v) => match self.eval_pc_target(v) {
                Ok(pc) if pc == sentinel => {
                    result = ArmProbe::Returned {
                        regs: Box::new(self.regs.clone()),
                        mem_writes: HashMap::new(),
                    };
                    None
                }
                Ok(pc) => {
                    trace.push((pc, self.regs.clone(), HashMap::new()));
                    self.lift_block_id(pc).ok()
                }
                Err(_) => None,
            },
            Target::Invalid(_, _) => None,
        };

        let mut steps = 0usize;
        while let Some(bid) = next_block {
            if steps >= max_blocks {
                result = ArmProbe::Trace(trace);
                break;
            }
            steps += 1;
            let block = self.vm.code.blocks[bid].clone();
            if self.exec_pcode_block(&block.pcode).is_err() {
                break;
            }
            match block.exit {
                BlockExit::Jump { target } => match target {
                    Target::Internal(id) => next_block = Some(id),
                    Target::External(v) => match self.eval_pc_target(v) {
                        Ok(pc) if pc == sentinel => {
                            result = ArmProbe::Returned {
                                regs: Box::new(self.regs.clone()),
                                mem_writes: self.mem.probe_overlay.clone().unwrap_or_default(),
                            };
                            break;
                        }
                        Ok(pc) => {
                            trace.push((
                                pc,
                                self.regs.clone(),
                                self.mem.probe_overlay.clone().unwrap_or_default(),
                            ));
                            next_block = self.lift_block_id(pc).ok();
                        }
                        Err(_) => break,
                    },
                    Target::Invalid(_, _) => break,
                },
                BlockExit::Return { target } => match self.eval_pc_target(target) {
                    Ok(pc) if pc == sentinel => {
                        result = ArmProbe::Returned {
                            regs: Box::new(self.regs.clone()),
                            mem_writes: self.mem.probe_overlay.clone().unwrap_or_default(),
                        };
                        break;
                    }
                    Ok(pc) => {
                        trace.push((
                            pc,
                            self.regs.clone(),
                            self.mem.probe_overlay.clone().unwrap_or_default(),
                        ));
                        next_block = self.lift_block_id(pc).ok();
                    }
                    Err(_) => break,
                },
                BlockExit::Branch {
                    cond,
                    target,
                    fallthrough,
                } => {
                    let cv = self.regs.read_val(&mut self.arena, cond);
                    let cb = self.as_bool_bit(cv);
                    if let Some(c) = cb.as_const() {
                        match if c != 0 { target } else { fallthrough } {
                            Target::Internal(id) => next_block = Some(id),
                            Target::External(v) => match self.eval_pc_target(v) {
                                Ok(pc) if pc == sentinel => {
                                    result = ArmProbe::Returned {
                                        regs: Box::new(self.regs.clone()),
                                        mem_writes: self
                                            .mem
                                            .probe_overlay
                                            .clone()
                                            .unwrap_or_default(),
                                    };
                                    break;
                                }
                                Ok(pc) => {
                                    trace.push((
                                        pc,
                                        self.regs.clone(),
                                        self.mem.probe_overlay.clone().unwrap_or_default(),
                                    ));
                                    next_block = self.lift_block_id(pc).ok();
                                }
                                Err(_) => break,
                            },
                            Target::Invalid(_, _) => break,
                        }
                    } else {
                        // Hit another symbolic branch while probing (e.g., next loop iteration!).
                        result = ArmProbe::Trace(trace);
                        break;
                    }
                }
                BlockExit::Call { .. } => {
                    result = ArmProbe::Trace(trace);
                    break;
                }
            }
        }

        self.mem.probe_overlay = None;
        self.regs = saved_regs;
        self.insns_lifted = saved_insns;
        self.isa_mode = saved_mode;
        result
    }

    fn merge_state(
        &mut self,
        cond: SymVal,
        t_regs: &SymRegs,
        t_mem: &HashMap<u64, SymVal>,
        f_regs: &SymRegs,
        f_mem: &HashMap<u64, SymVal>,
    ) {
        let mut all_reg_keys: HashSet<isize> =
            HashSet::with_capacity(t_regs.bytes.len() + f_regs.bytes.len());
        all_reg_keys.extend(t_regs.bytes.keys().copied());
        all_reg_keys.extend(f_regs.bytes.keys().copied());
        let mut merged_regs = SymRegs::new(self.abi_regs.ret_reg);
        merged_regs.ret_last_write_bytes =
            if t_regs.ret_last_write_bytes == 1 && f_regs.ret_last_write_bytes == 1 {
                1
            } else {
                self.abi_regs.ret_reg.size
            };
        for k in all_reg_keys {
            let tv = t_regs.read_byte(k);
            let fv = f_regs.read_byte(k);
            let mv = self.arena.ite(cond, tv, fv);
            merged_regs.write_byte(k, mv);
        }
        self.regs = merged_regs;

        let mut all_mem_keys: HashSet<u64> = HashSet::with_capacity(t_mem.len() + f_mem.len());
        all_mem_keys.extend(t_mem.keys().copied());
        all_mem_keys.extend(f_mem.keys().copied());
        for addr in all_mem_keys {
            let base = self.mem.read_byte(addr);
            let tv = t_mem.get(&addr).copied().unwrap_or(base);
            let fv = f_mem.get(&addr).copied().unwrap_or(base);
            let mv = self.arena.ite(cond, tv, fv);
            self.mem.write_byte(addr, mv);
        }
    }
}

enum BranchResolution {
    ContinueBlock(usize),
    ContinuePc(u64),
    Finished,
}

enum ArmProbe {
    Returned {
        regs: Box<SymRegs>,
        mem_writes: HashMap<u64, SymVal>,
    },
    Trace(Vec<(u64, SymRegs, HashMap<u64, SymVal>)>),
    Failed,
}

fn find_earliest_reconvergence(
    t: &[(u64, SymRegs, HashMap<u64, SymVal>)],
    f: &[(u64, SymRegs, HashMap<u64, SymVal>)],
) -> Option<(usize, usize, u64)> {
    let mut best: Option<(usize, usize, usize, u64)> = None;
    for (ti, (tpc, _, _)) in t.iter().enumerate() {
        for (fi, (fpc, _, _)) in f.iter().enumerate() {
            if tpc == fpc {
                let cost = ti + fi;
                if best.is_none_or(|b| cost < b.0) {
                    best = Some((cost, ti, fi, *tpc));
                }
            }
        }
    }
    best.map(|(_, ti, fi, pc)| (ti, fi, pc))
}

fn discover_libc_stubs(target: &ParsedTarget) -> HashMap<u64, LibcStubKind> {
    let mut map = HashMap::new();
    for (name, &va) in &target.symbols {
        let clean = name.trim_start_matches('_');
        let kind = match clean {
            "memcpy" | "memcpy_chk" => Some(LibcStubKind::Memcpy),
            "memmove" | "memmove_chk" => Some(LibcStubKind::Memmove),
            "memset" | "memset_chk" => Some(LibcStubKind::Memset),
            "memcmp" => Some(LibcStubKind::Memcmp),
            "bcmp" => Some(LibcStubKind::Bcmp),
            _ => None,
        };
        if let Some(k) = kind {
            map.insert(va, k);
        }
    }
    map
}

fn setup_sym_call(
    arena: &mut BvArena,
    regs: &mut SymRegs,
    mem: &mut SymMem<'_>,
    abi_regs: &AbiRegs,
    args: &[u64],
) {
    let reg_count = abi_regs.arg_regs.len();
    for (i, &val) in args.iter().take(reg_count).enumerate() {
        regs.write_var_u64(arena, abi_regs.arg_regs[i], val);
    }
    let stack_args = if args.len() > reg_count {
        &args[reg_count..]
    } else {
        &[]
    };
    let sentinel = abi_regs.kind.return_sentinel_va();
    let stack_top = abi_regs.kind.stack_top();

    match abi_regs.kind {
        AbiKind::SysVAmd64 => {
            let extra_bytes = (((stack_args.len() as u64) * 8) + 15) & !15;
            let sp = stack_top - extra_bytes - 8;
            mem.write_concrete_bytes(arena, sp, SymVal::konst(u128::from(sentinel), 64), 8);
            for (i, &val) in stack_args.iter().enumerate() {
                mem.write_concrete_bytes(
                    arena,
                    sp + 8 + (i as u64) * 8,
                    SymVal::konst(u128::from(val), 64),
                    8,
                );
            }
            regs.write_var_u64(arena, abi_regs.sp_reg, sp);
        }
        AbiKind::Win64 => {
            let extra_bytes = (((stack_args.len() as u64) * 8) + 15) & !15;
            let sp = stack_top - 32 - extra_bytes - 8;
            mem.write_concrete_bytes(arena, sp, SymVal::konst(u128::from(sentinel), 64), 8);
            for (i, &val) in stack_args.iter().enumerate() {
                mem.write_concrete_bytes(
                    arena,
                    sp + 40 + (i as u64) * 8,
                    SymVal::konst(u128::from(val), 64),
                    8,
                );
            }
            regs.write_var_u64(arena, abi_regs.sp_reg, sp);
        }
        AbiKind::Aapcs64 => {
            let extra_bytes = (((stack_args.len() as u64) * 8) + 15) & !15;
            let sp = stack_top - extra_bytes;
            for (i, &val) in stack_args.iter().enumerate() {
                mem.write_concrete_bytes(
                    arena,
                    sp + (i as u64) * 8,
                    SymVal::konst(u128::from(val), 64),
                    8,
                );
            }
            regs.write_var_u64(arena, abi_regs.sp_reg, sp);
            if let Some(lr) = abi_regs.lr_reg {
                regs.write_var_u64(arena, lr, sentinel);
            }
        }
        AbiKind::X86Cdecl => {
            let extra_bytes = (((stack_args.len() as u64) * 4) + 15) & !15;
            let sp = stack_top - extra_bytes - 4;
            mem.write_concrete_bytes(arena, sp, SymVal::konst(u128::from(sentinel as u32), 32), 4);
            for (i, &val) in stack_args.iter().enumerate() {
                mem.write_concrete_bytes(
                    arena,
                    sp + 4 + (i as u64) * 4,
                    SymVal::konst(u128::from(val as u32), 32),
                    4,
                );
            }
            regs.write_var_u64(arena, abi_regs.sp_reg, sp);
        }
        AbiKind::Arm32Aapcs => {
            let extra_bytes = (((stack_args.len() as u64) * 4) + 7) & !7;
            let sp = stack_top - extra_bytes;
            for (i, &val) in stack_args.iter().enumerate() {
                mem.write_concrete_bytes(
                    arena,
                    sp + (i as u64) * 4,
                    SymVal::konst(u128::from(val as u32), 32),
                    4,
                );
            }
            regs.write_var_u64(arena, abi_regs.sp_reg, sp);
            if let Some(lr) = abi_regs.lr_reg {
                regs.write_var_u64(arena, lr, sentinel);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Goal & `FinalCompare` Extraction
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct AutoRetCheck {
    expect_nonzero: bool,
    mask: u64,
}

enum ExtractedGoal {
    Unsat,
    NoGoal,
    Target {
        final_state: Vec<SymVal>,
        target_bytes: Vec<u8>,
        final_compare_stage: Option<TransformStage>,
        auto_ret_check: Option<AutoRetCheck>,
        extra_predicates: Vec<SymVal>,
    },
}

fn extract_goal_and_state(
    arena: &mut BvArena,
    exec: &SymExecOutput,
    req: &SolveTransformRequest,
) -> ExtractedGoal {
    match &req.goal {
        SolveGoal::OutBufEq { arg_idx, bytes } => {
            let Some(final_state) = exec.final_buf_bytes.get(arg_idx).cloned() else {
                return ExtractedGoal::NoGoal;
            };
            if final_state.len() < bytes.len() {
                return ExtractedGoal::NoGoal;
            }
            ExtractedGoal::Target {
                final_state: final_state[..bytes.len()].to_vec(),
                target_bytes: bytes.clone(),
                final_compare_stage: None,
                auto_ret_check: None,
                extra_predicates: exec.path_constraints.clone(),
            }
        }
        SolveGoal::RetEq(expected) => {
            let rw = exec.ret_val.width();
            let pred = arena.eq(exec.ret_val, SymVal::konst(u128::from(*expected), rw));
            extract_from_predicates(arena, exec, req.entry_va, pred, None)
        }
        SolveGoal::RetNe(forbidden) => {
            let rw = exec.ret_val.width();
            let eq = arena.eq(exec.ret_val, SymVal::konst(u128::from(*forbidden), rw));
            let pred = arena.not(eq);
            extract_from_predicates(arena, exec, req.entry_va, pred, None)
        }
        SolveGoal::Auto => {
            let (auto_ret, auto_ret_mask) = if exec.ret_last_write_bytes == 1 {
                (arena.extract(exec.ret_val, 0, 8), 0xffu64)
            } else {
                (exec.ret_val, u64::MAX)
            };
            let make_check = |expect_nonzero: bool| {
                Some(AutoRetCheck {
                    expect_nonzero,
                    mask: auto_ret_mask,
                })
            };

            if let Some(c) = auto_ret.as_const() {
                if exec.path_constraints.is_empty() {
                    return ExtractedGoal::NoGoal;
                }
                return extract_from_predicates(
                    arena,
                    exec,
                    req.entry_va,
                    SymVal::konst(1, 1),
                    make_check(c != 0),
                );
            }

            // Try `ret != 0` (match-returns-1, e.g. `sete al`, `pcmpeqb+pmovmskb == 0xffff`,
            // `NEON_cmeq+uminv == 0xff`).
            let rw = auto_ret.width();
            let ret_eq_0 = arena.eq(auto_ret, SymVal::konst(0, rw));
            let ret_ne_0 = arena.not(ret_eq_0);

            let (eqs_ne, rem_ne, unsat_ne) =
                decompose_predicate_list(arena, ret_ne_0, &exec.path_constraints);
            if !unsat_ne && !eqs_ne.is_empty() && rem_ne.is_empty() {
                return finish_extracted_equalities(
                    arena,
                    exec,
                    req.entry_va,
                    eqs_ne,
                    rem_ne,
                    make_check(true),
                );
            }

            // Try `ret == 0` (`memcmp`-style signed Ite chain or OR-accumulator returning 0 on match).
            let (eqs_eq0, rem_eq0, unsat_eq0) =
                decompose_predicate_list(arena, ret_eq_0, &exec.path_constraints);
            if !unsat_eq0 && !eqs_eq0.is_empty() && rem_eq0.is_empty() {
                return finish_extracted_equalities(
                    arena,
                    exec,
                    req.entry_va,
                    eqs_eq0,
                    rem_eq0,
                    make_check(false),
                );
            }

            if !unsat_ne && (!eqs_ne.is_empty() || !rem_ne.is_empty()) {
                return finish_extracted_equalities(
                    arena,
                    exec,
                    req.entry_va,
                    eqs_ne,
                    rem_ne,
                    make_check(true),
                );
            }
            if !unsat_eq0 && (!eqs_eq0.is_empty() || !rem_eq0.is_empty()) {
                return finish_extracted_equalities(
                    arena,
                    exec,
                    req.entry_va,
                    eqs_eq0,
                    rem_eq0,
                    make_check(false),
                );
            }

            ExtractedGoal::NoGoal
        }
    }
}

fn extract_from_predicates(
    arena: &mut BvArena,
    exec: &SymExecOutput,
    entry_va: u64,
    ret_pred: SymVal,
    auto_ret_check: Option<AutoRetCheck>,
) -> ExtractedGoal {
    let (eqs, rem, unsat) = decompose_predicate_list(arena, ret_pred, &exec.path_constraints);
    if unsat {
        return ExtractedGoal::Unsat;
    }
    if eqs.is_empty() && rem.is_empty() {
        return ExtractedGoal::NoGoal;
    }
    finish_extracted_equalities(arena, exec, entry_va, eqs, rem, auto_ret_check)
}

fn finish_extracted_equalities(
    arena: &mut BvArena,
    exec: &SymExecOutput,
    entry_va: u64,
    byte_eqs: Vec<(SymVal, u8)>,
    rem: Vec<SymVal>,
    auto_ret_check: Option<AutoRetCheck>,
) -> ExtractedGoal {
    // Deduplicate identical byte equations and check for contradictions.
    let mut eq_map: HashMap<SymVal, u8> = HashMap::new();
    let mut ordered_eqs: Vec<(SymVal, u8)> = Vec::new();
    for (expr, val) in byte_eqs {
        if let Some(c) = expr.as_const() {
            if (c as u8) != val {
                return ExtractedGoal::Unsat;
            }
            continue;
        }
        if let Some(&prev) = eq_map.get(&expr) {
            if prev != val {
                return ExtractedGoal::Unsat;
            }
        } else {
            eq_map.insert(expr, val);
            ordered_eqs.push((expr, val));
        }
    }

    // Reorder `ordered_eqs` to match the final checkpoint's state-buffer byte order if available.
    if let Some(last_cp) = exec.checkpoints.last()
        && last_cp.bytes.len() == ordered_eqs.len()
        && last_cp.bytes.iter().all(|b| eq_map.contains_key(b))
    {
        ordered_eqs = last_cp.bytes.iter().map(|&b| (b, eq_map[&b])).collect();
    }

    let final_state: Vec<SymVal> = ordered_eqs.iter().map(|&(e, _)| e).collect();
    let target_bytes: Vec<u8> = ordered_eqs.iter().map(|&(_, b)| b).collect();

    // Attribute `target_va` if `target_bytes` matches a concrete `.rodata` read.
    let target_va = if !target_bytes.is_empty() {
        find_rodata_target_va(&exec.rodata_reads, &exec.rodata_bytes, &target_bytes)
    } else {
        None
    };

    let in_bits = (final_state.len() * 8).min(usize::from(u16::MAX)) as u16;
    let final_compare_stage = Some(TransformStage {
        callee_va: entry_va,
        kind: StageKind::FinalCompare,
        in_bits: if in_bits > 0 {
            in_bits
        } else {
            (exec.total_sym_bytes * 8).min(usize::from(u16::MAX)) as u16
        },
        out_bits: 1,
        rank: None,
        invertible: true,
        table_va: None,
        table_len: None,
        table_bijective: None,
        target_va,
        target_bytes: target_bytes.clone(),
        rounds: 1,
        detail_code: 0,
    });

    let _ = arena;
    ExtractedGoal::Target {
        final_state,
        target_bytes,
        final_compare_stage,
        auto_ret_check,
        extra_predicates: rem,
    }
}

fn find_rodata_target_va(
    reads: &[(u64, Vec<u8>)],
    rodata_bytes: &BTreeMap<u64, u8>,
    target: &[u8],
) -> Option<u64> {
    // Exact block match first (e.g. `pcmpeqb xmm0, [0x402010]`).
    for (va, bytes) in reads.iter().rev() {
        if bytes.as_slice() == target {
            return Some(*va);
        }
        if bytes.len() > target.len()
            && let Some(pos) = bytes.windows(target.len()).position(|w| w == target)
        {
            return Some(va.wrapping_add(pos as u64));
        }
    }
    // Contiguous multi-read match (e.g. byte-by-byte or dword-by-dword loop over `.rodata`).
    if target.len() >= 4 {
        for &start_va in rodata_bytes.keys() {
            let mut matched = true;
            for (i, &tb) in target.iter().enumerate() {
                if rodata_bytes.get(&start_va.wrapping_add(i as u64)).copied() != Some(tb) {
                    matched = false;
                    break;
                }
            }
            if matched {
                return Some(start_va);
            }
        }
    }
    None
}

/// Decompose a conjunction of 1-bit predicates into byte equalities `(expr_8bit, const_byte)`.
fn decompose_predicate_list(
    arena: &mut BvArena,
    main_pred: SymVal,
    path_preds: &[SymVal],
) -> (Vec<(SymVal, u8)>, Vec<SymVal>, bool) {
    let mut work = Vec::with_capacity(1 + path_preds.len());
    work.push(main_pred);
    work.extend_from_slice(path_preds);

    let mut eqs: Vec<(SymVal, u8)> = Vec::new();
    let mut rem: Vec<SymVal> = Vec::new();
    let mut visited: HashSet<SymVal> = HashSet::new();

    while let Some(pred) = work.pop() {
        if !visited.insert(pred) {
            continue;
        }
        if let Some(c) = pred.as_const() {
            if c == 0 {
                return (Vec::new(), Vec::new(), true);
            }
            continue;
        }
        let Some(pid) = pred.as_node() else { continue };
        match arena.node(pid) {
            BvNode::And(a, b, 1) => {
                work.push(b);
                work.push(a);
            }
            BvNode::Not(inner, 1) => match arena.node(inner) {
                BvNode::Or(a, b, 1) => {
                    let na = arena.not(a);
                    let nb = arena.not(b);
                    work.push(nb);
                    work.push(na);
                }
                BvNode::Eq(x, SymVal::Const { val: 0, width: w }) => {
                    // `x != 0`: check for `NEON_uminv` / `Ite(p, c!=0, 0)` / `Zext(bit, w)`.
                    if !decompose_nonzero(arena, x, w, &mut work) {
                        rem.push(pred);
                    }
                }
                BvNode::Not(inner2, 1) => {
                    work.push(SymVal::Node {
                        id: inner2,
                        width: 1,
                    });
                }
                _ => rem.push(pred),
            },
            BvNode::Eq(a, b) => {
                if let Some(c) = b.as_const() {
                    if !decompose_eq_const(arena, a, c, &mut work, &mut eqs) {
                        rem.push(pred);
                    }
                } else if let Some(c) = a.as_const() {
                    if !decompose_eq_const(arena, b, c, &mut work, &mut eqs) {
                        rem.push(pred);
                    }
                } else {
                    rem.push(pred);
                }
            }
            _ => rem.push(pred),
        }
    }

    (eqs, rem, false)
}

fn decompose_nonzero(arena: &mut BvArena, x: SymVal, _w: u8, work: &mut Vec<SymVal>) -> bool {
    let Some(xid) = x.as_node() else {
        return false;
    };
    match arena.node(xid) {
        BvNode::Zext { src, .. } => {
            let sw = arena.node_width(src);
            if sw == 1 {
                work.push(SymVal::Node { id: src, width: 1 });
                return true;
            }
            decompose_nonzero(arena, SymVal::Node { id: src, width: sw }, sw, work)
        }
        BvNode::Ite { cond, t, e, .. } => {
            if let (Some(ct), Some(ce)) = (t.as_const(), e.as_const()) {
                match (ct != 0, ce != 0) {
                    (true, false) => {
                        work.push(SymVal::Node { id: cond, width: 1 });
                        return true;
                    }
                    (false, true) => {
                        let nc = arena.not(SymVal::Node { id: cond, width: 1 });
                        work.push(nc);
                        return true;
                    }
                    _ => {}
                }
            }
            // `NEON_uminv`: `min_u(t, e) = Ite(Ult(t, e), t, e) != 0` iff `t != 0 && e != 0`.
            if let BvNode::Ult(ua, ub) = arena.node(cond)
                && ua == t
                && ub == e
            {
                let z = SymVal::konst(0, t.width());
                let eq_t = arena.eq(t, z);
                let ne_t = arena.not(eq_t);
                let eq_e = arena.eq(e, z);
                let ne_e = arena.not(eq_e);
                work.push(ne_e);
                work.push(ne_t);
                return true;
            }
            false
        }
        _ => false,
    }
}

fn decompose_eq_const(
    arena: &mut BvArena,
    expr: SymVal,
    c: u128,
    work: &mut Vec<SymVal>,
    eqs: &mut Vec<(SymVal, u8)>,
) -> bool {
    let w = expr.width();
    if let Some(ec) = expr.as_const() {
        if ec != (c & bit_mask(w)) {
            work.push(SymVal::konst(0, 1));
        }
        return true;
    }
    let Some(eid) = expr.as_node() else {
        return false;
    };

    // Unwrap structural wrappers first.
    match arena.node(eid) {
        BvNode::Zext { src, .. } => {
            let sw = arena.node_width(src);
            if (c >> sw) != 0 {
                work.push(SymVal::konst(0, 1));
                return true;
            }
            return decompose_eq_const(arena, SymVal::Node { id: src, width: sw }, c, work, eqs);
        }
        BvNode::Xor(x, SymVal::Const { val: k, .. }, _) => {
            return decompose_eq_const(arena, x, (c ^ k) & bit_mask(w), work, eqs);
        }
        BvNode::Add(x, SymVal::Const { val: k, .. }, _) => {
            return decompose_eq_const(arena, x, c.wrapping_sub(k) & bit_mask(w), work, eqs);
        }
        BvNode::Not(inner, _) => {
            return decompose_eq_const(
                arena,
                SymVal::Node {
                    id: inner,
                    width: w,
                },
                (!c) & bit_mask(w),
                work,
                eqs,
            );
        }
        BvNode::Or(a, b, _) if c == 0 => {
            // `(a | b) == 0` iff `a == 0 && b == 0` (covers branchless OR-accumulators!).
            let p1 = arena.eq(a, SymVal::konst(0, w));
            let p2 = arena.eq(b, SymVal::konst(0, w));
            work.push(p2);
            work.push(p1);
            return true;
        }
        BvNode::And(a, b, _) if c == bit_mask(w) => {
            // `(a & b) == all1` iff `a == all1 && b == all1`.
            let p1 = arena.eq(a, SymVal::konst(bit_mask(w), w));
            let p2 = arena.eq(b, SymVal::konst(bit_mask(w), w));
            work.push(p2);
            work.push(p1);
            return true;
        }
        BvNode::Ite { cond, t, e, .. } => {
            if let (Some(ct), Some(ce)) = (t.as_const(), e.as_const()) {
                match (ct == c, ce == c) {
                    (true, false) => {
                        work.push(SymVal::Node { id: cond, width: 1 });
                        return true;
                    }
                    (false, true) => {
                        let nc = arena.not(SymVal::Node { id: cond, width: 1 });
                        work.push(nc);
                        return true;
                    }
                    (false, false) => {
                        work.push(SymVal::konst(0, 1));
                        return true;
                    }
                    (true, true) => return true,
                }
            }
            // `max_u(t, e) = Ite(Ult(e, t), t, e) == 0` iff `t == 0 && e == 0` (`NEON_umaxv`).
            if c == 0
                && let BvNode::Ult(ua, ub) = arena.node(cond)
                && ua == e
                && ub == t
            {
                let p1 = arena.eq(t, SymVal::konst(0, w));
                let p2 = arena.eq(e, SymVal::konst(0, w));
                work.push(p2);
                work.push(p1);
                return true;
            }
            // `min_u(t, e) = Ite(Ult(t, e), t, e) == all1` iff `t == all1 && e == all1` (`NEON_uminv`).
            if c == bit_mask(w)
                && let BvNode::Ult(ua, ub) = arena.node(cond)
                && ua == t
                && ub == e
            {
                let p1 = arena.eq(t, SymVal::konst(bit_mask(w), w));
                let p2 = arena.eq(e, SymVal::konst(bit_mask(w), w));
                work.push(p2);
                work.push(p1);
                return true;
            }
            // `memcmp` `Ite` chain fast path: when `(e == 0) <=> cond` (or `e` is provably
            // nonzero), `Ite(cond, t, e) == 0` is equivalent to `cond && t == 0`. Handle both
            // polarities in case `BvArena::ite` swapped branches to eliminate `Not(cond)`.
            if c == 0 {
                let cond_val = SymVal::Node { id: cond, width: 1 };
                let e_eq0 = arena.eq(e, SymVal::konst(0, w));
                if e_eq0 == cond_val || e_eq0.as_const() == Some(0) {
                    let pt = arena.eq(t, SymVal::konst(0, w));
                    work.push(pt);
                    work.push(cond_val);
                    return true;
                }
                let not_cond = arena.not(cond_val);
                let t_eq0 = arena.eq(t, SymVal::konst(0, w));
                if t_eq0 == not_cond || t_eq0.as_const() == Some(0) {
                    let pe = arena.eq(e, SymVal::konst(0, w));
                    work.push(pe);
                    work.push(not_cond);
                    return true;
                }
            }
        }
        BvNode::Concat { lo, hi } => {
            let lw = lo.width();
            let lo_c = c & bit_mask(lw);
            let hi_c = (c >> lw) & bit_mask(hi.width());
            let p1 = arena.eq(lo, SymVal::konst(lo_c, lw));
            let p2 = arena.eq(hi, SymVal::konst(hi_c, hi.width()));
            work.push(p2);
            work.push(p1);
            return true;
        }
        // `pmovmskb` bit-packed OR/ADD of shifted 1-bit predicates!
        BvNode::Or(_, _, _) | BvNode::Add(_, _, _) => {
            let mut bit_terms = Vec::new();
            if collect_disjoint_shifted_bits(arena, expr, 0, &mut bit_terms)
                && !bit_terms.is_empty()
            {
                let mut used_mask = 0u128;
                let mut ok = true;
                for &(bit_pos, _) in &bit_terms {
                    if bit_pos >= w || ((used_mask >> bit_pos) & 1) != 0 {
                        ok = false;
                        break;
                    }
                    used_mask |= 1u128 << bit_pos;
                }
                if ok && ((c & !used_mask) == 0) {
                    for (bit_pos, bit_expr) in bit_terms {
                        let expected_bit = (c >> bit_pos) & 1;
                        let p = arena.eq(bit_expr, SymVal::konst(expected_bit, 1));
                        work.push(p);
                    }
                    return true;
                }
            }
        }
        _ => {}
    }

    // Direct 8-bit byte equality!
    if w == 8 {
        eqs.push((expr, c as u8));
        return true;
    }

    // Multi-byte word equality (16/32/64/128-bit): split into little-endian 8-bit slices!
    if w.is_multiple_of(8) && w >= 16 {
        let nbytes = w / 8;
        for i in 0..nbytes {
            let byte_expr = arena.extract(expr, i * 8, 8);
            let byte_val = ((c >> (i * 8)) & 0xff) as u8;
            eqs.push((byte_expr, byte_val));
        }
        return true;
    }

    // 1-bit predicate equality (`p == 1` or `p == 0`).
    if w == 1 {
        let p = if c == 1 { expr } else { arena.not(expr) };
        work.push(p);
        return true;
    }

    false
}

/// Recognize bit-packed sums/ORs of shifted 1-bit expressions (such as x86 `pmovmskb`),
/// including nested `((acc << 1) | bit)` shift-accumulators emitted by SLEIGH.
fn collect_disjoint_shifted_bits(
    arena: &BvArena,
    expr: SymVal,
    shift_offset: u8,
    out: &mut Vec<(u8, SymVal)>,
) -> bool {
    if expr.as_const() == Some(0) {
        return true;
    }
    let Some(id) = expr.as_node() else {
        return false;
    };
    match arena.node(id) {
        BvNode::Or(a, b, _) | BvNode::Add(a, b, _) => {
            collect_disjoint_shifted_bits(arena, a, shift_offset, out)
                && collect_disjoint_shifted_bits(arena, b, shift_offset, out)
        }
        BvNode::Shl(inner, SymVal::Const { val: s, .. }, _) => {
            let Some(next_off) = shift_offset.checked_add(s as u8) else {
                return false;
            };
            collect_disjoint_shifted_bits(arena, inner, next_off, out)
        }
        BvNode::Zext { src, .. } => {
            let sw = arena.node_width(src);
            collect_disjoint_shifted_bits(
                arena,
                SymVal::Node { id: src, width: sw },
                shift_offset,
                out,
            )
        }
        BvNode::Concat { lo, hi } => {
            let Some(hi_off) = shift_offset.checked_add(lo.width()) else {
                return false;
            };
            collect_disjoint_shifted_bits(arena, lo, shift_offset, out)
                && collect_disjoint_shifted_bits(arena, hi, hi_off, out)
        }
        _ => {
            if let Some(bit) = unwrap_single_bit(arena, expr) {
                out.push((shift_offset, bit));
                true
            } else {
                false
            }
        }
    }
}

fn unwrap_single_bit(arena: &BvArena, expr: SymVal) -> Option<SymVal> {
    if expr.width() == 1 {
        return Some(expr);
    }
    let id = expr.as_node()?;
    match arena.node(id) {
        BvNode::Zext { src, .. } => {
            let sw = arena.node_width(src);
            unwrap_single_bit(arena, SymVal::Node { id: src, width: sw })
        }
        BvNode::And(x, SymVal::Const { val: 1, .. }, _) => {
            let xid = x.as_node()?;
            match arena.node(xid) {
                BvNode::Zext { src, .. } if arena.node_width(src) == 1 => {
                    Some(SymVal::Node { id: src, width: 1 })
                }
                _ => unwrap_single_bit(arena, x),
            }
        }
        BvNode::Lshr(x, SymVal::Const { val: s, .. }, w) if s == u128::from(w - 1) => {
            let xid = x.as_node()?;
            if let BvNode::Ite { cond, t, e, .. } = arena.node(xid)
                && let (Some(ct), Some(ce)) = (t.as_const(), e.as_const())
            {
                let bt = (ct >> (w - 1)) & 1;
                let be = (ce >> (w - 1)) & 1;
                if bt == 1 && be == 0 {
                    return Some(SymVal::Node { id: cond, width: 1 });
                }
            }
            None
        }
        BvNode::Ite { cond, t, e, .. } => {
            if t.as_const() == Some(1) && e.as_const() == Some(0) {
                return Some(SymVal::Node { id: cond, width: 1 });
            }
            None
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Stage Decomposition & Algebraic Classifiers
// ---------------------------------------------------------------------------

struct StageModel {
    meta: TransformStage,
    in_state: Vec<SymVal>,
    out_state: Vec<SymVal>,
    repr: StageRepr,
}

enum StageRepr {
    ConstXor {
        key: Vec<u8>,
    },
    Gf2Linear {
        /// Row-major bit-packed matrix `M` (`out_bits` rows, `ceil(in_bits/64)` words per row).
        rows: Vec<Vec<u64>>,
        const_bits: Vec<bool>,
    },
    SubBytes {
        perm: Vec<usize>,
        in_xor: Vec<u8>,
        out_xor: Vec<u8>,
        table_ids: Vec<u16>,
    },
    Feistel {
        /// Output indices that copy input indices directly: `(out_idx, in_idx, xor_const)`.
        pass_map: Vec<(usize, usize, u8)>,
        /// Remaining half updated as `other_out = other_in (op) F(pass)`.
        other_op: FeistelOp,
        /// Byte width of each `other` lane (1 for XOR/byte-add, 4 or 8 for word-add/sub).
        lane_bytes: usize,
        /// `(out_byte_start, in_byte_start, f_expr)` per lane of `other`.
        other_lanes: Vec<(usize, usize, SymVal)>,
    },
    AffineMod {
        lane_bytes: usize,
        /// Per output lane: `(in_lane_idx, ops_from_in_to_out)`.
        lanes: Vec<(usize, Vec<AffineLaneOp>)>,
    },
    LaneNonlinear {
        /// Per output byte: `(in_byte_idx, lut[in_byte] -> out_byte)`.
        lanes: Vec<(usize, [u8; 256])>,
    },
    Arx,
    NonInvertible,
    FinalCompare,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FeistelOp {
    Xor,
    Add,
    SubFromF, // out = F(pass) - prev  => prev = F(pass) - out
}

#[derive(Clone, Copy)]
enum AffineLaneOp {
    Xor(u64),
    Not,
    Add(u64),
    Sub(u64),
    SubFrom(u64),
    MulOdd(u64),
    Rotl(u32),
    Rotr(u32),
}

fn build_checkpoint_chain(
    init_state: &[SymVal],
    raw: &[RawCheckpoint],
    final_opt: Option<(u64, Vec<SymVal>)>,
) -> Vec<(u64, Vec<SymVal>)> {
    let mut chain: Vec<(u64, Vec<SymVal>)> = Vec::new();
    chain.push((0, init_state.to_vec()));
    for cp in raw {
        if cp.bytes.len() == init_state.len() && chain.last().is_none_or(|p| p.1 != cp.bytes) {
            chain.push((cp.callee_va, cp.bytes.clone()));
        }
    }
    if let Some((va, final_state)) = final_opt
        && chain.last().is_none_or(|p| p.1 != final_state)
    {
        chain.push((va, final_state));
    }
    chain
}

fn decompose_checkpoint_chain(
    arena: &mut BvArena,
    chain: &mut [(u64, Vec<SymVal>)],
) -> Vec<StageModel> {
    let mut out = Vec::new();
    for pair in chain.windows(2) {
        let s_in = &pair[0].1;
        let callee_va = pair[1].0;
        let s_out = &pair[1].1;
        if s_in == s_out {
            continue;
        }
        let mut sub = decompose_transition(arena, s_in, s_out, callee_va, 0);
        out.append(&mut sub);
    }
    out
}

fn decompose_transition(
    arena: &mut BvArena,
    s_in: &[SymVal],
    s_out: &[SymVal],
    callee_va: u64,
    depth: usize,
) -> Vec<StageModel> {
    if s_in == s_out {
        return Vec::new();
    }

    // 1. Direct single-stage classifiers.
    if let Some(st) = try_classify_direct(arena, s_in, s_out, callee_va) {
        return vec![st];
    }

    if depth < 24 {
        // 2. SPN / TableLookup frontier splitting: peels `SubBytes` + `Gf2Linear` (even across
        //    fully inlined/unrolled multi-round SPN ciphers!).
        if s_in.len() == s_out.len()
            && let Some(split) = try_split_table_frontier(arena, s_in, s_out, callee_va, depth)
        {
            return split;
        }

        // 3. Unrolled Feistel backward peeling: peels one Feistel round off the end of `s_out`.
        if s_in.len() == s_out.len()
            && s_in.len().is_multiple_of(2)
            && let Some(split) = try_peel_feistel_backward(arena, s_in, s_out, callee_va, depth)
        {
            return split;
        }
    }

    // 4. Fallback classification (`NonInvertible` if strictly compressing, else `Arx`).
    let in_bits = (s_in.len() * 8).min(usize::from(u16::MAX)) as u16;
    let out_bits = (s_out.len() * 8).min(usize::from(u16::MAX)) as u16;
    if out_bits < in_bits {
        return vec![StageModel {
            meta: TransformStage {
                callee_va,
                kind: StageKind::NonInvertible,
                in_bits,
                out_bits,
                rank: None,
                invertible: false,
                table_va: None,
                table_len: None,
                table_bijective: None,
                target_va: None,
                target_bytes: Vec::new(),
                rounds: 1,
                detail_code: 1,
            },
            in_state: s_in.to_vec(),
            out_state: s_out.to_vec(),
            repr: StageRepr::NonInvertible,
        }];
    }

    vec![StageModel {
        meta: TransformStage {
            callee_va,
            kind: StageKind::Arx,
            in_bits,
            out_bits,
            rank: None,
            invertible: true,
            table_va: None,
            table_len: None,
            table_bijective: None,
            target_va: None,
            target_bytes: Vec::new(),
            rounds: 1,
            detail_code: 0,
        },
        in_state: s_in.to_vec(),
        out_state: s_out.to_vec(),
        repr: StageRepr::Arx,
    }]
}

fn try_classify_direct(
    arena: &mut BvArena,
    s_in: &[SymVal],
    s_out: &[SymVal],
    callee_va: u64,
) -> Option<StageModel> {
    if let Some(st) = try_gf2_linear_or_const_xor(arena, s_in, s_out, callee_va) {
        return Some(st);
    }
    if s_in.len() == s_out.len() {
        if let Some(st) = try_sub_bytes(arena, s_in, s_out, callee_va) {
            return Some(st);
        }
        if let Some(st) = try_feistel_direct(arena, s_in, s_out, callee_va) {
            return Some(st);
        }
        if let Some(st) = try_affine_mod(arena, s_in, s_out, callee_va) {
            return Some(st);
        }
        if let Some(st) = try_lane_nonlinear(arena, s_in, s_out, callee_va) {
            return Some(st);
        }
    }
    None
}

// --- Classifier 1 & 2: ConstXor & Gf2Linear ---

#[derive(Clone)]
struct Gf2Vec {
    words: Vec<u64>,
    c: bool,
}

impl Gf2Vec {
    fn zero(nwords: usize, c: bool) -> Self {
        Self {
            words: vec![0u64; nwords],
            c,
        }
    }

    fn basis(nwords: usize, bit: usize) -> Self {
        let mut words = vec![0u64; nwords];
        words[bit / 64] |= 1u64 << (bit % 64);
        Self { words, c: false }
    }

    fn xor_with(&self, other: &Self) -> Self {
        let words = self
            .words
            .iter()
            .zip(other.words.iter())
            .map(|(a, b)| a ^ b)
            .collect();
        Self {
            words,
            c: self.c ^ other.c,
        }
    }

    fn is_zero_linear(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }
}

fn try_gf2_linear_or_const_xor(
    arena: &BvArena,
    s_in: &[SymVal],
    s_out: &[SymVal],
    callee_va: u64,
) -> Option<StageModel> {
    let in_bits = s_in.len() * 8;
    let out_bits = s_out.len() * 8;
    if in_bits == 0 || out_bits == 0 || in_bits > 4096 || out_bits > 4096 {
        return None;
    }
    let nwords = in_bits.div_ceil(64);

    // Map each distinct non-const `s_in` byte node to its input byte index.
    let mut in_map: HashMap<NodeId, usize> = HashMap::with_capacity(s_in.len());
    for (i, &sv) in s_in.iter().enumerate() {
        let nid = sv.as_node()?;
        if in_map.insert(nid, i).is_some() {
            return None;
        }
    }

    let mut memo: HashMap<NodeId, Option<Vec<Gf2Vec>>> = HashMap::new();
    let mut rows: Vec<Vec<u64>> = Vec::with_capacity(out_bits);
    let mut const_bits: Vec<bool> = Vec::with_capacity(out_bits);

    for &ov in s_out {
        let bits = eval_gf2_symval(arena, ov, &in_map, nwords, &mut memo)?;
        for bit in bits {
            rows.push(bit.words);
            const_bits.push(bit.c);
        }
    }

    // Check if matrix `M` is the exact identity matrix -> `ConstXor`.
    if in_bits == out_bits {
        let is_identity = rows.iter().enumerate().all(|(r, row)| {
            row.iter().enumerate().all(|(wi, &word)| {
                let expected = if wi == r / 64 { 1u64 << (r % 64) } else { 0 };
                word == expected
            })
        });
        if is_identity {
            let mut key = vec![0u8; s_in.len()];
            for (bit_i, &c) in const_bits.iter().enumerate() {
                if c {
                    key[bit_i / 8] |= 1u8 << (bit_i % 8);
                }
            }
            return Some(StageModel {
                meta: TransformStage {
                    callee_va,
                    kind: StageKind::ConstXor,
                    in_bits: in_bits as u16,
                    out_bits: out_bits as u16,
                    rank: None,
                    invertible: true,
                    table_va: None,
                    table_len: None,
                    table_bijective: None,
                    target_va: None,
                    target_bytes: key.clone(),
                    rounds: 1,
                    detail_code: 0,
                },
                in_state: s_in.to_vec(),
                out_state: s_out.to_vec(),
                repr: StageRepr::ConstXor { key },
            });
        }
    }

    let rank = gf2_rank(&rows, in_bits);
    let invertible = in_bits == out_bits && rank == in_bits;
    let kind = if out_bits < in_bits {
        StageKind::NonInvertible
    } else {
        StageKind::Gf2Linear
    };
    let repr = if kind == StageKind::NonInvertible {
        StageRepr::NonInvertible
    } else {
        StageRepr::Gf2Linear { rows, const_bits }
    };

    Some(StageModel {
        meta: TransformStage {
            callee_va,
            kind,
            in_bits: in_bits as u16,
            out_bits: out_bits as u16,
            rank: Some(rank as u16),
            invertible: invertible && kind != StageKind::NonInvertible,
            table_va: None,
            table_len: None,
            table_bijective: None,
            target_va: None,
            target_bytes: Vec::new(),
            rounds: 1,
            detail_code: 0,
        },
        in_state: s_in.to_vec(),
        out_state: s_out.to_vec(),
        repr,
    })
}

fn eval_gf2_symval(
    arena: &BvArena,
    val: SymVal,
    in_map: &HashMap<NodeId, usize>,
    nwords: usize,
    memo: &mut HashMap<NodeId, Option<Vec<Gf2Vec>>>,
) -> Option<Vec<Gf2Vec>> {
    let lookup = |sv: SymVal, memo: &HashMap<NodeId, Option<Vec<Gf2Vec>>>| -> Option<Vec<Gf2Vec>> {
        match sv {
            SymVal::Const { val: c, width } => Some(
                (0..usize::from(width))
                    .map(|i| Gf2Vec::zero(nwords, ((c >> i) & 1) != 0))
                    .collect(),
            ),
            SymVal::Node { id, .. } => {
                if let Some(&byte_idx) = in_map.get(&id) {
                    Some(
                        (0..8)
                            .map(|b| Gf2Vec::basis(nwords, byte_idx * 8 + b))
                            .collect(),
                    )
                } else {
                    memo.get(&id).cloned().flatten()
                }
            }
        }
    };

    let root_id = match val {
        SymVal::Const { .. } => return lookup(val, memo),
        SymVal::Node { id, .. } => {
            if in_map.contains_key(&id) || memo.contains_key(&id) {
                return lookup(val, memo);
            }
            id
        }
    };

    enum Frame {
        Visit(NodeId, usize),
        Eval(NodeId),
    }

    let mut stack = vec![Frame::Visit(root_id, 0)];
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Visit(id, depth) => {
                if depth > MAX_EXPR_DEPTH {
                    return None;
                }
                if in_map.contains_key(&id) || memo.contains_key(&id) {
                    continue;
                }
                let next = depth + 1;
                let push_sv = |sv: SymVal, stack: &mut Vec<Frame>| {
                    if let Some(cid) = sv.as_node() {
                        stack.push(Frame::Visit(cid, next));
                    }
                };
                match arena.node(id) {
                    BvNode::Not(x, _)
                    | BvNode::Extract { src: x, .. }
                    | BvNode::Zext { src: x, .. }
                    | BvNode::Sext { src: x, .. } => {
                        stack.push(Frame::Eval(id));
                        stack.push(Frame::Visit(x, next));
                    }
                    BvNode::Xor(a, b, _)
                    | BvNode::Or(a, b, _)
                    | BvNode::Add(a, b, _)
                    | BvNode::Concat { lo: a, hi: b } => {
                        stack.push(Frame::Eval(id));
                        push_sv(a, &mut stack);
                        push_sv(b, &mut stack);
                    }
                    BvNode::And(a, SymVal::Const { .. }, _)
                    | BvNode::And(SymVal::Const { .. }, a, _)
                    | BvNode::Shl(a, SymVal::Const { .. }, _)
                    | BvNode::Lshr(a, SymVal::Const { .. }, _)
                    | BvNode::Ashr(a, SymVal::Const { .. }, _)
                    | BvNode::Rotl(a, SymVal::Const { .. }, _)
                    | BvNode::Rotr(a, SymVal::Const { .. }, _) => {
                        stack.push(Frame::Eval(id));
                        push_sv(a, &mut stack);
                    }
                    BvNode::Ite { cond, t, e, .. } => {
                        stack.push(Frame::Eval(id));
                        stack.push(Frame::Visit(cond, next));
                        push_sv(t, &mut stack);
                        push_sv(e, &mut stack);
                    }
                    _ => {
                        memo.insert(id, None);
                        return None;
                    }
                }
            }
            Frame::Eval(id) => {
                if in_map.contains_key(&id) || memo.contains_key(&id) {
                    continue;
                }
                let w = usize::from(arena.node_width(id));
                let res = match arena.node(id) {
                    BvNode::Not(x, xw) => {
                        let mut vx = lookup(SymVal::Node { id: x, width: xw }, memo)?;
                        for bit in &mut vx {
                            bit.c = !bit.c;
                        }
                        Some(vx)
                    }
                    BvNode::Xor(a, b, _) => {
                        let va = lookup(a, memo)?;
                        let vb = lookup(b, memo)?;
                        Some(
                            va.iter()
                                .zip(vb.iter())
                                .map(|(x, y)| x.xor_with(y))
                                .collect(),
                        )
                    }
                    BvNode::And(a, SymVal::Const { val: m, .. }, _)
                    | BvNode::And(SymVal::Const { val: m, .. }, a, _) => {
                        let va = lookup(a, memo)?;
                        Some(
                            va.into_iter()
                                .enumerate()
                                .map(|(i, bit)| {
                                    if ((m >> i) & 1) != 0 {
                                        bit
                                    } else {
                                        Gf2Vec::zero(nwords, false)
                                    }
                                })
                                .collect(),
                        )
                    }
                    BvNode::Or(a, SymVal::Const { val: m, .. }, _)
                    | BvNode::Or(SymVal::Const { val: m, .. }, a, _) => {
                        let va = lookup(a, memo)?;
                        Some(
                            va.into_iter()
                                .enumerate()
                                .map(|(i, bit)| {
                                    if ((m >> i) & 1) != 0 {
                                        Gf2Vec::zero(nwords, true)
                                    } else {
                                        bit
                                    }
                                })
                                .collect(),
                        )
                    }
                    BvNode::Or(a, b, _) | BvNode::Add(a, b, _) => {
                        // Linear when bit supports of `a` and `b` are disjoint (zero carry / overlap).
                        let va = lookup(a, memo)?;
                        let vb = lookup(b, memo)?;
                        let disjoint = va.iter().zip(vb.iter()).all(|(x, y)| {
                            (x.is_zero_linear() && !x.c) || (y.is_zero_linear() && !y.c)
                        });
                        if disjoint {
                            Some(
                                va.iter()
                                    .zip(vb.iter())
                                    .map(|(x, y)| x.xor_with(y))
                                    .collect(),
                            )
                        } else {
                            None
                        }
                    }
                    BvNode::Extract { src, lo, width } => {
                        let sw = arena.node_width(src);
                        let vs = lookup(SymVal::Node { id: src, width: sw }, memo)?;
                        Some(vs[usize::from(lo)..usize::from(lo + width)].to_vec())
                    }
                    BvNode::Concat { lo, hi } => {
                        let mut vlo = lookup(lo, memo)?;
                        let vhi = lookup(hi, memo)?;
                        vlo.extend(vhi);
                        Some(vlo)
                    }
                    BvNode::Zext { src, width } => {
                        let sw = arena.node_width(src);
                        let mut vs = lookup(SymVal::Node { id: src, width: sw }, memo)?;
                        while vs.len() < usize::from(width) {
                            vs.push(Gf2Vec::zero(nwords, false));
                        }
                        Some(vs)
                    }
                    BvNode::Sext { src, width } => {
                        let sw = arena.node_width(src);
                        let mut vs = lookup(SymVal::Node { id: src, width: sw }, memo)?;
                        let sign = vs.last()?.clone();
                        while vs.len() < usize::from(width) {
                            vs.push(sign.clone());
                        }
                        Some(vs)
                    }
                    BvNode::Shl(a, SymVal::Const { val: s, .. }, _) => {
                        let va = lookup(a, memo)?;
                        let s = (s as usize).min(w);
                        let mut out = vec![Gf2Vec::zero(nwords, false); w];
                        out[s..w].clone_from_slice(&va[..(w - s)]);
                        Some(out)
                    }
                    BvNode::Lshr(a, SymVal::Const { val: s, .. }, _) => {
                        let va = lookup(a, memo)?;
                        let s = (s as usize).min(w);
                        let mut out = vec![Gf2Vec::zero(nwords, false); w];
                        out[..(w - s)].clone_from_slice(&va[s..w]);
                        Some(out)
                    }
                    BvNode::Ashr(a, SymVal::Const { val: s, .. }, _) => {
                        let va = lookup(a, memo)?;
                        let s = (s as usize).min(w);
                        let sign = va[w - 1].clone();
                        let mut out = vec![sign; w];
                        out[..(w - s)].clone_from_slice(&va[s..w]);
                        Some(out)
                    }
                    BvNode::Rotl(a, SymVal::Const { val: s, .. }, _) => {
                        let va = lookup(a, memo)?;
                        let s = (s as usize) % w;
                        let mut out = Vec::with_capacity(w);
                        out.extend_from_slice(&va[(w - s)..w]);
                        out.extend_from_slice(&va[..(w - s)]);
                        Some(out)
                    }
                    BvNode::Rotr(a, SymVal::Const { val: s, .. }, _) => {
                        let va = lookup(a, memo)?;
                        let s = (s as usize) % w;
                        let mut out = Vec::with_capacity(w);
                        out.extend_from_slice(&va[s..w]);
                        out.extend_from_slice(&va[..s]);
                        Some(out)
                    }
                    // `Ite(cond_bit, t, e)` where `t ^ e` is constant (e.g. `xtime` / `crc32`!).
                    BvNode::Ite { cond, t, e, .. } => {
                        let vc = lookup(SymVal::Node { id: cond, width: 1 }, memo)?;
                        let vt = lookup(t, memo)?;
                        let ve = lookup(e, memo)?;
                        let mut out = Vec::with_capacity(w);
                        for (bt, be) in vt.iter().zip(ve.iter()) {
                            let diff = bt.xor_with(be);
                            if !diff.is_zero_linear() {
                                memo.insert(id, None);
                                return None;
                            }
                            if diff.c {
                                out.push(be.xor_with(&vc[0]));
                            } else {
                                out.push(be.clone());
                            }
                        }
                        Some(out)
                    }
                    _ => None,
                };
                let is_none = res.is_none();
                memo.insert(id, res);
                if is_none {
                    return None;
                }
            }
        }
    }

    memo.get(&root_id).cloned().flatten()
}

fn gf2_rank(rows: &[Vec<u64>], num_cols: usize) -> usize {
    let mut mat: Vec<Vec<u64>> = rows.to_vec();
    let nrows = mat.len();
    let mut rank = 0usize;
    for col in 0..num_cols {
        let word = col / 64;
        let bit = 1u64 << (col % 64);
        let Some(pivot) = (rank..nrows).find(|&r| (mat[r][word] & bit) != 0) else {
            continue;
        };
        mat.swap(rank, pivot);
        let p_row = mat[rank].clone();
        for row in mat.iter_mut().skip(rank + 1) {
            if (row[word] & bit) != 0 {
                for (dst, &src) in row.iter_mut().zip(p_row.iter()) {
                    *dst ^= src;
                }
            }
        }
        rank += 1;
        if rank == nrows {
            break;
        }
    }
    rank
}

/// Solve `M * x = target_bits ^ const_bits` over GF(2) using bit-packed Gauss-Jordan elimination.
fn gf2_solve(
    rows: &[Vec<u64>],
    const_bits: &[bool],
    in_bits: usize,
    target_bytes: &[u8],
) -> Option<Vec<u8>> {
    let out_bits = rows.len();
    let nwords = in_bits.div_ceil(64);
    let mut mat: Vec<Vec<u64>> = rows.to_vec();
    let mut rhs: Vec<bool> = (0..out_bits)
        .map(|i| {
            let tb = ((target_bytes[i / 8] >> (i % 8)) & 1) != 0;
            tb ^ const_bits[i]
        })
        .collect();

    let mut pivot_col_for_row: Vec<Option<usize>> = vec![None; out_bits];
    let mut r = 0usize;

    for col in 0..in_bits {
        if r >= out_bits {
            break;
        }
        let word = col / 64;
        let bit = 1u64 << (col % 64);
        let Some(piv) = (r..out_bits).find(|&i| (mat[i][word] & bit) != 0) else {
            continue;
        };
        mat.swap(r, piv);
        rhs.swap(r, piv);
        let p_row = mat[r].clone();
        let p_rhs = rhs[r];

        for i in 0..out_bits {
            if i != r && (mat[i][word] & bit) != 0 {
                for w in 0..nwords {
                    mat[i][w] ^= p_row[w];
                }
                rhs[i] ^= p_rhs;
            }
        }
        pivot_col_for_row[r] = Some(col);
        r += 1;
    }

    // Check consistency on remaining zero rows.
    for &b in rhs.iter().skip(r) {
        if b {
            return None;
        }
    }

    let mut x = vec![0u8; in_bits.div_ceil(8)];
    for (row_idx, col_opt) in pivot_col_for_row.into_iter().enumerate() {
        if let Some(col) = col_opt
            && rhs[row_idx]
        {
            x[col / 8] |= 1u8 << (col % 8);
        }
    }
    Some(x)
}

// --- Classifier 3: SubBytes ---

fn try_sub_bytes(
    arena: &BvArena,
    s_in: &[SymVal],
    s_out: &[SymVal],
    callee_va: u64,
) -> Option<StageModel> {
    let n = s_in.len();
    if n == 0 || n != s_out.len() {
        return None;
    }
    let mut in_map: HashMap<NodeId, usize> = HashMap::with_capacity(n);
    for (i, &sv) in s_in.iter().enumerate() {
        let nid = sv.as_node()?;
        if in_map.insert(nid, i).is_some() {
            return None;
        }
    }

    let mut perm = Vec::with_capacity(n);
    let mut in_xor = Vec::with_capacity(n);
    let mut out_xor = Vec::with_capacity(n);
    let mut table_ids = Vec::with_capacity(n);
    let mut used_in = vec![false; n];

    for &ov in s_out {
        let (tbl_node, k_out) = unwrap_byte_xor_const(arena, ov);
        let tid_node = tbl_node.as_node()?;
        let BvNode::TableLookup { table_id, idx } = arena.node(tid_node) else {
            return None;
        };
        let (idx_base, k_in) = unwrap_byte_xor_const(arena, SymVal::Node { id: idx, width: 8 });
        let base_id = idx_base.as_node()?;
        let &in_i = in_map.get(&base_id)?;
        if used_in[in_i] {
            return None;
        }
        used_in[in_i] = true;
        perm.push(in_i);
        in_xor.push(k_in);
        out_xor.push(k_out);
        table_ids.push(table_id);
    }

    let first_tid = table_ids[0];
    let first_tbl = &arena.tables[usize::from(first_tid)];
    let all_bijective = table_ids
        .iter()
        .all(|&t| arena.tables[usize::from(t)].bijective);
    let (table_va, table_len, table_bijective) = if let Some(va) = first_tbl.va {
        (Some(va), Some(first_tbl.len), Some(first_tbl.bijective))
    } else {
        (None, None, None)
    };

    let bits = (n * 8).min(usize::from(u16::MAX)) as u16;
    Some(StageModel {
        meta: TransformStage {
            callee_va,
            kind: StageKind::SubBytes,
            in_bits: bits,
            out_bits: bits,
            rank: None,
            invertible: all_bijective,
            table_va,
            table_len,
            table_bijective,
            target_va: None,
            target_bytes: Vec::new(),
            rounds: 1,
            detail_code: 0,
        },
        in_state: s_in.to_vec(),
        out_state: s_out.to_vec(),
        repr: StageRepr::SubBytes {
            perm,
            in_xor,
            out_xor,
            table_ids,
        },
    })
}

fn unwrap_byte_xor_const(arena: &BvArena, mut v: SymVal) -> (SymVal, u8) {
    let mut k = 0u8;
    while let Some(id) = v.as_node() {
        match arena.node(id) {
            BvNode::Xor(x, SymVal::Const { val: c, .. }, 8)
            | BvNode::Xor(SymVal::Const { val: c, .. }, x, 8) => {
                k ^= c as u8;
                v = x;
            }
            BvNode::Not(inner, 8) => {
                k ^= 0xff;
                v = SymVal::Node {
                    id: inner,
                    width: 8,
                };
            }
            _ => break,
        }
    }
    (v, k)
}

// --- SPN / TableLookup Frontier Splitter ---

fn try_split_table_frontier(
    arena: &mut BvArena,
    s_in: &[SymVal],
    s_out: &[SymVal],
    callee_va: u64,
    depth: usize,
) -> Option<Vec<StageModel>> {
    let n = s_in.len();
    let mut in_set: HashSet<NodeId> = HashSet::with_capacity(n);
    for &sv in s_in {
        in_set.insert(sv.as_node()?);
    }

    // Collect the bottom-most `TableLookup` nodes reachable from `s_out` (stopping at `s_in`)
    // whose index sub-DAG contains NO deeper `TableLookup` nodes above `s_in`.
    let mut visited: HashSet<NodeId> = HashSet::new();
    let mut has_table_memo: HashMap<NodeId, bool> = HashMap::new();
    let mut frontier: Vec<NodeId> = Vec::new();
    let mut frontier_set: HashSet<NodeId> = HashSet::new();

    for &ov in s_out {
        if let Some(oid) = ov.as_node()
            && !collect_bottom_table_frontier(
                arena,
                oid,
                &in_set,
                &mut visited,
                &mut has_table_memo,
                &mut frontier,
                &mut frontier_set,
            )
        {
            return None;
        }
    }

    if frontier.len() != n {
        return None;
    }

    // Extract `(lookup_node, idx_node)` for each frontier entry.
    let mut f_outputs: Vec<SymVal> = frontier
        .iter()
        .map(|&id| SymVal::Node { id, width: 8 })
        .collect();
    let mut f_inputs: Vec<SymVal> = Vec::with_capacity(n);
    for &fid in &frontier {
        if let BvNode::TableLookup { idx, .. } = arena.node(fid) {
            f_inputs.push(SymVal::Node { id: idx, width: 8 });
        } else {
            return None;
        }
    }

    // Order frontier entries to align with `s_in` when `idx` is `s_in[i] ^ k`.
    let in_map: HashMap<NodeId, usize> = s_in
        .iter()
        .enumerate()
        .filter_map(|(i, v)| v.as_node().map(|id| (id, i)))
        .collect();
    let mut aligned: Vec<(usize, SymVal, SymVal)> = Vec::with_capacity(n);
    let mut all_aligned = true;
    for (&fin, &fout) in f_inputs.iter().zip(f_outputs.iter()) {
        let (base, _) = unwrap_byte_xor_const(arena, fin);
        if let Some(bid) = base.as_node()
            && let Some(&idx) = in_map.get(&bid)
        {
            aligned.push((idx, fin, fout));
        } else {
            all_aligned = false;
            break;
        }
    }
    if all_aligned {
        aligned.sort_by_key(|&(i, _, _)| i);
        if aligned.iter().enumerate().all(|(i, &(k, _, _))| i == k) {
            f_inputs = aligned.iter().map(|&(_, fi, _)| fi).collect();
            f_outputs = aligned.iter().map(|&(_, _, fo)| fo).collect();
        }
    }

    // Case 1: `s_in -> f_outputs` is directly `SubBytes` (e.g. `0x401100` Round 0!).
    if let Some(sub_stage) = try_sub_bytes(arena, s_in, &f_outputs, callee_va) {
        let mut rest = decompose_transition(arena, &f_outputs, s_out, callee_va, depth + 1);
        let mut stages = Vec::with_capacity(1 + rest.len());
        stages.push(sub_stage);
        stages.append(&mut rest);
        return Some(stages);
    }

    // Case 2: `s_in -> f_inputs` is a clean pre-stage (`Gf2Linear`/`ConstXor`/`AffineMod`),
    // followed by `SubBytes(f_inputs -> f_outputs)`, then recurse on `f_outputs -> s_out`!
    if f_inputs != s_in
        && let Some(pre_stage) = try_classify_direct(arena, s_in, &f_inputs, callee_va)
        && let Some(sub_stage) = try_sub_bytes(arena, &f_inputs, &f_outputs, callee_va)
    {
        let mut rest = decompose_transition(arena, &f_outputs, s_out, callee_va, depth + 1);
        let mut stages = Vec::with_capacity(2 + rest.len());
        stages.push(pre_stage);
        stages.push(sub_stage);
        stages.append(&mut rest);
        return Some(stages);
    }

    None
}

fn node_contains_table_above(
    arena: &BvArena,
    root: NodeId,
    cut: &HashSet<NodeId>,
    memo: &mut HashMap<NodeId, bool>,
) -> Option<bool> {
    if cut.contains(&root) {
        return Some(false);
    }
    if let Some(&v) = memo.get(&root) {
        return Some(v);
    }
    enum Frame {
        Visit(NodeId, usize),
        Finish(NodeId),
    }
    let mut stack = vec![Frame::Visit(root, 0)];
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Visit(id, depth) => {
                if depth > MAX_EXPR_DEPTH {
                    return None;
                }
                if cut.contains(&id) || memo.contains_key(&id) {
                    continue;
                }
                match arena.node(id) {
                    BvNode::TableLookup { .. } => {
                        memo.insert(id, true);
                    }
                    node => {
                        let children = node_children(node);
                        if children.is_empty() {
                            memo.insert(id, false);
                        } else {
                            stack.push(Frame::Finish(id));
                            let next = depth + 1;
                            for c in children {
                                if !cut.contains(&c) && !memo.contains_key(&c) {
                                    stack.push(Frame::Visit(c, next));
                                }
                            }
                        }
                    }
                }
            }
            Frame::Finish(id) => {
                if memo.contains_key(&id) {
                    continue;
                }
                let has = node_children(arena.node(id))
                    .into_iter()
                    .any(|c| !cut.contains(&c) && memo.get(&c).copied().unwrap_or(false));
                memo.insert(id, has);
            }
        }
    }
    Some(memo.get(&root).copied().unwrap_or(false))
}

fn collect_bottom_table_frontier(
    arena: &BvArena,
    root: NodeId,
    cut: &HashSet<NodeId>,
    visited: &mut HashSet<NodeId>,
    has_table: &mut HashMap<NodeId, bool>,
    frontier: &mut Vec<NodeId>,
    frontier_set: &mut HashSet<NodeId>,
) -> bool {
    let mut stack = vec![(root, 0usize)];
    while let Some((id, depth)) = stack.pop() {
        if depth > MAX_EXPR_DEPTH {
            return false;
        }
        if cut.contains(&id) || !visited.insert(id) {
            continue;
        }
        let next = depth + 1;
        match arena.node(id) {
            BvNode::TableLookup { idx, .. } => {
                let Some(above) = node_contains_table_above(arena, idx, cut, has_table) else {
                    return false;
                };
                if !above {
                    if frontier_set.insert(id) {
                        frontier.push(id);
                    }
                } else {
                    stack.push((idx, next));
                }
            }
            node => {
                let children = node_children(node);
                for c in children.into_iter().rev() {
                    stack.push((c, next));
                }
            }
        }
    }
    true
}

fn node_children(node: BvNode) -> Vec<NodeId> {
    let mut out = Vec::with_capacity(3);
    let mut push = |v: SymVal| {
        if let Some(id) = v.as_node() {
            out.push(id);
        }
    };
    match node {
        BvNode::SymByte(_) => {}
        BvNode::Not(a, _)
        | BvNode::Extract { src: a, .. }
        | BvNode::Zext { src: a, .. }
        | BvNode::Sext { src: a, .. }
        | BvNode::TableLookup { idx: a, .. } => out.push(a),
        BvNode::And(a, b, _)
        | BvNode::Or(a, b, _)
        | BvNode::Xor(a, b, _)
        | BvNode::Add(a, b, _)
        | BvNode::Sub(a, b, _)
        | BvNode::Mul(a, b, _)
        | BvNode::UDiv(a, b, _)
        | BvNode::URem(a, b, _)
        | BvNode::SDiv(a, b, _)
        | BvNode::SRem(a, b, _)
        | BvNode::Shl(a, b, _)
        | BvNode::Lshr(a, b, _)
        | BvNode::Ashr(a, b, _)
        | BvNode::Rotl(a, b, _)
        | BvNode::Rotr(a, b, _)
        | BvNode::Concat { lo: a, hi: b }
        | BvNode::Eq(a, b)
        | BvNode::Ult(a, b)
        | BvNode::Slt(a, b) => {
            push(a);
            push(b);
        }
        BvNode::Ite { cond, t, e, .. } => {
            push(SymVal::Node { id: cond, width: 1 });
            push(t);
            push(e);
        }
    }
    out
}

// --- Classifier 4: Feistel (Direct & Unrolled Backward Peeler) ---

fn is_computable_from(
    arena: &BvArena,
    val: SymVal,
    allowed: &HashSet<NodeId>,
    memo: &mut HashMap<NodeId, bool>,
) -> bool {
    let Some(root) = val.as_node() else {
        return true;
    };
    if allowed.contains(&root) {
        return true;
    }
    if let Some(&res) = memo.get(&root) {
        return res;
    }
    enum Frame {
        Visit(NodeId, usize),
        Finish(NodeId),
    }
    let mut stack = vec![Frame::Visit(root, 0)];
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Visit(id, depth) => {
                if depth > MAX_EXPR_DEPTH {
                    return false;
                }
                if allowed.contains(&id) || memo.contains_key(&id) {
                    continue;
                }
                match arena.node(id) {
                    BvNode::SymByte(_) => {
                        memo.insert(id, false);
                    }
                    node => {
                        let children = node_children(node);
                        if children.is_empty() {
                            memo.insert(id, true);
                        } else {
                            stack.push(Frame::Finish(id));
                            let next = depth + 1;
                            for c in children {
                                if !allowed.contains(&c) && !memo.contains_key(&c) {
                                    stack.push(Frame::Visit(c, next));
                                }
                            }
                        }
                    }
                }
            }
            Frame::Finish(id) => {
                if memo.contains_key(&id) {
                    continue;
                }
                let ok = node_children(arena.node(id))
                    .into_iter()
                    .all(|c| allowed.contains(&c) || memo.get(&c).copied().unwrap_or(false));
                memo.insert(id, ok);
            }
        }
    }
    memo.get(&root).copied().unwrap_or(false)
}

fn flatten_xor_terms(arena: &BvArena, val: SymVal, cut: &HashSet<NodeId>, out: &mut Vec<SymVal>) {
    let mut stack = vec![(val, 0usize)];
    while let Some((cur, depth)) = stack.pop() {
        if depth < MAX_EXPR_DEPTH
            && out.len() + stack.len() < MAX_EXPR_DEPTH
            && let Some(id) = cur.as_node()
            && !cut.contains(&id)
            && let BvNode::Xor(a, b, _) = arena.node(id)
        {
            stack.push((b, depth + 1));
            stack.push((a, depth + 1));
            continue;
        }
        out.push(cur);
    }
}

fn flatten_add_terms(
    arena: &BvArena,
    val: SymVal,
    sign: bool,
    cut: &HashSet<NodeId>,
    out: &mut Vec<(bool, SymVal)>,
) {
    let mut stack = vec![(val, sign, 0usize)];
    while let Some((cur, cur_sign, depth)) = stack.pop() {
        if depth < MAX_EXPR_DEPTH
            && out.len() + stack.len() < MAX_EXPR_DEPTH
            && let Some(id) = cur.as_node()
            && !cut.contains(&id)
        {
            match arena.node(id) {
                BvNode::Add(a, b, _) => {
                    stack.push((b, cur_sign, depth + 1));
                    stack.push((a, cur_sign, depth + 1));
                    continue;
                }
                BvNode::Sub(a, b, _) => {
                    stack.push((b, !cur_sign, depth + 1));
                    stack.push((a, cur_sign, depth + 1));
                    continue;
                }
                _ => {}
            }
        }
        out.push((cur_sign, cur));
    }
}

fn try_feistel_direct(
    arena: &mut BvArena,
    s_in: &[SymVal],
    s_out: &[SymVal],
    callee_va: u64,
) -> Option<StageModel> {
    let n = s_in.len();
    if n < 2 || !n.is_multiple_of(2) || n != s_out.len() {
        return None;
    }
    let half = n / 2;

    let mut in_map: HashMap<NodeId, usize> = HashMap::with_capacity(n);
    for (i, &sv) in s_in.iter().enumerate() {
        in_map.insert(sv.as_node()?, i);
    }

    // Find all output bytes that pass through an input byte unchanged (or XOR a constant).
    let mut pass_map: Vec<(usize, usize, u8)> = Vec::new();
    let mut used_in = vec![false; n];
    let mut is_pass_out = vec![false; n];

    for (oi, &ov) in s_out.iter().enumerate() {
        let (base, k) = unwrap_byte_xor_const(arena, ov);
        if let Some(bid) = base.as_node()
            && let Some(&ii) = in_map.get(&bid)
            && !used_in[ii]
        {
            pass_map.push((oi, ii, k));
            used_in[ii] = true;
            is_pass_out[oi] = true;
        }
    }

    if pass_map.len() != half {
        return None;
    }

    let pass_in_nodes: HashSet<NodeId> = pass_map
        .iter()
        .filter_map(|&(_, ii, _)| s_in[ii].as_node())
        .collect();
    let rem_out: Vec<usize> = (0..n).filter(|&i| !is_pass_out[i]).collect();
    let rem_in: Vec<usize> = (0..n).filter(|&i| !used_in[i]).collect();
    let rem_in_map: HashMap<NodeId, usize> = rem_in
        .iter()
        .filter_map(|&ii| s_in[ii].as_node().map(|id| (id, ii)))
        .collect();

    // Try byte-wise XOR Feistel first.
    let in_cut: HashSet<NodeId> = in_map.keys().copied().collect();
    let mut memo = HashMap::new();
    let mut other_lanes: Vec<(usize, usize, SymVal)> = Vec::with_capacity(half);
    let mut used_rem_in: HashSet<usize> = HashSet::new();
    let mut xor_ok = true;
    for &oi in &rem_out {
        let mut terms = Vec::new();
        flatten_xor_terms(arena, s_out[oi], &in_cut, &mut terms);
        let mut f_terms = Vec::new();
        let mut prev_terms = Vec::new();
        for t in terms {
            if is_computable_from(arena, t, &pass_in_nodes, &mut memo) {
                f_terms.push(t);
            } else {
                prev_terms.push(t);
            }
        }
        if prev_terms.len() != 1 {
            xor_ok = false;
            break;
        }
        let Some(pid) = prev_terms[0].as_node() else {
            xor_ok = false;
            break;
        };
        let Some(&ii) = rem_in_map.get(&pid) else {
            xor_ok = false;
            break;
        };
        if !used_rem_in.insert(ii) {
            xor_ok = false;
            break;
        }
        let mut f_acc = SymVal::konst(0, 8);
        for ft in f_terms {
            f_acc = arena.xor(f_acc, ft);
        }
        other_lanes.push((oi, ii, f_acc));
    }

    if xor_ok && other_lanes.len() == half {
        let bits = (n * 8).min(usize::from(u16::MAX)) as u16;
        return Some(StageModel {
            meta: TransformStage {
                callee_va,
                kind: StageKind::Feistel,
                in_bits: bits,
                out_bits: bits,
                rank: None,
                invertible: true,
                table_va: None,
                table_len: None,
                table_bijective: None,
                target_va: None,
                target_bytes: Vec::new(),
                rounds: 1,
                detail_code: 0,
            },
            in_state: s_in.to_vec(),
            out_state: s_out.to_vec(),
            repr: StageRepr::Feistel {
                pass_map,
                other_op: FeistelOp::Xor,
                lane_bytes: 1,
                other_lanes,
            },
        });
    }

    // Try word-wise Add/Sub Feistel (32-bit or 64-bit contiguous halves).
    for lane_bytes in [8usize, 4, 1] {
        if !half.is_multiple_of(lane_bytes) {
            continue;
        }
        // Check contiguous blocks in `rem_out` and `rem_in`.
        let contiguous_out = rem_out.windows(2).all(|w| w[0] + 1 == w[1]);
        let contiguous_in = rem_in.windows(2).all(|w| w[0] + 1 == w[1]);
        if !contiguous_out || !contiguous_in {
            continue;
        }
        let out_base = rem_out[0];
        let in_base = rem_in[0];
        let num_lanes = half / lane_bytes;
        let wbits = (lane_bytes * 8) as u8;

        let mut add_lanes = Vec::with_capacity(num_lanes);
        let mut detected_op: Option<FeistelOp> = None;
        let mut ok = true;

        for l in 0..num_lanes {
            let ob = out_base + l * lane_bytes;
            let ib = in_base + l * lane_bytes;
            let out_w = arena.concat_bytes(&s_out[ob..ob + lane_bytes]);
            let in_w = arena.concat_bytes(&s_in[ib..ib + lane_bytes]);
            let mut terms = Vec::new();
            let mut word_cut = in_cut.clone();
            if let Some(id) = in_w.as_node() {
                word_cut.insert(id);
            }
            flatten_add_terms(arena, out_w, true, &word_cut, &mut terms);

            let mut f_pos = Vec::new();
            let mut f_neg = Vec::new();
            let mut rest = Vec::new();
            for (sgn, t) in terms {
                if is_computable_from(arena, t, &pass_in_nodes, &mut memo) {
                    if sgn {
                        f_pos.push(t);
                    } else {
                        f_neg.push(t);
                    }
                } else {
                    rest.push((sgn, t));
                }
            }
            if rest.len() != 1 || rest[0].1 != in_w {
                ok = false;
                break;
            }
            let mut f_val = SymVal::konst(0, wbits);
            for t in f_pos {
                f_val = arena.add(f_val, t);
            }
            for t in f_neg {
                f_val = arena.sub(f_val, t);
            }
            let lane_op = if rest[0].0 {
                FeistelOp::Add
            } else {
                FeistelOp::SubFromF
            };
            if let Some(prev_op) = detected_op {
                if prev_op != lane_op {
                    ok = false;
                    break;
                }
            } else {
                detected_op = Some(lane_op);
            }
            add_lanes.push((ob, ib, f_val));
        }

        if ok && let Some(op) = detected_op {
            let bits = (n * 8).min(usize::from(u16::MAX)) as u16;
            return Some(StageModel {
                meta: TransformStage {
                    callee_va,
                    kind: StageKind::Feistel,
                    in_bits: bits,
                    out_bits: bits,
                    rank: None,
                    invertible: true,
                    table_va: None,
                    table_len: None,
                    table_bijective: None,
                    target_va: None,
                    target_bytes: Vec::new(),
                    rounds: 1,
                    detail_code: 1,
                },
                in_state: s_in.to_vec(),
                out_state: s_out.to_vec(),
                repr: StageRepr::Feistel {
                    pass_map,
                    other_op: op,
                    lane_bytes,
                    other_lanes: add_lanes,
                },
            });
        }
    }

    None
}

/// Peel one Feistel round off the END of an unrolled/inlined Feistel DAG (`s_out`).
///
/// Works even when `clang -O2` completely unrolls an 8/16/32-round Feistel loop into a single
/// straight-line block with no calls or loop checkpoints!
fn try_peel_feistel_backward(
    arena: &mut BvArena,
    s_in: &[SymVal],
    s_out: &[SymVal],
    callee_va: u64,
    depth: usize,
) -> Option<Vec<StageModel>> {
    let n = s_out.len();
    let half = n / 2;
    if half == 0 {
        return None;
    }

    // Try both half orientations: `(pass = 0..half, other = half..n)` and swapped.
    for &(pass_start, other_start) in &[(0usize, half), (half, 0usize)] {
        let pass_slice = &s_out[pass_start..pass_start + half];
        let mut pass_nodes: HashSet<NodeId> = HashSet::with_capacity(half);
        let mut all_nodes = true;
        for &pv in pass_slice {
            if let Some(id) = pv.as_node() {
                pass_nodes.insert(id);
            } else {
                all_nodes = false;
                break;
            }
        }
        if !all_nodes || pass_nodes.len() != half {
            continue;
        }

        // Try byte-wise XOR peel first: `other[j] = prev_other[j] ^ F_j(pass)`.
        let empty_cut: HashSet<NodeId> = HashSet::new();
        let mut memo = HashMap::new();
        let mut prev_other = Vec::with_capacity(half);
        let mut f_exprs = Vec::with_capacity(half);
        let mut xor_peeled = true;
        let mut any_nonempty_f = false;

        for j in 0..half {
            let y = s_out[other_start + j];
            let mut terms = Vec::new();
            flatten_xor_terms(arena, y, &empty_cut, &mut terms);
            let mut f_terms = Vec::new();
            let mut rest_terms = Vec::new();
            for t in terms {
                if is_computable_from(arena, t, &pass_nodes, &mut memo) {
                    f_terms.push(t);
                } else {
                    rest_terms.push(t);
                }
            }
            if rest_terms.is_empty() || f_terms.is_empty() {
                xor_peeled = false;
                break;
            }
            if f_terms.iter().any(|t| t.as_node().is_some()) {
                any_nonempty_f = true;
            }
            let mut prev_acc = rest_terms[0];
            for &rt in &rest_terms[1..] {
                prev_acc = arena.xor(prev_acc, rt);
            }
            let mut f_acc = SymVal::konst(0, 8);
            for ft in f_terms {
                f_acc = arena.xor(f_acc, ft);
            }
            prev_other.push(prev_acc);
            f_exprs.push(f_acc);
        }

        if xor_peeled && any_nonempty_f {
            // Check canonical Feistel swap order: `prev_state = (prev_other, pass)` when
            // `pass` is in the first half (`L' = R, R' = L ^ F(R)`), or `(pass, prev_other)`.
            let mut prev_state = vec![SymVal::konst(0, 8); n];
            let mut pass_map = Vec::with_capacity(half);
            let mut other_lanes = Vec::with_capacity(half);

            if pass_start == 0 {
                // Output is `(L' = R, R' = L ^ F(R))` => previous state is `(L = prev_other, R = pass)`.
                prev_state[0..half].copy_from_slice(&prev_other);
                prev_state[half..n].copy_from_slice(pass_slice);
                for (j, &fe) in f_exprs.iter().enumerate().take(half) {
                    pass_map.push((j, half + j, 0));
                    other_lanes.push((half + j, j, fe));
                }
            } else {
                // Output is `(L' = L ^ F(R), R' = R)` => previous state is `(L = prev_other, R = pass)`.
                prev_state[0..half].copy_from_slice(&prev_other);
                prev_state[half..n].copy_from_slice(pass_slice);
                for (j, &fe) in f_exprs.iter().enumerate().take(half) {
                    pass_map.push((half + j, half + j, 0));
                    other_lanes.push((j, j, fe));
                }
            }

            if prev_state != s_out {
                let bits = (n * 8).min(usize::from(u16::MAX)) as u16;
                let peeled = StageModel {
                    meta: TransformStage {
                        callee_va,
                        kind: StageKind::Feistel,
                        in_bits: bits,
                        out_bits: bits,
                        rank: None,
                        invertible: true,
                        table_va: None,
                        table_len: None,
                        table_bijective: None,
                        target_va: None,
                        target_bytes: Vec::new(),
                        rounds: 1,
                        detail_code: 2,
                    },
                    in_state: prev_state.clone(),
                    out_state: s_out.to_vec(),
                    repr: StageRepr::Feistel {
                        pass_map,
                        other_op: FeistelOp::Xor,
                        lane_bytes: 1,
                        other_lanes,
                    },
                };
                let mut earlier =
                    decompose_transition(arena, s_in, &prev_state, callee_va, depth + 1);
                earlier.push(peeled);
                return Some(earlier);
            }
        }

        // Also try 32-bit / 64-bit word-wise additive Feistel peel (`other_w = prev_w + F(pass)`).
        for lane_bytes in [8usize, 4] {
            if !half.is_multiple_of(lane_bytes) {
                continue;
            }
            let num_lanes = half / lane_bytes;
            let wbits = (lane_bytes * 8) as u8;
            let mut prev_bytes = Vec::with_capacity(half);
            let mut f_lanes = Vec::with_capacity(num_lanes);
            let mut add_ok = true;
            let mut any_f_sym = false;

            for l in 0..num_lanes {
                let ob = other_start + l * lane_bytes;
                let out_w = arena.concat_bytes(&s_out[ob..ob + lane_bytes]);
                let mut terms = Vec::new();
                flatten_add_terms(arena, out_w, true, &empty_cut, &mut terms);
                let mut f_pos = Vec::new();
                let mut f_neg = Vec::new();
                let mut rest = Vec::new();
                for (sgn, t) in terms {
                    if is_computable_from(arena, t, &pass_nodes, &mut memo) {
                        if t.as_node().is_some() {
                            any_f_sym = true;
                        }
                        if sgn {
                            f_pos.push(t);
                        } else {
                            f_neg.push(t);
                        }
                    } else {
                        rest.push((sgn, t));
                    }
                }
                if rest.len() != 1 || !rest[0].0 || (f_pos.is_empty() && f_neg.is_empty()) {
                    add_ok = false;
                    break;
                }
                let prev_w = rest[0].1;
                let mut f_val = SymVal::konst(0, wbits);
                for t in f_pos {
                    f_val = arena.add(f_val, t);
                }
                for t in f_neg {
                    f_val = arena.sub(f_val, t);
                }
                for b in 0..lane_bytes {
                    prev_bytes.push(arena.extract(prev_w, (b * 8) as u8, 8));
                }
                f_lanes.push(f_val);
            }

            if add_ok && any_f_sym {
                let mut prev_state = vec![SymVal::konst(0, 8); n];
                let mut pass_map = Vec::with_capacity(half);
                let mut other_lanes = Vec::with_capacity(num_lanes);
                prev_state[0..half].copy_from_slice(&prev_bytes);
                prev_state[half..n].copy_from_slice(pass_slice);

                if pass_start == 0 {
                    for j in 0..half {
                        pass_map.push((j, half + j, 0));
                    }
                    for (l, fv) in f_lanes.into_iter().enumerate() {
                        other_lanes.push((half + l * lane_bytes, l * lane_bytes, fv));
                    }
                } else {
                    for j in 0..half {
                        pass_map.push((half + j, half + j, 0));
                    }
                    for (l, fv) in f_lanes.into_iter().enumerate() {
                        other_lanes.push((l * lane_bytes, l * lane_bytes, fv));
                    }
                }

                if prev_state != s_out {
                    let bits = (n * 8).min(usize::from(u16::MAX)) as u16;
                    let peeled = StageModel {
                        meta: TransformStage {
                            callee_va,
                            kind: StageKind::Feistel,
                            in_bits: bits,
                            out_bits: bits,
                            rank: None,
                            invertible: true,
                            table_va: None,
                            table_len: None,
                            table_bijective: None,
                            target_va: None,
                            target_bytes: Vec::new(),
                            rounds: 1,
                            detail_code: 3,
                        },
                        in_state: prev_state.clone(),
                        out_state: s_out.to_vec(),
                        repr: StageRepr::Feistel {
                            pass_map,
                            other_op: FeistelOp::Add,
                            lane_bytes,
                            other_lanes,
                        },
                    };
                    let mut earlier =
                        decompose_transition(arena, s_in, &prev_state, callee_va, depth + 1);
                    earlier.push(peeled);
                    return Some(earlier);
                }
            }
        }
    }

    None
}

// --- Classifier 5: AffineMod (lane-wise invertible arithmetic) ---

fn try_affine_mod(
    arena: &mut BvArena,
    s_in: &[SymVal],
    s_out: &[SymVal],
    callee_va: u64,
) -> Option<StageModel> {
    let n = s_in.len();
    for lane_bytes in [8usize, 4, 2, 1] {
        if !n.is_multiple_of(lane_bytes) {
            continue;
        }
        let num_lanes = n / lane_bytes;
        let mut in_lanes: Vec<SymVal> = Vec::with_capacity(num_lanes);
        let mut in_lane_map: HashMap<SymVal, usize> = HashMap::with_capacity(num_lanes);
        let mut valid_in = true;
        for l in 0..num_lanes {
            let lv = arena.concat_bytes(&s_in[l * lane_bytes..(l + 1) * lane_bytes]);
            if in_lane_map.insert(lv, l).is_some() {
                valid_in = false;
                break;
            }
            in_lanes.push(lv);
        }
        if !valid_in {
            continue;
        }

        let mut lanes = Vec::with_capacity(num_lanes);
        let mut used = vec![false; num_lanes];
        let mut ok = true;

        for l in 0..num_lanes {
            let ov = arena.concat_bytes(&s_out[l * lane_bytes..(l + 1) * lane_bytes]);
            let mut ops_rev = Vec::new();
            let Some(in_idx) = match_affine_lane(arena, ov, &in_lane_map, &mut ops_rev, 0) else {
                ok = false;
                break;
            };
            if used[in_idx] {
                ok = false;
                break;
            }
            used[in_idx] = true;
            ops_rev.reverse();
            lanes.push((in_idx, ops_rev));
        }

        if ok {
            let bits = (n * 8).min(usize::from(u16::MAX)) as u16;
            return Some(StageModel {
                meta: TransformStage {
                    callee_va,
                    kind: StageKind::AffineMod,
                    in_bits: bits,
                    out_bits: bits,
                    rank: None,
                    invertible: true,
                    table_va: None,
                    table_len: None,
                    table_bijective: None,
                    target_va: None,
                    target_bytes: Vec::new(),
                    rounds: 1,
                    detail_code: lane_bytes as u16,
                },
                in_state: s_in.to_vec(),
                out_state: s_out.to_vec(),
                repr: StageRepr::AffineMod { lane_bytes, lanes },
            });
        }
    }
    None
}

fn match_affine_lane(
    arena: &BvArena,
    cur: SymVal,
    in_map: &HashMap<SymVal, usize>,
    ops_rev: &mut Vec<AffineLaneOp>,
    depth: usize,
) -> Option<usize> {
    if depth > 24 {
        return None;
    }
    if let Some(&idx) = in_map.get(&cur) {
        return Some(idx);
    }
    let id = cur.as_node()?;
    match arena.node(id) {
        BvNode::Not(x, w) => {
            ops_rev.push(AffineLaneOp::Not);
            match_affine_lane(
                arena,
                SymVal::Node { id: x, width: w },
                in_map,
                ops_rev,
                depth + 1,
            )
        }
        BvNode::Xor(x, SymVal::Const { val: c, .. }, _)
        | BvNode::Xor(SymVal::Const { val: c, .. }, x, _) => {
            ops_rev.push(AffineLaneOp::Xor(c as u64));
            match_affine_lane(arena, x, in_map, ops_rev, depth + 1)
        }
        BvNode::Add(x, SymVal::Const { val: c, .. }, _)
        | BvNode::Add(SymVal::Const { val: c, .. }, x, _) => {
            ops_rev.push(AffineLaneOp::Add(c as u64));
            match_affine_lane(arena, x, in_map, ops_rev, depth + 1)
        }
        BvNode::Sub(x, SymVal::Const { val: c, .. }, _) => {
            ops_rev.push(AffineLaneOp::Sub(c as u64));
            match_affine_lane(arena, x, in_map, ops_rev, depth + 1)
        }
        BvNode::Sub(SymVal::Const { val: c, .. }, x, _) => {
            ops_rev.push(AffineLaneOp::SubFrom(c as u64));
            match_affine_lane(arena, x, in_map, ops_rev, depth + 1)
        }
        BvNode::Mul(x, SymVal::Const { val: c, .. }, _)
        | BvNode::Mul(SymVal::Const { val: c, .. }, x, _)
            if (c & 1) == 1 =>
        {
            ops_rev.push(AffineLaneOp::MulOdd(c as u64));
            match_affine_lane(arena, x, in_map, ops_rev, depth + 1)
        }
        BvNode::Rotl(x, SymVal::Const { val: s, .. }, _) => {
            ops_rev.push(AffineLaneOp::Rotl(s as u32));
            match_affine_lane(arena, x, in_map, ops_rev, depth + 1)
        }
        BvNode::Rotr(x, SymVal::Const { val: s, .. }, _) => {
            ops_rev.push(AffineLaneOp::Rotr(s as u32));
            match_affine_lane(arena, x, in_map, ops_rev, depth + 1)
        }
        _ => None,
    }
}

// --- Classifier 6: LaneNonlinear (independent 8-bit lanes) ---

/// Returns `Some(true)` if all dependencies are contained in `in_map`, `Some(false)` if an
/// unmapped `SymByte` was reached, or `None` if expression depth exceeded [`MAX_EXPR_DEPTH`].
fn collect_input_deps(
    arena: &BvArena,
    val: SymVal,
    in_map: &HashMap<NodeId, usize>,
    visited: &mut HashSet<NodeId>,
    deps: &mut BTreeSet<usize>,
) -> Option<bool> {
    let Some(root_id) = val.as_node() else {
        return Some(true);
    };
    let mut stack = vec![(root_id, 0usize)];
    let mut all_in_map = true;
    while let Some((id, depth)) = stack.pop() {
        if depth > MAX_EXPR_DEPTH {
            return None;
        }
        if let Some(&idx) = in_map.get(&id) {
            deps.insert(idx);
            continue;
        }
        if !visited.insert(id) {
            continue;
        }
        match arena.node(id) {
            BvNode::SymByte(_) => {
                all_in_map = false;
            }
            node => {
                for c in node_children(node) {
                    stack.push((c, depth + 1));
                }
            }
        }
    }
    Some(all_in_map)
}

fn try_lane_nonlinear(
    arena: &BvArena,
    s_in: &[SymVal],
    s_out: &[SymVal],
    callee_va: u64,
) -> Option<StageModel> {
    let n = s_in.len();
    if n == 0 || n != s_out.len() {
        return None;
    }
    let mut in_map: HashMap<NodeId, usize> = HashMap::with_capacity(n);
    for (i, &sv) in s_in.iter().enumerate() {
        in_map.insert(sv.as_node()?, i);
    }

    let mut lanes = Vec::with_capacity(n);
    let mut used = vec![false; n];
    let mut all_bijective = true;

    for &ov in s_out {
        let mut visited = HashSet::new();
        let mut deps = BTreeSet::new();
        if collect_input_deps(arena, ov, &in_map, &mut visited, &mut deps) != Some(true)
            || deps.len() != 1
        {
            return None;
        }
        let in_i = *deps.iter().next().unwrap();
        if used[in_i] {
            return None;
        }
        used[in_i] = true;

        let in_node = s_in[in_i].as_node()?;
        let mut lut = [0u8; 256];
        let mut seen_out = [false; 256];
        let mut overrides = HashMap::with_capacity(1);
        let mut memo = HashMap::with_capacity(64);
        for x in 0..=255u8 {
            overrides.insert(in_node, u128::from(x));
            memo.clear();
            let y = arena.eval_concrete(ov, &[], &overrides, &mut memo)? as u8;
            lut[usize::from(x)] = y;
            if seen_out[usize::from(y)] {
                all_bijective = false;
            }
            seen_out[usize::from(y)] = true;
        }
        lanes.push((in_i, lut));
    }

    let bits = (n * 8).min(usize::from(u16::MAX)) as u16;
    Some(StageModel {
        meta: TransformStage {
            callee_va,
            kind: StageKind::LaneNonlinear,
            in_bits: bits,
            out_bits: bits,
            rank: None,
            invertible: all_bijective,
            table_va: None,
            table_len: None,
            table_bijective: None,
            target_va: None,
            target_bytes: Vec::new(),
            rounds: 1,
            detail_code: 0,
        },
        in_state: s_in.to_vec(),
        out_state: s_out.to_vec(),
        repr: StageRepr::LaneNonlinear { lanes },
    })
}

// ---------------------------------------------------------------------------
// Stage-Wise Backward Mechanical Inversion
// ---------------------------------------------------------------------------

enum InvertOutcome {
    Solved {
        input_bytes: Vec<u8>,
        stages_inverted: u16,
    },
    Unsat {
        stages_inverted: u16,
    },
    Unknown {
        reason: SolveUnknownReason,
        stages_inverted: u16,
    },
}

fn invert_stages(
    arena: &BvArena,
    stages: &[StageModel],
    target_bytes: &[u8],
    deadline: Instant,
) -> InvertOutcome {
    let mut cur = target_bytes.to_vec();
    let mut inverted = 0u16;
    let mut all_injective = true;

    let fail_preimage = |all_inj: bool, inv: u16| -> InvertOutcome {
        if all_inj {
            InvertOutcome::Unsat {
                stages_inverted: inv,
            }
        } else {
            InvertOutcome::Unknown {
                reason: SolveUnknownReason::NonInvertibleStage,
                stages_inverted: inv,
            }
        }
    };

    let mut stage_idx = stages.len();
    while stage_idx > 0 {
        stage_idx -= 1;
        let stage = &stages[stage_idx];
        if Instant::now() >= deadline {
            return InvertOutcome::Unknown {
                reason: SolveUnknownReason::Timeout,
                stages_inverted: inverted,
            };
        }
        match &stage.repr {
            StageRepr::FinalCompare => {
                // Target bytes already extracted from `FinalCompare`.
                continue;
            }
            StageRepr::NonInvertible => {
                return InvertOutcome::Unknown {
                    reason: SolveUnknownReason::NonInvertibleStage,
                    stages_inverted: inverted,
                };
            }
            StageRepr::ConstXor { key } => {
                if cur.len() != key.len() {
                    return InvertOutcome::Unknown {
                        reason: SolveUnknownReason::NoGoalFound,
                        stages_inverted: inverted,
                    };
                }
                for (b, &k) in cur.iter_mut().zip(key.iter()) {
                    *b ^= k;
                }
                inverted = inverted.saturating_add(1);
            }
            StageRepr::Gf2Linear { rows, const_bits } => {
                if !stage.meta.invertible {
                    return InvertOutcome::Unknown {
                        reason: SolveUnknownReason::NonInvertibleStage,
                        stages_inverted: inverted,
                    };
                }
                if stage.meta.rank != Some(stage.meta.in_bits)
                    || stage.meta.in_bits != stage.meta.out_bits
                {
                    all_injective = false;
                }
                let in_bits = usize::from(stage.meta.in_bits);
                match gf2_solve(rows, const_bits, in_bits, &cur) {
                    Some(prev) => {
                        cur = prev;
                        inverted = inverted.saturating_add(1);
                    }
                    None => return fail_preimage(all_injective, inverted),
                }
            }
            StageRepr::SubBytes {
                perm,
                in_xor,
                out_xor,
                table_ids,
            } => {
                if !stage.meta.invertible {
                    return InvertOutcome::Unknown {
                        reason: SolveUnknownReason::NonInvertibleStage,
                        stages_inverted: inverted,
                    };
                }
                let n = perm.len();
                let mut prev = vec![0u8; n];
                for oi in 0..n {
                    let tbl = &arena.tables[usize::from(table_ids[oi])];
                    let y = cur[oi] ^ out_xor[oi];
                    prev[perm[oi]] = tbl.inv[usize::from(y)] ^ in_xor[oi];
                }
                cur = prev;
                inverted = inverted.saturating_add(1);
            }
            StageRepr::Feistel {
                pass_map,
                other_op,
                lane_bytes,
                other_lanes,
            } => {
                let n = stage.in_state.len();
                let mut prev = vec![0u8; n];
                let mut overrides: HashMap<NodeId, u128> =
                    HashMap::with_capacity(pass_map.len() * 2);

                // Step 1: recover `pass` bytes directly from `cur`.
                for &(oi, ii, k) in pass_map {
                    let v = cur[oi] ^ k;
                    prev[ii] = v;
                    if let Some(in_id) = stage.in_state[ii].as_node() {
                        overrides.insert(in_id, u128::from(v));
                    }
                    if let Some(out_id) = stage.out_state[oi].as_node() {
                        overrides.insert(out_id, u128::from(cur[oi]));
                    }
                }

                // Step 2: evaluate `F(pass)` concretely on the lifted DAG and invert `other`.
                let mut memo = HashMap::new();
                for &(ob, ib, f_expr) in other_lanes {
                    let Some(f_val) = arena.eval_concrete(f_expr, &[], &overrides, &mut memo)
                    else {
                        return InvertOutcome::Unknown {
                            reason: SolveUnknownReason::NonlinearDepth,
                            stages_inverted: inverted,
                        };
                    };
                    match *lane_bytes {
                        1 => {
                            let y = cur[ob];
                            let fv = f_val as u8;
                            prev[ib] = match other_op {
                                FeistelOp::Xor => y ^ fv,
                                FeistelOp::Add => y.wrapping_sub(fv),
                                FeistelOp::SubFromF => fv.wrapping_sub(y),
                            };
                        }
                        4 => {
                            let y = u32::from_le_bytes([
                                cur[ob],
                                cur[ob + 1],
                                cur[ob + 2],
                                cur[ob + 3],
                            ]);
                            let fv = f_val as u32;
                            let x = match other_op {
                                FeistelOp::Xor => y ^ fv,
                                FeistelOp::Add => y.wrapping_sub(fv),
                                FeistelOp::SubFromF => fv.wrapping_sub(y),
                            };
                            prev[ib..ib + 4].copy_from_slice(&x.to_le_bytes());
                        }
                        8 => {
                            let y = u64::from_le_bytes([
                                cur[ob],
                                cur[ob + 1],
                                cur[ob + 2],
                                cur[ob + 3],
                                cur[ob + 4],
                                cur[ob + 5],
                                cur[ob + 6],
                                cur[ob + 7],
                            ]);
                            let fv = f_val as u64;
                            let x = match other_op {
                                FeistelOp::Xor => y ^ fv,
                                FeistelOp::Add => y.wrapping_sub(fv),
                                FeistelOp::SubFromF => fv.wrapping_sub(y),
                            };
                            prev[ib..ib + 8].copy_from_slice(&x.to_le_bytes());
                        }
                        _ => {
                            return InvertOutcome::Unknown {
                                reason: SolveUnknownReason::NonlinearDepth,
                                stages_inverted: inverted,
                            };
                        }
                    }
                }

                cur = prev;
                inverted = inverted.saturating_add(1);
            }
            StageRepr::AffineMod { lane_bytes, lanes } => {
                let n = stage.in_state.len();
                let mut prev = vec![0u8; n];
                let wbits = (*lane_bytes * 8) as u32;
                let mask = if wbits == 64 {
                    u64::MAX
                } else {
                    (1u64 << wbits) - 1
                };
                for (ol, (il, ops)) in lanes.iter().enumerate() {
                    let ob = ol * lane_bytes;
                    let mut v = read_le_lane(&cur[ob..ob + lane_bytes]);
                    for op in ops.iter().rev() {
                        v = match *op {
                            AffineLaneOp::Xor(c) => (v ^ c) & mask,
                            AffineLaneOp::Not => (!v) & mask,
                            AffineLaneOp::Add(c) => v.wrapping_sub(c) & mask,
                            AffineLaneOp::Sub(c) => v.wrapping_add(c) & mask,
                            AffineLaneOp::SubFrom(c) => c.wrapping_sub(v) & mask,
                            AffineLaneOp::MulOdd(a) => v.wrapping_mul(modinv_pow2(a, wbits)) & mask,
                            AffineLaneOp::Rotl(s) => rotr_bits(v, s, wbits),
                            AffineLaneOp::Rotr(s) => rotl_bits(v, s, wbits),
                        };
                    }
                    let ib = il * lane_bytes;
                    write_le_lane(&mut prev[ib..ib + lane_bytes], v);
                }
                cur = prev;
                inverted = inverted.saturating_add(1);
            }
            StageRepr::LaneNonlinear { lanes } => {
                let n = lanes.len();
                if cur.len() != n {
                    return InvertOutcome::Unknown {
                        reason: SolveUnknownReason::NoGoalFound,
                        stages_inverted: inverted,
                    };
                }
                // Propagate exact per-byte preimage sets across any contiguous run of
                // `LaneNonlinear` stages so composed non-bijective lane maps (e.g. `x^2`
                // followed by `x^2`) find valid preimages instead of failing on one choice.
                let mut allowed: Vec<[bool; 256]> = cur
                    .iter()
                    .map(|&b| {
                        let mut set = [false; 256];
                        set[usize::from(b)] = true;
                        set
                    })
                    .collect();
                let mut run_non_injective = false;
                let mut run_idx = stage_idx;
                loop {
                    let run_stage = &stages[run_idx];
                    let StageRepr::LaneNonlinear { lanes: run_lanes } = &run_stage.repr else {
                        unreachable!()
                    };
                    if run_lanes.len() != n {
                        return InvertOutcome::Unknown {
                            reason: SolveUnknownReason::NoGoalFound,
                            stages_inverted: inverted,
                        };
                    }
                    if !run_stage.meta.invertible {
                        run_non_injective = true;
                    }
                    let mut next_allowed = vec![[false; 256]; n];
                    for (oi, &(ii, ref lut)) in run_lanes.iter().enumerate() {
                        let out_set = &allowed[oi];
                        let in_set = &mut next_allowed[ii];
                        for x in 0..256usize {
                            if out_set[usize::from(lut[x])] {
                                in_set[x] = true;
                            }
                        }
                    }
                    allowed = next_allowed;
                    inverted = inverted.saturating_add(1);
                    if run_idx > 0
                        && matches!(stages[run_idx - 1].repr, StageRepr::LaneNonlinear { .. })
                    {
                        run_idx -= 1;
                    } else {
                        break;
                    }
                }
                stage_idx = run_idx;

                let mut prev = vec![0u8; n];
                for (i, set) in allowed.iter().enumerate() {
                    let mut first: Option<u8> = None;
                    let mut count = 0usize;
                    for (x, &ok) in set.iter().enumerate() {
                        if ok {
                            if first.is_none() {
                                first = Some(x as u8);
                            }
                            count += 1;
                        }
                    }
                    let Some(pre) = first else {
                        return fail_preimage(all_injective, inverted);
                    };
                    if count > 1 {
                        run_non_injective = true;
                    }
                    prev[i] = pre;
                }
                if run_non_injective {
                    all_injective = false;
                }
                cur = prev;
            }
            StageRepr::Arx => {
                match invert_stage_via_sat(arena, &stage.in_state, &stage.out_state, &cur, deadline)
                {
                    Ok(prev) => {
                        // A single SAT model does not prove the ARX stage is injective.
                        all_injective = false;
                        cur = prev;
                        inverted = inverted.saturating_add(1);
                    }
                    Err(SatStageErr::Unsat) => return fail_preimage(all_injective, inverted),
                    Err(SatStageErr::ConflictLimit) => {
                        return InvertOutcome::Unknown {
                            reason: SolveUnknownReason::ConflictLimit,
                            stages_inverted: inverted,
                        };
                    }
                    Err(SatStageErr::Timeout) => {
                        return InvertOutcome::Unknown {
                            reason: SolveUnknownReason::Timeout,
                            stages_inverted: inverted,
                        };
                    }
                    Err(SatStageErr::TooComplex) => {
                        return InvertOutcome::Unknown {
                            reason: SolveUnknownReason::NonlinearDepth,
                            stages_inverted: inverted,
                        };
                    }
                }
            }
        }
    }

    InvertOutcome::Solved {
        input_bytes: cur,
        stages_inverted: inverted,
    }
}

enum SatStageErr {
    Unsat,
    ConflictLimit,
    Timeout,
    TooComplex,
}

/// Invert a single nonlinear stage `s_in -> s_out == target_bytes` using connected-component
/// partitioning + [`BitBlaster`] CDCL SAT.
fn invert_stage_via_sat(
    arena: &BvArena,
    s_in: &[SymVal],
    s_out: &[SymVal],
    target_bytes: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, SatStageErr> {
    let n_in = s_in.len();
    let n_out = s_out.len();
    if n_in == 0 || n_out != target_bytes.len() {
        return Err(SatStageErr::TooComplex);
    }

    let mut in_map: HashMap<NodeId, usize> = HashMap::with_capacity(n_in);
    for (i, &sv) in s_in.iter().enumerate() {
        if let Some(nid) = sv.as_node() {
            in_map.insert(nid, i);
        }
    }

    // Partition input/output bytes into connected components so independent 32/64-bit words
    // solve in parallel-independent tiny SAT instances!
    let mut out_deps: Vec<BTreeSet<usize>> = Vec::with_capacity(n_out);
    for &ov in s_out {
        let mut visited = HashSet::new();
        let mut deps = BTreeSet::new();
        if collect_input_deps(arena, ov, &in_map, &mut visited, &mut deps).is_none() {
            return Err(SatStageErr::TooComplex);
        }
        out_deps.push(deps);
    }

    // Union-Find over input byte indices `0..n_in`.
    let mut parent: Vec<usize> = (0..n_in).collect();
    fn find(p: &mut [usize], mut x: usize) -> usize {
        while p[x] != x {
            p[x] = p[p[x]];
            x = p[x];
        }
        x
    }
    for deps in &out_deps {
        let mut it = deps.iter().copied();
        if let Some(first) = it.next() {
            let rf = find(&mut parent, first);
            for d in it {
                let rd = find(&mut parent, d);
                parent[rd] = rf;
            }
        }
    }

    let mut comp_inputs: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..n_in {
        let r = find(&mut parent, i);
        comp_inputs.entry(r).or_default().push(i);
    }
    let mut comp_outputs: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (oi, deps) in out_deps.iter().enumerate() {
        if let Some(&first) = deps.iter().next() {
            let r = find(&mut parent, first);
            comp_outputs.entry(r).or_default().push(oi);
        } else if let Some(c) = s_out[oi].as_const()
            && (c as u8) != target_bytes[oi]
        {
            return Err(SatStageErr::Unsat);
        }
    }

    let mut solved_in = vec![0u8; n_in];
    for (root, in_indices) in comp_inputs {
        let Some(out_indices) = comp_outputs.get(&root) else {
            continue;
        };
        if Instant::now() >= deadline {
            return Err(SatStageErr::Timeout);
        }

        let mut bb = BitBlaster::new();
        let mut cut_lits: HashMap<NodeId, Vec<Lit>> = HashMap::with_capacity(in_indices.len());
        let mut in_bvs: Vec<(usize, Vec<Lit>)> = Vec::with_capacity(in_indices.len());

        for &ii in &in_indices {
            let bv = bb.fresh_bv(8);
            if let Some(nid) = s_in[ii].as_node() {
                cut_lits.insert(nid, bv.clone());
            }
            in_bvs.push((ii, bv));
        }

        let mut memo: HashMap<NodeId, Vec<Lit>> = HashMap::new();
        for &oi in out_indices {
            let out_bv = blast_symval(arena, s_out[oi], &mut bb, &cut_lits, &mut memo)?;
            let tgt_bv = bb.const_bv(u128::from(target_bytes[oi]), 8);
            bb.bv_assert_eq(&out_bv, &tgt_bv);
        }

        let limits = SatLimits {
            max_conflicts: 120_000,
            deadline: Some(deadline),
            max_learned_clauses: 24_000,
        };
        match bb.solve(limits) {
            SatResult::Sat(model) => {
                for (ii, bv) in in_bvs {
                    solved_in[ii] = BitBlaster::eval_bv(&model, &bv) as u8;
                }
            }
            SatResult::Unsat => return Err(SatStageErr::Unsat),
            SatResult::Unknown(SatStopReason::ConflictLimit) => {
                return Err(SatStageErr::ConflictLimit);
            }
            SatResult::Unknown(SatStopReason::Timeout) => return Err(SatStageErr::Timeout),
        }
    }

    Ok(solved_in)
}

fn invert_predicates_sat(
    arena: &BvArena,
    total_sym_bytes: usize,
    final_state: &[SymVal],
    target_bytes: &[u8],
    extra_predicates: &[SymVal],
    deadline: Instant,
) -> InvertOutcome {
    if total_sym_bytes == 0 || total_sym_bytes > 64 {
        return InvertOutcome::Unknown {
            reason: SolveUnknownReason::NonlinearDepth,
            stages_inverted: 0,
        };
    }
    let mut bb = BitBlaster::new();
    let mut sym_bvs: Vec<Vec<Lit>> = Vec::with_capacity(total_sym_bytes);
    let mut cut_lits: HashMap<NodeId, Vec<Lit>> = HashMap::new();
    for i in 0..total_sym_bytes {
        let bv = bb.fresh_bv(8);
        if let Some(&nid) = arena.intern.get(&BvNode::SymByte(i as u32)) {
            cut_lits.insert(nid, bv.clone());
        }
        sym_bvs.push(bv);
    }

    let mut memo = HashMap::new();
    for (&sv, &tb) in final_state.iter().zip(target_bytes.iter()) {
        let Ok(bv) = blast_symval(arena, sv, &mut bb, &cut_lits, &mut memo) else {
            return InvertOutcome::Unknown {
                reason: SolveUnknownReason::NonlinearDepth,
                stages_inverted: 0,
            };
        };
        let tgt = bb.const_bv(u128::from(tb), 8);
        bb.bv_assert_eq(&bv, &tgt);
    }
    for &pred in extra_predicates {
        let Ok(bv) = blast_symval(arena, pred, &mut bb, &cut_lits, &mut memo) else {
            return InvertOutcome::Unknown {
                reason: SolveUnknownReason::NonlinearDepth,
                stages_inverted: 0,
            };
        };
        if let Some(&bit) = bv.first() {
            bb.assert_true(bit);
        }
    }

    let limits = SatLimits {
        max_conflicts: 100_000,
        deadline: Some(deadline),
        max_learned_clauses: 24_000,
    };
    match bb.solve(limits) {
        SatResult::Sat(model) => {
            let input_bytes = sym_bvs
                .iter()
                .map(|bv| BitBlaster::eval_bv(&model, bv) as u8)
                .collect();
            InvertOutcome::Solved {
                input_bytes,
                stages_inverted: 1,
            }
        }
        SatResult::Unsat => InvertOutcome::Unsat { stages_inverted: 0 },
        SatResult::Unknown(SatStopReason::ConflictLimit) => InvertOutcome::Unknown {
            reason: SolveUnknownReason::ConflictLimit,
            stages_inverted: 0,
        },
        SatResult::Unknown(SatStopReason::Timeout) => InvertOutcome::Unknown {
            reason: SolveUnknownReason::Timeout,
            stages_inverted: 0,
        },
    }
}

fn blast_symval(
    arena: &BvArena,
    val: SymVal,
    bb: &mut BitBlaster,
    cut_lits: &HashMap<NodeId, Vec<Lit>>,
    memo: &mut HashMap<NodeId, Vec<Lit>>,
) -> Result<Vec<Lit>, SatStageErr> {
    if bb.solver().num_clauses() > 400_000 {
        return Err(SatStageErr::TooComplex);
    }
    let root_id = match val {
        SymVal::Const { val: c, width } => return Ok(bb.const_bv(c, usize::from(width))),
        SymVal::Node { id, .. } => {
            if let Some(lits) = cut_lits.get(&id) {
                return Ok(lits.clone());
            }
            if let Some(lits) = memo.get(&id) {
                return Ok(lits.clone());
            }
            id
        }
    };

    enum Frame {
        Visit(NodeId, usize),
        Eval(NodeId),
    }

    let mut stack = vec![Frame::Visit(root_id, 0)];
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Visit(id, depth) => {
                if depth > MAX_EXPR_DEPTH {
                    return Err(SatStageErr::TooComplex);
                }
                if cut_lits.contains_key(&id) || memo.contains_key(&id) {
                    continue;
                }
                match arena.node(id) {
                    BvNode::UDiv(..) | BvNode::URem(..) | BvNode::SDiv(..) | BvNode::SRem(..) => {
                        return Err(SatStageErr::TooComplex);
                    }
                    BvNode::Rotl(_, b, _) | BvNode::Rotr(_, b, _) if b.as_const().is_none() => {
                        return Err(SatStageErr::TooComplex);
                    }
                    node => {
                        stack.push(Frame::Eval(id));
                        for child in node_children(node) {
                            stack.push(Frame::Visit(child, depth + 1));
                        }
                    }
                }
            }
            Frame::Eval(id) => {
                if cut_lits.contains_key(&id) || memo.contains_key(&id) {
                    continue;
                }
                if bb.solver().num_clauses() > 400_000 {
                    return Err(SatStageErr::TooComplex);
                }
                let get =
                    |sv: SymVal, bb: &mut BitBlaster, memo: &HashMap<NodeId, Vec<Lit>>| match sv {
                        SymVal::Const { val: c, width } => bb.const_bv(c, usize::from(width)),
                        SymVal::Node { id: cid, .. } => {
                            if let Some(lits) = cut_lits.get(&cid) {
                                lits.clone()
                            } else {
                                memo[&cid].clone()
                            }
                        }
                    };
                let out = match arena.node(id) {
                    BvNode::SymByte(_) => bb.fresh_bv(8),
                    BvNode::Not(x, w) => {
                        let vx = get(SymVal::Node { id: x, width: w }, bb, memo);
                        bb.bv_not(&vx)
                    }
                    BvNode::And(a, b, _) => {
                        let va = get(a, bb, memo);
                        let vb = get(b, bb, memo);
                        bb.bv_and(&va, &vb)
                    }
                    BvNode::Or(a, b, _) => {
                        let va = get(a, bb, memo);
                        let vb = get(b, bb, memo);
                        bb.bv_or(&va, &vb)
                    }
                    BvNode::Xor(a, b, _) => {
                        let va = get(a, bb, memo);
                        let vb = get(b, bb, memo);
                        bb.bv_xor(&va, &vb)
                    }
                    BvNode::Add(a, b, _) => {
                        let va = get(a, bb, memo);
                        let vb = get(b, bb, memo);
                        bb.bv_add(&va, &vb)
                    }
                    BvNode::Sub(a, b, _) => {
                        let va = get(a, bb, memo);
                        let vb = get(b, bb, memo);
                        bb.bv_sub(&va, &vb)
                    }
                    BvNode::Mul(a, b, _) => {
                        let va = get(a, bb, memo);
                        let vb = get(b, bb, memo);
                        bb.bv_mul(&va, &vb)
                    }
                    BvNode::Shl(a, b, _) => {
                        let va = get(a, bb, memo);
                        if let Some(s) = b.as_const() {
                            bb.bv_shl_const(&va, s as usize)
                        } else {
                            let vb = get(b, bb, memo);
                            bb.bv_shl(&va, &vb)
                        }
                    }
                    BvNode::Lshr(a, b, _) => {
                        let va = get(a, bb, memo);
                        if let Some(s) = b.as_const() {
                            bb.bv_lshr_const(&va, s as usize)
                        } else {
                            let vb = get(b, bb, memo);
                            bb.bv_lshr(&va, &vb)
                        }
                    }
                    BvNode::Ashr(a, b, _) => {
                        let va = get(a, bb, memo);
                        if let Some(s) = b.as_const() {
                            bb.bv_ashr_const(&va, s as usize)
                        } else {
                            let vb = get(b, bb, memo);
                            bb.bv_ashr(&va, &vb)
                        }
                    }
                    BvNode::Rotl(a, b, _) => {
                        let va = get(a, bb, memo);
                        let Some(s) = b.as_const() else {
                            return Err(SatStageErr::TooComplex);
                        };
                        bb.bv_rotl_const(&va, s as usize)
                    }
                    BvNode::Rotr(a, b, _) => {
                        let va = get(a, bb, memo);
                        let Some(s) = b.as_const() else {
                            return Err(SatStageErr::TooComplex);
                        };
                        bb.bv_rotr_const(&va, s as usize)
                    }
                    BvNode::Extract { src, lo, width } => {
                        let sw = arena.node_width(src);
                        let vs = get(SymVal::Node { id: src, width: sw }, bb, memo);
                        vs[usize::from(lo)..usize::from(lo + width)].to_vec()
                    }
                    BvNode::Concat { lo, hi } => {
                        let mut vlo = get(lo, bb, memo);
                        let vhi = get(hi, bb, memo);
                        vlo.extend(vhi);
                        vlo
                    }
                    BvNode::Zext { src, width } => {
                        let sw = arena.node_width(src);
                        let vs = get(SymVal::Node { id: src, width: sw }, bb, memo);
                        bb.bv_zext(&vs, usize::from(width))
                    }
                    BvNode::Sext { src, width } => {
                        let sw = arena.node_width(src);
                        let vs = get(SymVal::Node { id: src, width: sw }, bb, memo);
                        bb.bv_sext(&vs, usize::from(width))
                    }
                    BvNode::Ite { cond, t, e, .. } => {
                        let vc = get(SymVal::Node { id: cond, width: 1 }, bb, memo);
                        let vt = get(t, bb, memo);
                        let ve = get(e, bb, memo);
                        bb.bv_ite(vc[0], &vt, &ve)
                    }
                    BvNode::Eq(a, b) => {
                        let va = get(a, bb, memo);
                        let vb = get(b, bb, memo);
                        vec![bb.bv_eq(&va, &vb)]
                    }
                    BvNode::Ult(a, b) => {
                        let va = get(a, bb, memo);
                        let vb = get(b, bb, memo);
                        vec![bb.bv_ult(&va, &vb)]
                    }
                    BvNode::Slt(a, b) => {
                        let va = get(a, bb, memo);
                        let vb = get(b, bb, memo);
                        vec![bb.bv_slt(&va, &vb)]
                    }
                    BvNode::TableLookup { table_id, idx } => {
                        let vi = get(SymVal::Node { id: idx, width: 8 }, bb, memo);
                        let tbl = &arena.tables[usize::from(table_id)].bytes;
                        bb.bv_table_lookup_8(tbl, &vi)
                    }
                    BvNode::UDiv(..) | BvNode::URem(..) | BvNode::SDiv(..) | BvNode::SRem(..) => {
                        return Err(SatStageErr::TooComplex);
                    }
                };
                memo.insert(id, out);
            }
        }
    }

    Ok(memo[&root_id].clone())
}

// ---------------------------------------------------------------------------
// Mandatory Concrete Forward Verification (`icicle-vm` interpreter)
// ---------------------------------------------------------------------------

const FWD_EVENT_LIBC_BASE: u64 = 0x2000;

struct ForwardVerifyEnv {
    abi_regs: AbiRegs,
    stubs: Vec<LibcStubKind>,
}

impl Environment for ForwardVerifyEnv {
    fn load(&mut self, _cpu: &mut Cpu, _path: &[u8]) -> Result<(), String> {
        Ok(())
    }

    fn handle_exception(&mut self, cpu: &mut Cpu) -> Option<VmExit> {
        let code = ExceptionCode::from_u32(cpu.exception.code);
        if code != ExceptionCode::Environment {
            return None;
        }
        let val = cpu.exception.value;
        if val < FWD_EVENT_LIBC_BASE {
            return None;
        }
        let idx = (val - FWD_EVENT_LIBC_BASE) as usize;
        let &kind = self.stubs.get(idx)?;
        cpu.exception.clear();
        let args = self.abi_regs.read_stub_args(cpu, 3);
        let dst = args.first().copied().unwrap_or(0);
        let src = args.get(1).copied().unwrap_or(0);
        let raw_n = args.get(2).copied().unwrap_or(0);
        let retval = match kind {
            LibcStubKind::Memcpy | LibcStubKind::Memmove => {
                if raw_n > 4096 {
                    return Some(VmExit::Halt);
                }
                let n = raw_n as usize;
                let mut tmp = vec![0u8; n];
                if cpu.mem.read_bytes(src, &mut tmp, perm::NONE).is_err()
                    || cpu.mem.write_bytes(dst, &tmp, perm::NONE).is_err()
                {
                    return Some(VmExit::Halt);
                }
                dst
            }
            LibcStubKind::Memset => {
                if raw_n > 4096 {
                    return Some(VmExit::Halt);
                }
                let n = raw_n as usize;
                let fill = vec![(src & 0xff) as u8; n];
                if cpu.mem.write_bytes(dst, &fill, perm::NONE).is_err() {
                    return Some(VmExit::Halt);
                }
                dst
            }
            LibcStubKind::Memcmp => {
                if raw_n > MAX_SOLVE_BUF_BYTES as u64 {
                    return Some(VmExit::Halt);
                }
                let n = raw_n as usize;
                let mut a = vec![0u8; n];
                let mut b = vec![0u8; n];
                if cpu.mem.read_bytes(dst, &mut a, perm::NONE).is_err()
                    || cpu.mem.read_bytes(src, &mut b, perm::NONE).is_err()
                {
                    return Some(VmExit::Halt);
                }
                let mut diff = 0i32;
                for (&x, &y) in a.iter().zip(b.iter()) {
                    if x != y {
                        diff = i32::from(x) - i32::from(y);
                        break;
                    }
                }
                u64::from(diff as u32)
            }
            LibcStubKind::Bcmp => {
                if raw_n > MAX_SOLVE_BUF_BYTES as u64 {
                    return Some(VmExit::Halt);
                }
                let n = raw_n as usize;
                let mut a = vec![0u8; n];
                let mut b = vec![0u8; n];
                if cpu.mem.read_bytes(dst, &mut a, perm::NONE).is_err()
                    || cpu.mem.read_bytes(src, &mut b, perm::NONE).is_err()
                {
                    return Some(VmExit::Halt);
                }
                let mut diff = 0u8;
                for (&x, &y) in a.iter().zip(b.iter()) {
                    diff |= x ^ y;
                }
                u64::from(diff)
            }
        };
        if self.abi_regs.return_from_stub(cpu, retval).is_err() {
            return Some(VmExit::Halt);
        }
        Some(VmExit::Running)
    }

    fn snapshot(&mut self) -> Box<dyn std::any::Any> {
        Box::new(())
    }

    fn restore(&mut self, _snapshot: &Box<dyn std::any::Any>) {}
}

fn map_target_segments(vm: &mut Vm, target: &ParsedTarget) -> Result<(), String> {
    // Map target segments with page-aligned merging.
    let mut page_perms: BTreeMap<u64, u8> = BTreeMap::new();
    for seg in &target.target_segments {
        if seg.mem_size == 0 {
            continue;
        }
        let mut p = perm::INIT;
        if seg.read {
            p |= perm::READ;
        }
        if seg.write {
            p |= perm::WRITE;
        }
        if seg.exec {
            p |= perm::EXEC;
        }
        let lo = seg.va & !0xfff;
        let hi = (seg.va.saturating_add(seg.mem_size).saturating_add(0xfff)) & !0xfff;
        let mut page = lo;
        while page < hi {
            page_perms
                .entry(page)
                .and_modify(|cur| *cur |= p)
                .or_insert(p);
            page = page.saturating_add(0x1000);
        }
    }

    let mut run: Option<(u64, u64, u8)> = None;
    for (page, p) in page_perms {
        match run {
            Some((s, e, cp)) if e == page && cp == p => {
                run = Some((s, e + 0x1000, cp));
            }
            Some((s, e, cp)) => {
                let _ = vm
                    .cpu
                    .mem
                    .map_memory_len(s, e - s, Mapping { perm: cp, value: 0 });
                run = Some((page, page + 0x1000, p));
            }
            None => run = Some((page, page + 0x1000, p)),
        }
    }
    if let Some((s, e, cp)) = run {
        let _ = vm
            .cpu
            .mem
            .map_memory_len(s, e - s, Mapping { perm: cp, value: 0 });
    }

    for seg in &target.target_segments {
        if !seg.data.is_empty() {
            let len = seg.data.len().min(seg.mem_size as usize);
            vm.cpu
                .mem
                .write_bytes(seg.va, &seg.data[..len], perm::NONE)
                .map_err(|e| format!("failed to write segment bytes at 0x{:x}: {e}", seg.va))?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_forward(
    vm: &mut Vm,
    abi_regs: &AbiRegs,
    abi_kind: AbiKind,
    req: &SolveTransformRequest,
    solutions: &[SolvedArg],
    auto_ret_check: Option<AutoRetCheck>,
    expected_sym_ret: Option<u64>,
    libc_stubs: HashMap<u64, LibcStubKind>,
    deadline: Instant,
) -> bool {
    // Map stack.
    if !vm.cpu.mem.map_memory_len(
        abi_kind.stack_base(),
        STACK_SIZE,
        Mapping {
            perm: perm::READ | perm::WRITE | perm::INIT,
            value: 0,
        },
    ) {
        return false;
    }

    // Map return sentinel + breakpoint.
    let sentinel = abi_kind.return_sentinel_va();
    if !vm.cpu.mem.map_memory_len(
        sentinel,
        0x1000,
        Mapping {
            perm: perm::READ | perm::EXEC | perm::INIT,
            value: 0,
        },
    ) {
        return false;
    }
    if vm
        .cpu
        .mem
        .write_bytes(sentinel, abi_kind.sentinel_insn_bytes(), perm::NONE)
        .is_err()
    {
        return false;
    }
    vm.add_breakpoint(sentinel);

    // Hook pure libc stubs if any were encountered during symbolic execution.
    if !libc_stubs.is_empty() {
        let mut stub_list = Vec::new();
        for (va, kind) in libc_stubs {
            let idx = stub_list.len();
            stub_list.push(kind);
            let ev = FWD_EVENT_LIBC_BASE + idx as u64;
            vm.hook_address(va, move |cpu: &mut Cpu, _pc: u64| {
                cpu.exception = Exception::new(ExceptionCode::Environment, ev);
            });
        }
        vm.set_env(ForwardVerifyEnv {
            abi_regs: abi_regs.clone(),
            stubs: stub_list,
        });
    }

    let sol_map: HashMap<u8, &[u8]> = solutions
        .iter()
        .map(|s| (s.arg_idx, s.bytes.as_slice()))
        .collect();

    let max_arg = req
        .inputs
        .iter()
        .map(|i| usize::from(i.arg_idx()))
        .max()
        .map_or(0, |m| m + 1);
    let max_arg = match &req.goal {
        SolveGoal::OutBufEq { arg_idx, .. } => max_arg.max(usize::from(*arg_idx) + 1),
        _ => max_arg,
    };
    let mut arg_vals = vec![0u64; max_arg];
    let mut mapped_bufs: HashMap<u8, (u64, usize)> = HashMap::new();

    for input in &req.inputs {
        match input {
            SolveInputSpec::SymBuf { arg_idx, len } => {
                let Some(&bytes) = sol_map.get(arg_idx) else {
                    return false;
                };
                if bytes.len() != usize::from(*len) {
                    return false;
                }
                let va = abi_kind.input_buf_base() + u64::from(*arg_idx) * INPUT_BUF_STRIDE;
                let map_len = (bytes.len() as u64).div_ceil(0x1000).max(1) * 0x1000;
                if !vm.cpu.mem.map_memory_len(
                    va,
                    map_len,
                    Mapping {
                        perm: perm::READ | perm::WRITE | perm::INIT,
                        value: 0,
                    },
                ) {
                    return false;
                }
                if vm.cpu.mem.write_bytes(va, bytes, perm::NONE).is_err() {
                    return false;
                }
                arg_vals[usize::from(*arg_idx)] = va;
                mapped_bufs.insert(*arg_idx, (va, bytes.len()));
            }
            SolveInputSpec::ConstU64 { arg_idx, val } => {
                arg_vals[usize::from(*arg_idx)] = *val;
            }
            SolveInputSpec::ConstBuf { arg_idx, bytes } => {
                let va = abi_kind.input_buf_base() + u64::from(*arg_idx) * INPUT_BUF_STRIDE;
                let map_len = (bytes.len() as u64).div_ceil(0x1000).max(1) * 0x1000;
                if !vm.cpu.mem.map_memory_len(
                    va,
                    map_len,
                    Mapping {
                        perm: perm::READ | perm::WRITE | perm::INIT,
                        value: 0,
                    },
                ) {
                    return false;
                }
                if !bytes.is_empty() && vm.cpu.mem.write_bytes(va, bytes, perm::NONE).is_err() {
                    return false;
                }
                arg_vals[usize::from(*arg_idx)] = va;
                mapped_bufs.insert(*arg_idx, (va, bytes.len()));
            }
        }
    }

    if let SolveGoal::OutBufEq { arg_idx, bytes } = &req.goal
        && !mapped_bufs.contains_key(arg_idx)
    {
        let va = abi_kind.input_buf_base() + u64::from(*arg_idx) * INPUT_BUF_STRIDE;
        let map_len = (bytes.len() as u64).div_ceil(0x1000).max(1) * 0x1000;
        if !vm.cpu.mem.map_memory_len(
            va,
            map_len,
            Mapping {
                perm: perm::READ | perm::WRITE | perm::INIT,
                value: 0,
            },
        ) {
            return false;
        }
        arg_vals[usize::from(*arg_idx)] = va;
        mapped_bufs.insert(*arg_idx, (va, bytes.len()));
    }

    if abi_regs
        .setup_call(&mut vm.cpu, req.entry_va, &arg_vals)
        .is_err()
    {
        return false;
    }

    let step_limit = u64::from(req.max_steps.clamp(200_000, MAX_SYM_STEPS));
    let mut remaining = step_limit;
    loop {
        if Instant::now() >= deadline {
            return false;
        }
        let chunk = remaining.min(FWD_STEP_CHUNK);
        if chunk == 0 {
            return false;
        }
        match vm.step(chunk) {
            VmExit::Breakpoint => {
                if vm.cpu.read_pc() != sentinel {
                    return false;
                }
                break;
            }
            VmExit::InstructionLimit => {
                remaining -= chunk;
            }
            _ => return false,
        }
    }

    let ret = abi_regs.read_return_value(&mut vm.cpu);
    if let Some(exp_ret) = expected_sym_ret
        && ret != exp_ret
    {
        return false;
    }
    match &req.goal {
        SolveGoal::OutBufEq { arg_idx, bytes } => {
            let Some(&(va, _)) = mapped_bufs.get(arg_idx) else {
                return false;
            };
            let mut actual = vec![0u8; bytes.len()];
            vm.cpu.mem.read_bytes(va, &mut actual, perm::NONE).is_ok() && actual == *bytes
        }
        SolveGoal::RetEq(v) => ret == *v,
        SolveGoal::RetNe(v) => ret != *v,
        SolveGoal::Auto => match auto_ret_check {
            Some(check) => {
                let masked = ret & check.mask;
                if check.expect_nonzero {
                    masked != 0
                } else {
                    masked == 0
                }
            }
            None => ret != 0,
        },
    }
}

// ---------------------------------------------------------------------------
// Arithmetic & Symbolic Crypto Helpers
// ---------------------------------------------------------------------------

fn fold_neon_minmax_u(arena: &mut BvArena, a: SymVal, b: SymVal, is_min: bool) -> SymVal {
    let w = a.width();
    let all1 = bit_mask(w);
    // Collapse boolean mask reductions from `cmeq` / `mvn(cmeq)`:
    // - `min_u(Ite(p, all1, 0), Ite(q, all1, 0))` = `Ite(p & q, all1, 0)`
    // - `max_u(Ite(p, 0, all1), Ite(q, 0, all1))` = `Ite(p & q, 0, all1)`
    // - `max_u(Ite(p, all1, 0), Ite(q, all1, 0))` = `Ite(p | q, all1, 0)`
    // - `min_u(Ite(p, 0, all1), Ite(q, 0, all1))` = `Ite(p | q, 0, all1)`
    if let (Some(aid), Some(bid)) = (a.as_node(), b.as_node())
        && let (
            BvNode::Ite {
                cond: ca,
                t: ta,
                e: ea,
                ..
            },
            BvNode::Ite {
                cond: cb,
                t: tb,
                e: eb,
                ..
            },
        ) = (arena.node(aid), arena.node(bid))
        && let (Some(cta), Some(cea), Some(ctb), Some(ceb)) =
            (ta.as_const(), ea.as_const(), tb.as_const(), eb.as_const())
    {
        let pa = SymVal::Node { id: ca, width: 1 };
        let pb = SymVal::Node { id: cb, width: 1 };
        if cta == all1 && cea == 0 && ctb == all1 && ceb == 0 {
            let comb = if is_min {
                arena.and(pa, pb)
            } else {
                arena.or(pa, pb)
            };
            return arena.ite(comb, SymVal::konst(all1, w), SymVal::konst(0, w));
        }
        if cta == 0 && cea == all1 && ctb == 0 && ceb == all1 {
            let comb = if is_min {
                arena.or(pa, pb)
            } else {
                arena.and(pa, pb)
            };
            return arena.ite(comb, SymVal::konst(0, w), SymVal::konst(all1, w));
        }
    }
    if is_min {
        let lt = arena.ult(b, a);
        arena.ite(lt, b, a)
    } else {
        let gt = arena.ult(a, b);
        arena.ite(gt, b, a)
    }
}

fn modinv_pow2(a: u64, bits: u32) -> u64 {
    // Newton-Raphson multiplicative inverse of odd `a` modulo `2^bits`.
    let mut inv = 1u64;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(inv)));
    }
    if bits >= 64 {
        inv
    } else {
        inv & ((1u64 << bits) - 1)
    }
}

fn rotl_bits(v: u64, s: u32, bits: u32) -> u64 {
    let s = s % bits;
    let mask = if bits == 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let v = v & mask;
    if s == 0 {
        v
    } else {
        ((v << s) | (v >> (bits - s))) & mask
    }
}

fn rotr_bits(v: u64, s: u32, bits: u32) -> u64 {
    let s = s % bits;
    let mask = if bits == 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let v = v & mask;
    if s == 0 {
        v
    } else {
        ((v >> s) | (v << (bits - s))) & mask
    }
}

fn read_le_lane(bytes: &[u8]) -> u64 {
    let mut v = 0u64;
    for (i, &b) in bytes.iter().enumerate() {
        v |= u64::from(b) << (i * 8);
    }
    v
}

fn write_le_lane(dst: &mut [u8], v: u64) {
    for (i, slot) in dst.iter_mut().enumerate() {
        *slot = ((v >> (i * 8)) & 0xff) as u8;
    }
}

fn aes_sbox() -> [u8; 256] {
    let mut tbl = [0u8; 256];
    let zero_key = [0u8; 16];
    for (i, slot) in tbl.iter_mut().enumerate() {
        let mut st = [0u8; 16];
        st[0] = i as u8;
        *slot = crypto_isa::aesenclast(st, zero_key)[0];
    }
    tbl
}

fn aes_inv_sbox() -> [u8; 256] {
    let mut tbl = [0u8; 256];
    let zero_key = [0u8; 16];
    for (i, slot) in tbl.iter_mut().enumerate() {
        let mut st = [0u8; 16];
        st[0] = i as u8;
        *slot = crypto_isa::aesdeclast(st, zero_key)[0];
    }
    tbl
}

fn sym_xtime(arena: &mut BvArena, a: SymVal) -> SymVal {
    let sh = arena.shl(a, SymVal::konst(1, 8));
    let msb = arena.extract(a, 7, 1);
    let poly = arena.ite(msb, SymVal::konst(0x1b, 8), SymVal::konst(0, 8));
    arena.xor(sh, poly)
}

fn sym_gf_mul(arena: &mut BvArena, mut a: SymVal, mut b: u8) -> SymVal {
    let mut acc = SymVal::konst(0, 8);
    for _ in 0..8 {
        if (b & 1) != 0 {
            acc = arena.xor(acc, a);
        }
        a = sym_xtime(arena, a);
        b >>= 1;
    }
    acc
}

fn sym_aes_mix_columns(arena: &mut BvArena, s: [SymVal; 16], inv: bool) -> [SymVal; 16] {
    let mut out = [SymVal::konst(0, 8); 16];
    let coeffs: [[u8; 4]; 4] = if inv {
        [
            [14, 11, 13, 9],
            [9, 14, 11, 13],
            [13, 9, 14, 11],
            [11, 13, 9, 14],
        ]
    } else {
        [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
    };
    for c in 0..4 {
        let base = c * 4;
        for r in 0..4 {
            let mut acc = SymVal::konst(0, 8);
            for k in 0..4 {
                let prod = sym_gf_mul(arena, s[base + k], coeffs[r][k]);
                acc = arena.xor(acc, prod);
            }
            out[base + r] = acc;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Comprehensive Tests (canary-crypto-flag + compiled C generalization suite)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;

    use lyse_proto::id::SliceId;

    use crate::binary::parse_target_slice;
    use crate::compile::{resolve_clang_path, resolve_lld_path};
    use crate::coordinator::default_sleigh_processors_dir;

    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .canonicalize()
            .expect("workspace root")
    }

    fn compile_c_fixture_for(
        triple: &str,
        name: &str,
        c_src: &str,
    ) -> (tempfile_dir::TempDir, ParsedTarget) {
        let dir = tempfile_dir::TempDir::new(name);
        let c_path = dir.path.join(format!("{name}.c"));
        let obj_path = dir.path.join(format!("{name}.o"));
        let bin_path = dir.path.join(format!("{name}.elf"));
        fs::write(&c_path, c_src).expect("write C source");

        // Use the freestanding `clang` + `ld.lld` toolchain so tests run identically inside
        // Nix static-musl check sandboxes (`lyse-guest-bins`), where bare `cc` and libc are absent.
        let status = Command::new(resolve_clang_path(None))
            .env_remove("NIX_CFLAGS_COMPILE")
            .env_remove("NIX_LDFLAGS")
            .args([
                &format!("--target={triple}"),
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-stack-protector",
                "-fno-asynchronous-unwind-tables",
                "-fcf-protection=none",
                "-fno-pic",
                "-c",
            ])
            .arg(&c_path)
            .arg("-o")
            .arg(&obj_path)
            .status()
            .expect("invoke clang");
        assert!(
            status.success(),
            "clang failed for fixture {name} ({triple})"
        );

        let link = Command::new(resolve_lld_path(None))
            .args(["-static", "-e", "main", "--image-base=0x400000"])
            .arg(&obj_path)
            .arg("-o")
            .arg(&bin_path)
            .status()
            .expect("invoke ld.lld");
        assert!(
            link.success(),
            "ld.lld failed for fixture {name} ({triple})"
        );

        let bytes = fs::read(&bin_path).expect("read compiled binary");
        let parsed = parse_target_slice(&bytes, SliceId::Thin).expect("parse compiled binary");
        (dir, parsed)
    }

    fn compile_c_fixture(name: &str, c_src: &str) -> (tempfile_dir::TempDir, ParsedTarget) {
        #[cfg(target_arch = "x86_64")]
        let triple = "x86_64-unknown-linux-gnu";
        #[cfg(not(target_arch = "x86_64"))]
        let triple = "aarch64-unknown-linux-gnu";
        compile_c_fixture_for(triple, name, c_src)
    }

    mod tempfile_dir {
        use std::fs;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};

        static COUNTER: AtomicU64 = AtomicU64::new(0);

        pub struct TempDir {
            pub path: PathBuf,
        }

        impl TempDir {
            pub fn new(prefix: &str) -> Self {
                let id = COUNTER.fetch_add(1, Ordering::Relaxed);
                let pid = std::process::id();
                let path = std::env::temp_dir().join(format!("w-verify-solve-{prefix}-{pid}-{id}"));
                let _ = fs::remove_dir_all(&path);
                fs::create_dir_all(&path).expect("create tempdir");
                Self { path }
            }
        }

        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.path);
            }
        }
    }

    fn find_fn_va(target: &ParsedTarget, name: &str) -> u64 {
        target
            .symbols
            .get(name)
            .copied()
            .or_else(|| target.symbols.get(&format!("_{name}")).copied())
            .unwrap_or_else(|| panic!("missing symbol `{name}` in compiled fixture"))
    }

    fn read_optional_eval_fixture(path: &Path) -> Option<Vec<u8>> {
        match fs::read(path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!(
                    "skipping: {} not built (python3 -I tests/eval/fast_canary/build.py build)",
                    path.display()
                );
                None
            }
            Err(e) => panic!("read {}: {e}", path.display()),
        }
    }

    #[test]
    fn missing_eval_fixture_skips_cleanly() {
        let missing = workspace_root().join("target/eval/fast-canary/__nonexistent_fixture__");
        assert!(read_optional_eval_fixture(&missing).is_none());
    }

    #[test]
    fn canary_crypto_flag_summary_and_invert() {
        let bin_path = workspace_root().join("target/eval/fast-canary/canary-crypto-flag");
        let Some(raw) = read_optional_eval_fixture(&bin_path) else {
            return;
        };
        let target = parse_target_slice(&raw, SliceId::Thin).expect("parse canary-crypto-flag");
        let sleigh_dir = default_sleigh_processors_dir();

        // 1. Summary mode on `0x401000`.
        let summary_req = SolveTransformRequest {
            slice_sha256: target.slice_sha256,
            entry_va: 0x40_1000,
            mode: SolveMode::Summary,
            inputs: vec![SolveInputSpec::SymBuf {
                arg_idx: 0,
                len: 16,
            }],
            goal: SolveGoal::Auto,
            max_steps: 200_000,
            timeout_ms: 5_000,
        };
        assert!(summary_req.validate().is_ok());
        let summary = solve_transform(&target, &sleigh_dir, &summary_req);
        assert!(
            summary.validate().is_ok(),
            "summary failed validate: {summary:?}"
        );
        assert!(summary.answers(&summary_req), "summary failed answers");
        assert_eq!(summary.status, SolveStatus::SummaryOnly);
        assert_eq!(summary.unknown_reason, SolveUnknownReason::None);

        let sub_stages: Vec<_> = summary
            .stages
            .iter()
            .filter(|s| s.kind == StageKind::SubBytes)
            .collect();
        let lin_stages: Vec<_> = summary
            .stages
            .iter()
            .filter(|s| s.kind == StageKind::Gf2Linear)
            .collect();
        let fc_stages: Vec<_> = summary
            .stages
            .iter()
            .filter(|s| s.kind == StageKind::FinalCompare)
            .collect();

        assert_eq!(
            sub_stages.len(),
            4,
            "expected 4 SubBytes rounds: {:#?}",
            summary.stages
        );
        assert_eq!(
            lin_stages.len(),
            4,
            "expected 4 Gf2Linear rounds: {:#?}",
            summary.stages
        );
        assert_eq!(fc_stages.len(), 1, "expected 1 FinalCompare stage");
        for s in &sub_stages {
            assert_eq!(s.table_va, Some(0x40_2020));
            assert_eq!(s.table_len, Some(256));
            assert_eq!(s.table_bijective, Some(true));
            assert!(s.invertible);
        }
        for s in &lin_stages {
            assert_eq!(s.rank, Some(128));
            assert!(s.invertible);
        }
        let expected_target = target.read_va_bytes(0x40_2010, 16).unwrap();
        assert_eq!(
            fc_stages[0].target_bytes, expected_target,
            "fc_stage = {:#?}",
            fc_stages[0]
        );
        assert_eq!(
            fc_stages[0].target_va,
            Some(0x40_2010),
            "fc_stage = {:#?}",
            fc_stages[0]
        );
        assert_eq!(fc_stages[0].target_bytes, expected_target);

        // 2. Invert mode on `0x401000` recovers exact `FLAG{fc_sbox_7a}` in < 500 ms.
        let invert_req = SolveTransformRequest {
            mode: SolveMode::Invert,
            ..summary_req.clone()
        };
        let t0 = Instant::now();
        let inv = solve_transform(&target, &sleigh_dir, &invert_req);
        let elapsed = t0.elapsed();
        assert!(inv.validate().is_ok(), "invert failed validate: {inv:?}");
        assert!(inv.answers(&invert_req), "invert failed answers");
        assert_eq!(inv.status, SolveStatus::Sat);
        assert_eq!(inv.unknown_reason, SolveUnknownReason::None);
        assert!(inv.verified_forward);
        assert_eq!(inv.solutions.len(), 1);
        assert_eq!(inv.solutions[0].arg_idx, 0);
        assert_eq!(inv.solutions[0].bytes.as_slice(), b"FLAG{fc_sbox_7a}");
        assert!(
            elapsed < Duration::from_millis(500),
            "canary-crypto-flag solve took {elapsed:?}, expected < 500ms"
        );

        // 3. Single-round inversion on `0x401100` (`SymBuf(0, 16)`, `ConstU64(1, 3)`, `OutBufEq(0, target)`).
        let round_req = SolveTransformRequest {
            slice_sha256: target.slice_sha256,
            entry_va: 0x40_1100,
            mode: SolveMode::Invert,
            inputs: vec![
                SolveInputSpec::SymBuf {
                    arg_idx: 0,
                    len: 16,
                },
                SolveInputSpec::ConstU64 { arg_idx: 1, val: 3 },
            ],
            goal: SolveGoal::OutBufEq {
                arg_idx: 0,
                bytes: expected_target,
            },
            max_steps: 100_000,
            timeout_ms: 5_000,
        };
        assert!(round_req.validate().is_ok());
        let round_res = solve_transform(&target, &sleigh_dir, &round_req);
        assert!(
            round_res.validate().is_ok(),
            "round_res validate: {round_res:?}"
        );
        assert!(round_res.answers(&round_req), "round_res answers");
        assert_eq!(round_res.status, SolveStatus::Sat);
        assert!(round_res.verified_forward);
        assert_eq!(round_res.solutions.len(), 1);
        assert_eq!(round_res.solutions[0].bytes.len(), 16);
    }

    #[test]
    fn compiled_feistel_8_rounds_noninvertible_f() {
        // 8-round Feistel cipher with a deliberately NON-INVERTIBLE round function F
        // (lossy AND/OR bit-mixing + non-bijective lookup + truncation).
        let c_src = r#"
#include <stdint.h>

static const uint8_t NON_BIJ[256] = {
    0x13,0x13,0x42,0x77,0x99,0x01,0xfe,0x22,0x13,0x88,0xaa,0x55,0x33,0xcc,0x66,0x11,
    0x71,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x0f,0xf0,0x3c,0xc3,0x5a,0xa5,0x69,0x96,
    0x13,0x13,0x42,0x77,0x99,0x01,0xfe,0x22,0x13,0x88,0xaa,0x55,0x33,0xcc,0x66,0x11,
    0x71,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x0f,0xf0,0x3c,0xc3,0x5a,0xa5,0x69,0x96,
    0x24,0x35,0x46,0x57,0x68,0x79,0x8a,0x9b,0xac,0xbd,0xce,0xdf,0xe0,0xf1,0x02,0x13,
    0x24,0x35,0x46,0x57,0x68,0x79,0x8a,0x9b,0xac,0xbd,0xce,0xdf,0xe0,0xf1,0x02,0x13,
    0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,0x90,0xa0,0xb0,0xc0,0xd0,0xe0,0xf0,0x00,
    0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,
    0x13,0x13,0x42,0x77,0x99,0x01,0xfe,0x22,0x13,0x88,0xaa,0x55,0x33,0xcc,0x66,0x11,
    0x71,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x0f,0xf0,0x3c,0xc3,0x5a,0xa5,0x69,0x96,
    0x13,0x13,0x42,0x77,0x99,0x01,0xfe,0x22,0x13,0x88,0xaa,0x55,0x33,0xcc,0x66,0x11,
    0x71,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x0f,0xf0,0x3c,0xc3,0x5a,0xa5,0x69,0x96,
    0x24,0x35,0x46,0x57,0x68,0x79,0x8a,0x9b,0xac,0xbd,0xce,0xdf,0xe0,0xf1,0x02,0x13,
    0x24,0x35,0x46,0x57,0x68,0x79,0x8a,0x9b,0xac,0xbd,0xce,0xdf,0xe0,0xf1,0x02,0x13,
    0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,0x90,0xa0,0xb0,0xc0,0xd0,0xe0,0xf0,0x00,
    0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00
};

__attribute__((noinline, used))
void feistel_round(uint8_t state[16], uint32_t r) {
    uint8_t next[16];
    for (int i = 0; i < 8; i++) {
        next[i] = state[8 + i];
    }
    for (int i = 0; i < 8; i++) {
        uint8_t a = state[8 + i];
        uint8_t b = state[8 + ((i + 3) & 7)];
        uint8_t f = NON_BIJ[(uint8_t)((a & b) + (uint8_t)(r * 29 + i * 7))] ^ (uint8_t)(a | 0x35);
        next[8 + i] = state[i] ^ f;
    }
    for (int i = 0; i < 16; i++) {
        state[i] = next[i];
    }
}

__attribute__((noinline, used))
void feistel_encrypt(uint8_t buf[16]) {
    for (uint32_t r = 0; r < 8; r++) {
        feistel_round(buf, r);
    }
}

int main(void) {
    uint8_t b[16] = {0};
    feistel_encrypt(b);
    return b[0];
}
"#;
        let (_dir, target) = compile_c_fixture("feistel8", c_src);
        let sleigh_dir = default_sleigh_processors_dir();
        let entry_va = find_fn_va(&target, "feistel_encrypt");

        // Compute ground-truth ciphertext of a known 16-byte plaintext via the concrete formula.
        let plaintext: [u8; 16] = *b"FEISTEL_TEST_123";
        let mut ct = plaintext;
        let non_bij: [u8; 256] = {
            let mut t = [0u8; 256];
            let base: [u8; 128] = [
                0x13, 0x13, 0x42, 0x77, 0x99, 0x01, 0xfe, 0x22, 0x13, 0x88, 0xaa, 0x55, 0x33, 0xcc,
                0x66, 0x11, 0x71, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x0f, 0xf0, 0x3c, 0xc3,
                0x5a, 0xa5, 0x69, 0x96, 0x13, 0x13, 0x42, 0x77, 0x99, 0x01, 0xfe, 0x22, 0x13, 0x88,
                0xaa, 0x55, 0x33, 0xcc, 0x66, 0x11, 0x71, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                0x0f, 0xf0, 0x3c, 0xc3, 0x5a, 0xa5, 0x69, 0x96, 0x24, 0x35, 0x46, 0x57, 0x68, 0x79,
                0x8a, 0x9b, 0xac, 0xbd, 0xce, 0xdf, 0xe0, 0xf1, 0x02, 0x13, 0x24, 0x35, 0x46, 0x57,
                0x68, 0x79, 0x8a, 0x9b, 0xac, 0xbd, 0xce, 0xdf, 0xe0, 0xf1, 0x02, 0x13, 0x10, 0x20,
                0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x00,
                0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
                0xff, 0x00,
            ];
            t[..128].copy_from_slice(&base);
            t[128..].copy_from_slice(&base);
            t
        };
        for r in 0..8u32 {
            let mut next = [0u8; 16];
            next[0..8].copy_from_slice(&ct[8..16]);
            for i in 0..8 {
                let a = ct[8 + i];
                let b = ct[8 + ((i + 3) & 7)];
                let idx = (a & b).wrapping_add((r * 29 + (i as u32) * 7) as u8);
                let f = non_bij[usize::from(idx)] ^ (a | 0x35);
                next[8 + i] = ct[i] ^ f;
            }
            ct = next;
        }

        let req = SolveTransformRequest {
            slice_sha256: target.slice_sha256,
            entry_va,
            mode: SolveMode::Invert,
            inputs: vec![SolveInputSpec::SymBuf {
                arg_idx: 0,
                len: 16,
            }],
            goal: SolveGoal::OutBufEq {
                arg_idx: 0,
                bytes: ct.to_vec(),
            },
            max_steps: 200_000,
            timeout_ms: 5_000,
        };
        let res = solve_transform(&target, &sleigh_dir, &req);
        assert!(res.validate().is_ok(), "feistel validate: {res:?}");
        assert!(res.answers(&req), "feistel answers");
        assert_eq!(res.status, SolveStatus::Sat, "feistel status: {res:?}");
        assert!(res.verified_forward);
        assert!(
            res.stages.iter().any(|s| s.kind == StageKind::Feistel),
            "expected Feistel stage in {:#?}",
            res.stages
        );
        assert_eq!(res.solutions[0].bytes.as_slice(), &plaintext);
    }

    #[test]
    fn compiled_early_exit_branch_comparator_with_affine_transform() {
        let c_src = r#"
#include <stdint.h>

static uint8_t rotl8(uint8_t x, int r) {
    return (uint8_t)((x << r) | (x >> (8 - r)));
}

static const uint8_t TARGET[16] = {
    0xd3, 0x31, 0x2e, 0x9b, 0x5c, 0xc3, 0xa8, 0x16,
    0xc4, 0xbc, 0x5f, 0x73, 0x37, 0xd8, 0xfa, 0x1e
};

__attribute__((noinline, used))
int check_secret(const uint8_t *in) {
    uint8_t state[16];
    for (int i = 0; i < 16; i++) {
        uint8_t x = (uint8_t)(in[i] * 37u + (uint8_t)(0x11u + i * 5u));
        x = rotl8(x, 3) ^ (uint8_t)(0xa5u ^ (uint8_t)(i * 13u));
        state[i] = x;
    }
    for (int i = 0; i < 16; i++) {
        if (state[i] != TARGET[i]) {
            return 0;
        }
    }
    return 1;
}

int main(void) {
    uint8_t z[16] = {0};
    return check_secret(z);
}
"#;
        // Compute exact expected plaintext for TARGET above.
        let expected_plain: [u8; 16] = *b"EARLY_EXIT_OK_42";
        let mut target_bytes = [0u8; 16];
        for i in 0..16 {
            let x = expected_plain[i]
                .wrapping_mul(37)
                .wrapping_add(0x11u8.wrapping_add((i as u8).wrapping_mul(5)));
            target_bytes[i] = x.rotate_left(3) ^ (0xa5u8 ^ ((i as u8).wrapping_mul(13)));
        }
        let target_init: String = target_bytes
            .iter()
            .map(|b| format!("0x{b:02x}"))
            .collect::<Vec<_>>()
            .join(", ");
        let c_src = c_src.replace(
            "0xd3, 0x31, 0x2e, 0x9b, 0x5c, 0xc3, 0xa8, 0x16,\n    0xc4, 0xbc, 0x5f, 0x73, 0x37, 0xd8, 0xfa, 0x1e",
            &target_init,
        );

        let (_dir, target) = compile_c_fixture("early_exit_affine", &c_src);
        let sleigh_dir = default_sleigh_processors_dir();
        let entry_va = find_fn_va(&target, "check_secret");

        let req = SolveTransformRequest {
            slice_sha256: target.slice_sha256,
            entry_va,
            mode: SolveMode::Invert,
            inputs: vec![SolveInputSpec::SymBuf {
                arg_idx: 0,
                len: 16,
            }],
            goal: SolveGoal::Auto,
            max_steps: 200_000,
            timeout_ms: 5_000,
        };
        let res = solve_transform(&target, &sleigh_dir, &req);
        assert!(res.validate().is_ok(), "early_exit validate: {res:?}");
        assert!(res.answers(&req), "early_exit answers");
        assert_eq!(res.status, SolveStatus::Sat, "early_exit status: {res:?}");
        assert!(res.verified_forward);
        assert_eq!(res.solutions[0].bytes.as_slice(), &expected_plain);
    }

    #[test]
    fn compiled_nonvectorized_branching_early_exit_comparator() {
        // Force genuine per-byte conditional branches (`if (state[i] != target[i]) return 0;`)
        // via a volatile barrier so the compiler cannot vectorize the loop into SIMD.
        let expected_plain: [u8; 16] = *b"BRANCH_EARLY_EX!";
        let mut target_bytes = [0u8; 16];
        for i in 0..16 {
            let x = expected_plain[i].rotate_left(5)
                ^ (0x3cu8.wrapping_add((i as u8).wrapping_mul(11)));
            target_bytes[i] = x.wrapping_add(0x27u8);
        }
        let target_init: String = target_bytes
            .iter()
            .map(|b| format!("0x{b:02x}"))
            .collect::<Vec<_>>()
            .join(", ");
        let c_src = format!(
            r#"
#include <stdint.h>

static uint8_t rotl8(uint8_t x, int r) {{
    return (uint8_t)((x << r) | (x >> (8 - r)));
}}

static const uint8_t TARGET[16] = {{ {target_init} }};

__attribute__((noinline, used))
int check_branching(const uint8_t *in) {{
    volatile int zero = 0;
    for (int i = 0; i < 16; i++) {{
        uint8_t x = rotl8(in[i], 5) ^ (uint8_t)(0x3cu + (uint8_t)(i * 11u));
        x = (uint8_t)(x + 0x27u);
        if (x != TARGET[i]) {{
            return zero;
        }}
    }}
    return 1;
}}

int main(void) {{
    uint8_t z[16] = {{0}};
    return check_branching(z);
}}
"#
        );

        let (_dir, target) = compile_c_fixture("branching_early_exit", &c_src);
        let sleigh_dir = default_sleigh_processors_dir();
        let entry_va = find_fn_va(&target, "check_branching");

        let req = SolveTransformRequest {
            slice_sha256: target.slice_sha256,
            entry_va,
            mode: SolveMode::Invert,
            inputs: vec![SolveInputSpec::SymBuf {
                arg_idx: 0,
                len: 16,
            }],
            goal: SolveGoal::Auto,
            max_steps: 200_000,
            timeout_ms: 5_000,
        };
        let res = solve_transform(&target, &sleigh_dir, &req);
        assert!(res.validate().is_ok(), "branching validate: {res:?}");
        assert!(res.answers(&req), "branching answers");
        assert_eq!(res.status, SolveStatus::Sat, "branching status: {res:?}");
        assert!(res.verified_forward);
        assert_eq!(res.solutions[0].bytes.as_slice(), &expected_plain);
    }

    #[test]
    fn compiled_arx_2_rounds_solved_via_cdcl_sat() {
        let c_src = r#"
#include <stdint.h>

static uint32_t rotl32(uint32_t x, int r) {
    return (x << r) | (x >> (32 - r));
}

__attribute__((noinline, used))
void arx_round(uint32_t *w, uint32_t k0, uint32_t k1) {
    uint32_t a = w[0];
    uint32_t b = w[1];
    a = rotl32(a + b, 7) ^ k0;
    b = rotl32(b + a, 11) ^ k1;
    w[0] = a;
    w[1] = b;
}

__attribute__((noinline, used))
void arx_2rounds(uint8_t buf[8]) {
    uint32_t w[2];
    w[0] = (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) | ((uint32_t)buf[2] << 16) | ((uint32_t)buf[3] << 24);
    w[1] = (uint32_t)buf[4] | ((uint32_t)buf[5] << 8) | ((uint32_t)buf[6] << 16) | ((uint32_t)buf[7] << 24);
    arx_round(w, 0x13579bdfu, 0x2468ace0u);
    arx_round(w, 0xdeadbeefu, 0xcafebabeu);
    for (int i = 0; i < 4; i++) {
        buf[i] = (uint8_t)(w[0] >> (i * 8));
        buf[4 + i] = (uint8_t)(w[1] >> (i * 8));
    }
}

int main(void) {
    uint8_t b[8] = {0};
    arx_2rounds(b);
    return b[0];
}
"#;
        let (_dir, target) = compile_c_fixture("arx2", c_src);
        let sleigh_dir = default_sleigh_processors_dir();
        let entry_va = find_fn_va(&target, "arx_2rounds");

        let secret = *b"ARX_SAT!";
        let mut a = u32::from_le_bytes([secret[0], secret[1], secret[2], secret[3]]);
        let mut b = u32::from_le_bytes([secret[4], secret[5], secret[6], secret[7]]);
        a = a.wrapping_add(b).rotate_left(7) ^ 0x1357_9bdf;
        b = b.wrapping_add(a).rotate_left(11) ^ 0x2468_ace0;
        a = a.wrapping_add(b).rotate_left(7) ^ 0xdead_beef;
        b = b.wrapping_add(a).rotate_left(11) ^ 0xcafe_babe;
        let mut ct = [0u8; 8];
        ct[0..4].copy_from_slice(&a.to_le_bytes());
        ct[4..8].copy_from_slice(&b.to_le_bytes());

        let req = SolveTransformRequest {
            slice_sha256: target.slice_sha256,
            entry_va,
            mode: SolveMode::Invert,
            inputs: vec![SolveInputSpec::SymBuf { arg_idx: 0, len: 8 }],
            goal: SolveGoal::OutBufEq {
                arg_idx: 0,
                bytes: ct.to_vec(),
            },
            max_steps: 100_000,
            timeout_ms: 10_000,
        };
        let res = solve_transform(&target, &sleigh_dir, &req);
        assert!(res.validate().is_ok(), "arx validate: {res:?}");
        assert!(res.answers(&req), "arx answers");
        assert_eq!(res.status, SolveStatus::Sat, "arx status: {res:?}");
        assert!(res.verified_forward);
        assert!(
            res.stages.iter().any(|s| s.kind == StageKind::Arx),
            "expected Arx stage in {:#?}",
            res.stages
        );
        assert_eq!(res.solutions[0].bytes.as_slice(), &secret);
    }

    #[test]
    fn compiled_noninvertible_compressing_hash_reports_cleanly() {
        let c_src = r#"
#include <stdint.h>

__attribute__((noinline, used))
int check_fnv1a(const uint8_t buf[16]) {
    uint32_t h = 2166136261u;
    for (int i = 0; i < 16; i++) {
        h ^= (uint32_t)buf[i];
        h *= 16777619u;
    }
    return h == 0x12345678u;
}

int main(void) {
    uint8_t b[16] = {0};
    return check_fnv1a(b);
}
"#;
        let (_dir, target) = compile_c_fixture("fnv_hash", c_src);
        let sleigh_dir = default_sleigh_processors_dir();
        let entry_va = find_fn_va(&target, "check_fnv1a");

        // Summary mode reports NonInvertible cleanly.
        let sum_req = SolveTransformRequest {
            slice_sha256: target.slice_sha256,
            entry_va,
            mode: SolveMode::Summary,
            inputs: vec![SolveInputSpec::SymBuf {
                arg_idx: 0,
                len: 16,
            }],
            goal: SolveGoal::Auto,
            max_steps: 100_000,
            timeout_ms: 5_000,
        };
        let sum_res = solve_transform(&target, &sleigh_dir, &sum_req);
        assert!(
            sum_res.validate().is_ok(),
            "hash summary validate: {sum_res:?}"
        );
        assert!(sum_res.answers(&sum_req));
        assert_eq!(sum_res.status, SolveStatus::SummaryOnly);
        assert!(
            sum_res
                .stages
                .iter()
                .any(|s| s.kind == StageKind::NonInvertible && !s.invertible),
            "expected NonInvertible stage in {:#?}",
            sum_res.stages
        );

        // Invert mode returns Unknown(NonInvertibleStage) with zero hangs / false positives.
        let inv_req = SolveTransformRequest {
            mode: SolveMode::Invert,
            ..sum_req
        };
        let inv_res = solve_transform(&target, &sleigh_dir, &inv_req);
        assert!(
            inv_res.validate().is_ok(),
            "hash invert validate: {inv_res:?}"
        );
        assert!(inv_res.answers(&inv_req));
        assert_eq!(inv_res.status, SolveStatus::Unknown);
        assert_eq!(
            inv_res.unknown_reason,
            SolveUnknownReason::NonInvertibleStage
        );
        assert!(!inv_res.verified_forward);
        assert!(inv_res.solutions.is_empty());
    }

    fn make_synthetic_target(
        format_isa: lyse_proto::caps::TargetFormatIsa,
        code_va: u64,
        code: Vec<u8>,
        rodata: Option<(u64, Vec<u8>)>,
        extra_segments: Vec<crate::ipc::MappedSegment>,
        symbols: HashMap<String, u64>,
    ) -> ParsedTarget {
        use crate::ipc::MappedSegment;
        use lyse_proto::id::{Sha256, SliceSha256};

        let code_end = code_va + code.len() as u64;
        let mut target_segments = vec![MappedSegment {
            va: code_va,
            mem_size: (code.len() as u64).max(1),
            data: code.clone(),
            read: true,
            write: false,
            exec: true,
        }];
        let mut data_regions = Vec::new();
        if let Some((rva, rbytes)) = rodata {
            target_segments.push(MappedSegment {
                va: rva,
                mem_size: (rbytes.len() as u64).max(1),
                data: rbytes.clone(),
                read: true,
                write: false,
                exec: false,
            });
            data_regions.push((rva, rbytes));
        }
        target_segments.extend(extra_segments);

        ParsedTarget {
            slice_sha256: SliceSha256(Sha256([0x11; 32])),
            format_isa,
            isa: None,
            arch_abi: None,
            target_segments,
            candidate_data_segments: Vec::new(),
            code_regions: vec![(code_va, code)],
            data_regions,
            closure_code_ranges: vec![(code_va, code_end)],
            code_relocs: Vec::new(),
            seeds: Vec::new(),
            symbols,
        }
    }

    #[test]
    fn s1_non_injective_double_square_never_returns_unsat() {
        // Reviewer's counterexample: two squaring stages `x -> x^2 mod 256` with target 49.
        // `7^2 = 49` has no square root mod 256, whereas `11^2 = 121` and `121^2 = 49 mod 256`!
        let mut sq_lut = [0u8; 256];
        for (i, slot) in sq_lut.iter_mut().enumerate() {
            let x = i as u8;
            *slot = x.wrapping_mul(x);
        }
        let make_sq_stage = || StageModel {
            meta: TransformStage {
                callee_va: 0x1000,
                kind: StageKind::LaneNonlinear,
                in_bits: 8,
                out_bits: 8,
                rank: None,
                invertible: false,
                table_va: None,
                table_len: None,
                table_bijective: None,
                target_va: None,
                target_bytes: Vec::new(),
                rounds: 1,
                detail_code: 0,
            },
            in_state: Vec::new(),
            out_state: Vec::new(),
            repr: StageRepr::LaneNonlinear {
                lanes: vec![(0, sq_lut)],
            },
        };
        let arena = BvArena::new();
        let deadline = Instant::now() + Duration::from_secs(5);

        // 1. Adjacent non-injective `LaneNonlinear` stages solve directly via preimage sets.
        let adj_stages = vec![make_sq_stage(), make_sq_stage()];
        match invert_stages(&arena, &adj_stages, &[49], deadline) {
            InvertOutcome::Solved { input_bytes, .. } => {
                let x = input_bytes[0];
                let y = x.wrapping_mul(x);
                assert_eq!(y.wrapping_mul(y), 49);
            }
            InvertOutcome::Unsat { .. } => {
                panic!("double-square with target 49 must NEVER return Unsat")
            }
            InvertOutcome::Unknown { reason, .. } => {
                assert_eq!(reason, SolveUnknownReason::NonInvertibleStage);
            }
        }

        // 2. Non-adjacent non-injective stages (separated by a ConstXor(0) barrier so stage 2
        // picks `7` and stage 0 has no preimage for `7`) MUST return Unknown(NonInvertibleStage),
        // never Unsat!
        let barrier = StageModel {
            meta: TransformStage {
                callee_va: 0x1010,
                kind: StageKind::ConstXor,
                in_bits: 8,
                out_bits: 8,
                rank: None,
                invertible: true,
                table_va: None,
                table_len: None,
                table_bijective: None,
                target_va: None,
                target_bytes: vec![0],
                rounds: 1,
                detail_code: 0,
            },
            in_state: Vec::new(),
            out_state: Vec::new(),
            repr: StageRepr::ConstXor { key: vec![0] },
        };
        let sep_stages = vec![make_sq_stage(), barrier, make_sq_stage()];
        match invert_stages(&arena, &sep_stages, &[49], deadline) {
            InvertOutcome::Unknown { reason, .. } => {
                assert_eq!(reason, SolveUnknownReason::NonInvertibleStage);
            }
            InvertOutcome::Unsat { .. } => {
                panic!("separated non-injective stages must NEVER return Unsat")
            }
            InvertOutcome::Solved { input_bytes, .. } => {
                let x = input_bytes[0];
                let y = x.wrapping_mul(x);
                assert_eq!(y.wrapping_mul(y), 49);
            }
        }

        // 3. End-to-end compiled C fixture with two `noinline` calls squaring each byte mod 256.
        let c_src = r#"
#include <stdint.h>

__attribute__((noinline, used))
void sq_bytes(uint8_t buf[4]) {
    for (int i = 0; i < 4; i++) {
        buf[i] = (uint8_t)(buf[i] * buf[i]);
    }
}

__attribute__((noinline, used))
void double_sq(uint8_t buf[4]) {
    sq_bytes(buf);
    sq_bytes(buf);
}

int main(void) {
    uint8_t b[4] = {11, 11, 11, 11};
    double_sq(b);
    return b[0];
}
"#;
        let (_dir, target) = compile_c_fixture("double_square", c_src);
        let sleigh_dir = default_sleigh_processors_dir();
        let entry_va = find_fn_va(&target, "double_sq");
        let req = SolveTransformRequest {
            slice_sha256: target.slice_sha256,
            entry_va,
            mode: SolveMode::Invert,
            inputs: vec![SolveInputSpec::SymBuf { arg_idx: 0, len: 4 }],
            goal: SolveGoal::OutBufEq {
                arg_idx: 0,
                bytes: vec![49; 4],
            },
            max_steps: 100_000,
            timeout_ms: 5_000,
        };
        let res = solve_transform(&target, &sleigh_dir, &req);
        assert!(res.validate().is_ok(), "double_sq validate: {res:?}");
        assert!(res.answers(&req), "double_sq answers");
        assert_ne!(
            res.status,
            SolveStatus::Unsat,
            "double_sq with target 49 must NEVER return Unsat: {res:?}"
        );
        if res.status == SolveStatus::Sat {
            assert!(res.verified_forward);
            for &x in &res.solutions[0].bytes {
                let y = x.wrapping_mul(x);
                assert_eq!(y.wrapping_mul(y), 49);
            }
        }
    }

    #[test]
    fn s2_memcmp_sete_wrapper_rejects_wrong_candidate_and_oversize_len() {
        use crate::ipc::MappedSegment;
        use lyse_proto::caps::TargetFormatIsa;

        let build_wrapper = |cmp_len: u32, target_bytes: Vec<u8>| {
            let code_va = 0x40_1000u64;
            let stub_va = 0x40_1100u64;
            let rodata_va = 0x40_2000u64;
            let mut code = Vec::new();
            // mov esi, 0x402000
            code.push(0xbe);
            code.extend_from_slice(&(rodata_va as u32).to_le_bytes());
            // mov edx, cmp_len
            code.push(0xba);
            code.extend_from_slice(&cmp_len.to_le_bytes());
            // call 0x401100
            let next_rip = code_va + code.len() as u64 + 5;
            let rel = (stub_va as i64 - next_rip as i64) as i32;
            code.push(0xe8);
            code.extend_from_slice(&rel.to_le_bytes());
            // test eax, eax; sete al; ret
            code.extend_from_slice(&[0x85, 0xc0, 0x0f, 0x94, 0xc0, 0xc3]);

            let stub_seg = MappedSegment {
                va: stub_va,
                mem_size: 16,
                data: vec![0xc3],
                read: true,
                write: false,
                exec: true,
            };
            let mut symbols = HashMap::new();
            symbols.insert("memcmp".to_string(), stub_va);
            make_synthetic_target(
                TargetFormatIsa::ElfX86_64,
                code_va,
                code,
                Some((rodata_va, target_bytes)),
                vec![stub_seg],
                symbols,
            )
        };

        let sleigh_dir = default_sleigh_processors_dir();

        // 1. 4-byte memcmp + `sete al` wrapper: wrong candidate with `0x01 < 0x10` must NOT pass
        //    `verify_forward`, while the true candidate `[0x10, 0x20, 0x30, 0x40]` passes and solves.
        let target = build_wrapper(4, vec![0x10, 0x20, 0x30, 0x40]);
        let req = SolveTransformRequest {
            slice_sha256: target.slice_sha256,
            entry_va: 0x40_1000,
            mode: SolveMode::Invert,
            inputs: vec![SolveInputSpec::SymBuf { arg_idx: 0, len: 4 }],
            goal: SolveGoal::Auto,
            max_steps: 50_000,
            timeout_ms: 5_000,
        };

        let abi_kind = target.abi_kind().unwrap();
        let mut vm = acquire_lifter_vm(&target, &sleigh_dir, abi_kind).unwrap();
        let abi_regs = AbiRegs::resolve(&vm.cpu, abi_kind).unwrap();
        let stubs = discover_libc_stubs(&target);
        let wrong_sol = vec![SolvedArg {
            arg_idx: 0,
            bytes: vec![0x01, 0x20, 0x30, 0x40],
        }];
        let deadline = Instant::now() + Duration::from_secs(5);
        assert!(
            !verify_forward(
                &mut vm,
                &abi_regs,
                abi_kind,
                &req,
                &wrong_sol,
                Some(AutoRetCheck {
                    expect_nonzero: true,
                    mask: 0xff,
                }),
                None,
                stubs.clone(),
                deadline,
            ),
            "wrong candidate with x < y must NOT pass verify_forward on `call memcmp; test eax,eax; sete al; ret`"
        );
        assert!(
            !verify_forward(
                &mut vm,
                &abi_regs,
                abi_kind,
                &req,
                &wrong_sol,
                Some(AutoRetCheck {
                    expect_nonzero: true,
                    mask: u64::MAX,
                }),
                Some(1),
                stubs.clone(),
                deadline,
            ),
            "wrong candidate with x < y must NOT pass verify_forward when expected_sym_ret is Some(1)"
        );

        let res = solve_transform(&target, &sleigh_dir, &req);
        assert_eq!(res.status, SolveStatus::Sat, "memcmp solve: {res:?}");
        assert!(res.verified_forward);
        assert_eq!(res.solutions[0].bytes, vec![0x10, 0x20, 0x30, 0x40]);
        assert!(
            res.stages.len() == 1
                && res.stages[0].kind == StageKind::FinalCompare
                && res.stages[0].target_bytes == vec![0x10, 0x20, 0x30, 0x40],
            "memcmp == 0 must stay on the O(n) FinalCompare fast path: {:?}",
            res.stages
        );

        // 2. Oversize `n = 513 > MAX_SOLVE_BUF_BYTES`: rejected cleanly in both symbolic and
        //    concrete forward verification (never silently truncated to 512).
        let big_target = build_wrapper(513, vec![0x55; 513]);
        let big_req = SolveTransformRequest {
            slice_sha256: big_target.slice_sha256,
            entry_va: 0x40_1000,
            mode: SolveMode::Invert,
            inputs: vec![SolveInputSpec::SymBuf {
                arg_idx: 0,
                len: 512,
            }],
            goal: SolveGoal::Auto,
            max_steps: 50_000,
            timeout_ms: 5_000,
        };
        let big_res = solve_transform(&big_target, &sleigh_dir, &big_req);
        assert_eq!(big_res.status, SolveStatus::Unknown);
        assert_eq!(big_res.unknown_reason, SolveUnknownReason::UnstubbedCall);

        let mut vm2 = acquire_lifter_vm(&big_target, &sleigh_dir, abi_kind).unwrap();
        let abi_regs2 = AbiRegs::resolve(&vm2.cpu, abi_kind).unwrap();
        let stubs2 = discover_libc_stubs(&big_target);
        let cand512 = vec![SolvedArg {
            arg_idx: 0,
            bytes: vec![0x55; 512],
        }];
        assert!(
            !verify_forward(
                &mut vm2,
                &abi_regs2,
                abi_kind,
                &big_req,
                &cand512,
                Some(AutoRetCheck {
                    expect_nonzero: true,
                    mask: 0xff,
                }),
                None,
                stubs2,
                Instant::now() + Duration::from_secs(5),
            ),
            "verify_forward must reject memcmp with n > 512 cleanly"
        );
    }

    #[test]
    fn s3_aarch64_neon_aesmc_and_aesimc_distinct_rd_rn() {
        use lyse_proto::caps::TargetFormatIsa;

        let sleigh_dir = default_sleigh_processors_dir();
        let plain: [u8; 16] = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let poison: [u8; 16] = [0xaa; 16];

        // Test both `aesmc v0.16b, v1.16b` and `aesimc v0.16b, v1.16b` with Rd=0 != Rn=1
        // and `v0` pre-poisoned with `[0xaa; 16]` so reading `args[0]` instead of `args[1]`
        // produces the wrong result.
        let cases: [(u32, [u8; 16]); 2] = [
            (0x4e28_6820, crypto_isa::arm_aesmc(plain)), // aesmc  v0.16b, v1.16b
            (0x4e28_7820, crypto_isa::arm_aesimc(plain)), // aesimc v0.16b, v1.16b
        ];
        for (aes_insn, expected_out) in cases {
            let insns: [u32; 5] = [
                0x3dc0_0020, // ldr q0, [x1]  (poison v0)
                0x3dc0_0001, // ldr q1, [x0]  (load symbolic input into v1)
                aes_insn,    // aes{i}mc v0.16b, v1.16b
                0x3d80_0000, // str q0, [x0]
                0xd65f_03c0, // ret
            ];
            let mut code = Vec::with_capacity(insns.len() * 4);
            for w in insns {
                code.extend_from_slice(&w.to_le_bytes());
            }
            let target = make_synthetic_target(
                TargetFormatIsa::ElfAarch64,
                0x40_1000,
                code,
                None,
                Vec::new(),
                HashMap::new(),
            );
            let req = SolveTransformRequest {
                slice_sha256: target.slice_sha256,
                entry_va: 0x40_1000,
                mode: SolveMode::Invert,
                inputs: vec![
                    SolveInputSpec::SymBuf {
                        arg_idx: 0,
                        len: 16,
                    },
                    SolveInputSpec::ConstBuf {
                        arg_idx: 1,
                        bytes: poison.to_vec(),
                    },
                ],
                goal: SolveGoal::OutBufEq {
                    arg_idx: 0,
                    bytes: expected_out.to_vec(),
                },
                max_steps: 50_000,
                timeout_ms: 5_000,
            };
            let res = solve_transform(&target, &sleigh_dir, &req);
            assert_eq!(
                res.status,
                SolveStatus::Sat,
                "aes_insn={aes_insn:#x}: {res:?}"
            );
            assert!(res.verified_forward);
            assert_eq!(res.solutions[0].bytes.as_slice(), &plain);
        }
    }

    #[test]
    fn s4_aarch64_symbolic_crc32cb_and_crc32ch() {
        use lyse_proto::caps::TargetFormatIsa;

        let sleigh_dir = default_sleigh_processors_dir();
        // Use non-zero upper bytes `0xde, 0xad` in the 32-bit loaded word so any bug that
        // reads `args[1].size() == 4` instead of 1 (`crc32cb`) or 2 (`crc32ch`) is caught.
        let sample_word: [u8; 4] = [0x42, 0x99, 0xde, 0xad];
        let seed: u32 = 0xffff_ffff;

        let expected_cb = crypto_isa::arm_crc32cb(seed, sample_word[0]);
        let expected_ch =
            crypto_isa::arm_crc32ch(seed, u16::from_le_bytes([sample_word[0], sample_word[1]]));
        // Sanity: Castagnoli differs from IEEE on these inputs.
        assert_ne!(expected_cb, crypto_isa::arm_crc32b(seed, sample_word[0]));
        assert_ne!(
            expected_ch,
            crypto_isa::arm_crc32h(seed, u16::from_le_bytes([sample_word[0], sample_word[1]]))
        );

        let cases: [(u32, u32); 2] = [
            (0x1ac2_5021, expected_cb), // crc32cb w1, w1, w2
            (0x1ac2_5421, expected_ch), // crc32ch w1, w1, w2
        ];
        for (crc_insn, expected_crc) in cases {
            let insns: [u32; 4] = [
                0xb940_0002, // ldr w2, [x0]
                crc_insn,    // crc32c{b,h} w1, w1, w2
                0xb900_0001, // str w1, [x0]
                0xd65f_03c0, // ret
            ];
            let mut code = Vec::with_capacity(insns.len() * 4);
            for w in insns {
                code.extend_from_slice(&w.to_le_bytes());
            }
            let target = make_synthetic_target(
                TargetFormatIsa::ElfAarch64,
                0x40_1000,
                code,
                None,
                Vec::new(),
                HashMap::new(),
            );
            let req = SolveTransformRequest {
                slice_sha256: target.slice_sha256,
                entry_va: 0x40_1000,
                mode: SolveMode::Summary,
                inputs: vec![
                    SolveInputSpec::SymBuf { arg_idx: 0, len: 4 },
                    SolveInputSpec::ConstU64 {
                        arg_idx: 1,
                        val: u64::from(seed),
                    },
                ],
                goal: SolveGoal::OutBufEq {
                    arg_idx: 0,
                    bytes: expected_crc.to_le_bytes().to_vec(),
                },
                max_steps: 50_000,
                timeout_ms: 5_000,
            };

            let abi_kind = target.abi_kind().unwrap();
            let mut vm = acquire_lifter_vm(&target, &sleigh_dir, abi_kind).unwrap();
            let abi_regs = AbiRegs::resolve(&vm.cpu, abi_kind).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut sym_vm = SymVm::new(
                &target,
                &mut vm,
                abi_kind,
                abi_regs.clone(),
                &req,
                50_000,
                deadline,
            );
            let exec_out = sym_vm.run().expect("symbolic crc32c run");
            let out_bytes = &exec_out.final_buf_bytes[&0];
            let mut memo = HashMap::new();
            let overrides = HashMap::new();
            let sym_crc = u32::from_le_bytes([
                sym_vm
                    .arena
                    .eval_concrete(out_bytes[0], &sample_word, &overrides, &mut memo)
                    .unwrap() as u8,
                sym_vm
                    .arena
                    .eval_concrete(out_bytes[1], &sample_word, &overrides, &mut memo)
                    .unwrap() as u8,
                sym_vm
                    .arena
                    .eval_concrete(out_bytes[2], &sample_word, &overrides, &mut memo)
                    .unwrap() as u8,
                sym_vm
                    .arena
                    .eval_concrete(out_bytes[3], &sample_word, &overrides, &mut memo)
                    .unwrap() as u8,
            ]);
            drop(sym_vm);
            assert_eq!(
                sym_crc, expected_crc,
                "symbolic crc mismatch for {crc_insn:#x}"
            );

            // Concrete forward verification agrees with symbolic output.
            let sol = vec![SolvedArg {
                arg_idx: 0,
                bytes: sample_word.to_vec(),
            }];
            assert!(verify_forward(
                &mut vm,
                &abi_regs,
                abi_kind,
                &req,
                &sol,
                None,
                None,
                HashMap::new(),
                deadline,
            ));
        }
    }

    #[test]
    fn s5_aarch64_symbolic_pmull_8b_lanes() {
        use lyse_proto::caps::TargetFormatIsa;

        let sleigh_dir = default_sleigh_processors_dir();
        let insns: [u32; 5] = [
            0xfd40_0001, // ldr d1, [x0]
            0xfd40_0022, // ldr d2, [x1]
            0x0e22_e020, // pmull v0.8h, v1.8b, v2.8b  (esize = 1)
            0x3d80_0040, // str q0, [x2]
            0xd65f_03c0, // ret
        ];
        let mut code = Vec::with_capacity(insns.len() * 4);
        for w in insns {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let target = make_synthetic_target(
            TargetFormatIsa::ElfAarch64,
            0x40_1000,
            code,
            None,
            Vec::new(),
            HashMap::new(),
        );

        let secret: u64 = 0x0123_4567_89ab_cdef;
        let key: u64 = 0x1357_9bdf_2468_ace1;
        let expected_8b = crypto_isa::arm_pmull_8b(secret, key);
        assert_ne!(expected_8b, crypto_isa::arm_pmull(secret, key));

        // 1. Symbolic input with constant key: verify symbolic output matches `arm_pmull_8b` and
        //    `verify_forward` agrees.
        let req = SolveTransformRequest {
            slice_sha256: target.slice_sha256,
            entry_va: 0x40_1000,
            mode: SolveMode::Summary,
            inputs: vec![
                SolveInputSpec::SymBuf { arg_idx: 0, len: 8 },
                SolveInputSpec::ConstBuf {
                    arg_idx: 1,
                    bytes: key.to_le_bytes().to_vec(),
                },
            ],
            goal: SolveGoal::OutBufEq {
                arg_idx: 2,
                bytes: expected_8b.to_le_bytes().to_vec(),
            },
            max_steps: 50_000,
            timeout_ms: 5_000,
        };
        let abi_kind = target.abi_kind().unwrap();
        let mut vm = acquire_lifter_vm(&target, &sleigh_dir, abi_kind).unwrap();
        let abi_regs = AbiRegs::resolve(&vm.cpu, abi_kind).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut sym_vm = SymVm::new(
            &target,
            &mut vm,
            abi_kind,
            abi_regs.clone(),
            &req,
            50_000,
            deadline,
        );
        let exec_out = sym_vm.run().expect("symbolic pmull 8b run");
        let out_bytes = &exec_out.final_buf_bytes[&2];
        let mut memo = HashMap::new();
        let overrides = HashMap::new();
        let mut sym_out = [0u8; 16];
        for (i, slot) in sym_out.iter_mut().enumerate() {
            *slot = sym_vm
                .arena
                .eval_concrete(out_bytes[i], &secret.to_le_bytes(), &overrides, &mut memo)
                .unwrap() as u8;
        }
        drop(sym_vm);
        assert_eq!(u128::from_le_bytes(sym_out), expected_8b);

        let sol = vec![SolvedArg {
            arg_idx: 0,
            bytes: secret.to_le_bytes().to_vec(),
        }];
        assert!(verify_forward(
            &mut vm,
            &abi_regs,
            abi_kind,
            &req,
            &sol,
            None,
            None,
            HashMap::new(),
            deadline,
        ));
    }

    #[test]
    fn s7_deep_expr_recursion_guard_fails_closed() {
        let mut arena = BvArena::new();
        let x0 = arena.sym_byte(0);
        let mut cur = x0;
        // Build a non-simplifying chain deeper than `MAX_EXPR_DEPTH` using `Add(cur, x0)` / `Xor`
        // alternating with `Rotl(cur, 1)` so algebraic folding cannot collapse it.
        for i in 0..(MAX_EXPR_DEPTH + 64) {
            if i % 2 == 0 {
                cur = arena.rotl(cur, SymVal::konst(1, 8));
            } else {
                cur = arena.add(cur, x0);
            }
        }
        let mut memo_c = HashMap::new();
        assert_eq!(
            arena.eval_concrete(cur, &[1], &HashMap::new(), &mut memo_c),
            None
        );

        let mut in_map = HashMap::new();
        in_map.insert(x0.as_node().unwrap(), 0usize);
        let mut visited = HashSet::new();
        let mut deps = BTreeSet::new();
        assert_eq!(
            collect_input_deps(&arena, cur, &in_map, &mut visited, &mut deps),
            None
        );

        let mut gf2_memo = HashMap::new();
        assert!(eval_gf2_symval(&arena, cur, &in_map, 1, &mut gf2_memo).is_none());

        let mut bb = BitBlaster::new();
        let mut cut_lits = HashMap::new();
        cut_lits.insert(x0.as_node().unwrap(), bb.fresh_bv(8));
        let mut blast_memo = HashMap::new();
        assert!(matches!(
            blast_symval(&arena, cur, &mut bb, &cut_lits, &mut blast_memo),
            Err(SatStageErr::TooComplex)
        ));
    }

    #[test]
    fn s8_decompose_ult_ite_respects_minmax_operand_order() {
        let mut arena = BvArena::new();
        let a = arena.sym_byte(0);
        let b = arena.sym_byte(1);
        let lt_ab = arena.ult(a, b);
        let min_ab = arena.ite(lt_ab, a, b); // min_u(a, b) = Ite(Ult(a, b), a, b)
        let max_ab = arena.ite(lt_ab, b, a); // max_u(a, b) = Ite(Ult(a, b), b, a)

        // `min_u(a, b) != 0` decomposes into `a != 0 && b != 0`, whereas `max_u(a, b) != 0` must NOT!
        let mut work = Vec::new();
        assert!(decompose_nonzero(&mut arena, min_ab, 8, &mut work));
        assert_eq!(work.len(), 2);

        work.clear();
        assert!(!decompose_nonzero(&mut arena, max_ab, 8, &mut work));
        assert!(work.is_empty());

        // `max_u(a, b) == 0` decomposes into `a == 0 && b == 0`, whereas `min_u(a, b) == 0` must NOT!
        let mut eqs = Vec::new();
        work.clear();
        assert!(decompose_eq_const(
            &mut arena, max_ab, 0, &mut work, &mut eqs
        ));
        assert_eq!(work.len(), 2);

        work.clear();
        eqs.clear();
        // `min_u(a, b) == 0` falls through to direct 8-bit eq `(min_ab, 0)`, NOT splitting into `a == 0 && b == 0`.
        assert!(decompose_eq_const(
            &mut arena, min_ab, 0, &mut work, &mut eqs
        ));
        assert!(work.is_empty());
        assert_eq!(eqs, vec![(min_ab, 0)]);

        // `min_u(a, b) == 0xff` decomposes into `a == 0xff && b == 0xff`, whereas `max_u(a, b) == 0xff` must NOT!
        work.clear();
        eqs.clear();
        assert!(decompose_eq_const(
            &mut arena, min_ab, 0xff, &mut work, &mut eqs
        ));
        assert_eq!(work.len(), 2);

        work.clear();
        eqs.clear();
        assert!(decompose_eq_const(
            &mut arena, max_ab, 0xff, &mut work, &mut eqs
        ));
        assert!(work.is_empty());
        assert_eq!(eqs, vec![(max_ab, 0xff)]);
    }

    #[test]
    fn s9_outbuf_eq_pruned_early_branch_never_returns_unsat() {
        use lyse_proto::caps::TargetFormatIsa;

        // x86-64:
        //   cmp byte ptr [rdi], 0x42
        //   jne .loop_arm
        //   mov byte ptr [rdi], 0x99
        //   xor eax, eax
        //   ret
        // .loop_arm:
        //   mov ecx, 32
        // .L:
        //   dec ecx
        //   jnz .L
        //   mov byte ptr [rdi], 0x11
        //   mov eax, 1
        //   ret
        let code: Vec<u8> = vec![
            0x80, 0x3f, 0x42, // cmp byte ptr [rdi], 0x42
            0x75, 0x06, // jne +6
            0xc6, 0x07, 0x99, // mov byte ptr [rdi], 0x99
            0x31, 0xc0, // xor eax, eax
            0xc3, // ret
            0xb9, 0x20, 0x00, 0x00, 0x00, // mov ecx, 32
            0xff, 0xc9, // dec ecx
            0x75, 0xfc, // jnz -4
            0xc6, 0x07, 0x11, // mov byte ptr [rdi], 0x11
            0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
            0xc3, // ret
        ];
        let target = make_synthetic_target(
            TargetFormatIsa::ElfX86_64,
            0x40_1000,
            code,
            None,
            Vec::new(),
            HashMap::new(),
        );
        let sleigh_dir = default_sleigh_processors_dir();
        let req = SolveTransformRequest {
            slice_sha256: target.slice_sha256,
            entry_va: 0x40_1000,
            mode: SolveMode::Invert,
            inputs: vec![SolveInputSpec::SymBuf { arg_idx: 0, len: 1 }],
            goal: SolveGoal::OutBufEq {
                arg_idx: 0,
                bytes: vec![0x99],
            },
            max_steps: 50_000,
            timeout_ms: 5_000,
        };
        let res = solve_transform(&target, &sleigh_dir, &req);
        assert!(res.validate().is_ok(), "s9 validate: {res:?}");
        assert!(res.answers(&req), "s9 answers");
        assert_ne!(
            res.status,
            SolveStatus::Unsat,
            "OutBufEq with pruned early-returning branch must NEVER return Unsat: {res:?}"
        );
        assert_eq!(res.status, SolveStatus::Unknown);
        assert_eq!(res.unknown_reason, SolveUnknownReason::SymbolicBranch);
    }

    #[test]
    fn s14_memcmp_signed_negative_result_and_fast_path() {
        use crate::ipc::MappedSegment;
        use lyse_proto::caps::TargetFormatIsa;

        let build_memcmp_target = |tail: &[u8], key: Vec<u8>| {
            let code_va = 0x40_1000u64;
            let stub_va = 0x40_1100u64;
            let rodata_va = 0x40_2000u64;
            let mut code = Vec::new();
            // mov esi, 0x402000
            code.push(0xbe);
            code.extend_from_slice(&(rodata_va as u32).to_le_bytes());
            // mov edx, key.len()
            code.push(0xba);
            code.extend_from_slice(&(key.len() as u32).to_le_bytes());
            // call 0x401100
            let next_rip = code_va + code.len() as u64 + 5;
            let rel = (stub_va as i64 - next_rip as i64) as i32;
            code.push(0xe8);
            code.extend_from_slice(&rel.to_le_bytes());
            code.extend_from_slice(tail);

            let stub_seg = MappedSegment {
                va: stub_va,
                mem_size: 16,
                data: vec![0xc3],
                read: true,
                write: false,
                exec: true,
            };
            let mut symbols = HashMap::new();
            symbols.insert("memcmp".to_string(), stub_va);
            make_synthetic_target(
                TargetFormatIsa::ElfX86_64,
                code_va,
                code,
                Some((rodata_va, key)),
                vec![stub_seg],
                symbols,
            )
        };

        let sleigh_dir = default_sleigh_processors_dir();
        let key = vec![0x10u8, 0x20, 0x30, 0x40];

        // 1. Reviewer repro: `call memcmp(x, key, 4); shr eax, 31; ret`
        //    Tests `memcmp(x, key, 4) < 0` for both `RetEq(1)` and `RetNe(0)`.
        let neg_target = build_memcmp_target(&[0xc1, 0xe8, 0x1f, 0xc3], key.clone());
        for goal in [SolveGoal::RetEq(1), SolveGoal::RetNe(0)] {
            let req = SolveTransformRequest {
                slice_sha256: neg_target.slice_sha256,
                entry_va: 0x40_1000,
                mode: SolveMode::Invert,
                inputs: vec![SolveInputSpec::SymBuf { arg_idx: 0, len: 4 }],
                goal: goal.clone(),
                max_steps: 50_000,
                timeout_ms: 5_000,
            };
            let res = solve_transform(&neg_target, &sleigh_dir, &req);
            assert!(res.validate().is_ok(), "s14 validate ({goal:?}): {res:?}");
            assert!(res.answers(&req), "s14 answers ({goal:?})");
            assert_eq!(
                res.status,
                SolveStatus::Sat,
                "memcmp < 0 ({goal:?}) must return Sat: {res:?}"
            );
            assert!(res.verified_forward);
            assert!(
                res.solutions[0].bytes < key,
                "solved input {:?} must be lexicographically < key {:?}",
                res.solutions[0].bytes,
                key
            );
        }

        // 2. `memcmp(x, key, 4) == 0` via `test eax, eax; sete al; ret` AND direct `call memcmp; ret`
        //    must stay on the O(n) `FinalCompare` fast path without falling through to SAT.
        for tail in [&[0x85u8, 0xc0, 0x0f, 0x94, 0xc0, 0xc3][..], &[0xc3][..]] {
            let eq_target = build_memcmp_target(tail, key.clone());
            let req = SolveTransformRequest {
                slice_sha256: eq_target.slice_sha256,
                entry_va: 0x40_1000,
                mode: SolveMode::Invert,
                inputs: vec![SolveInputSpec::SymBuf { arg_idx: 0, len: 4 }],
                goal: SolveGoal::Auto,
                max_steps: 50_000,
                timeout_ms: 5_000,
            };
            let res = solve_transform(&eq_target, &sleigh_dir, &req);
            assert!(res.validate().is_ok(), "s14 eq validate: {res:?}");
            assert!(res.answers(&req), "s14 eq answers");
            assert_eq!(res.status, SolveStatus::Sat, "s14 eq solve: {res:?}");
            assert!(res.verified_forward);
            assert_eq!(res.solutions[0].bytes, key);
            assert!(
                res.stages.len() == 1
                    && res.stages[0].kind == StageKind::FinalCompare
                    && res.stages[0].target_bytes == key,
                "memcmp == 0 must hit FinalCompare fast path: {:?}",
                res.stages
            );
        }
    }

    #[test]
    fn s15_deep_stage_dag_walkers_fail_closed_without_stack_overflow() {
        let mut arena = BvArena::new();
        let x0 = arena.sym_byte(0);
        let x1 = arena.sym_byte(1);

        // 1. Deep alternating Add/Rotl chain exceeding `MAX_EXPR_DEPTH`.
        let mut deep_chain = x0;
        for i in 0..(MAX_EXPR_DEPTH + 64) {
            if i % 2 == 0 {
                deep_chain = arena.rotl(deep_chain, SymVal::konst(1, 8));
            } else {
                deep_chain = arena.add(deep_chain, x0);
            }
        }
        let deep_id = deep_chain.as_node().unwrap();
        let empty_cut = HashSet::new();

        let mut table_memo = HashMap::new();
        assert_eq!(
            node_contains_table_above(&arena, deep_id, &empty_cut, &mut table_memo),
            None
        );

        let mut visited = HashSet::new();
        let mut has_table = HashMap::new();
        let mut frontier = Vec::new();
        let mut frontier_set = HashSet::new();
        assert!(!collect_bottom_table_frontier(
            &arena,
            deep_id,
            &empty_cut,
            &mut visited,
            &mut has_table,
            &mut frontier,
            &mut frontier_set,
        ));

        let mut allowed = HashSet::new();
        allowed.insert(x0.as_node().unwrap());
        let mut comp_memo = HashMap::new();
        assert!(!is_computable_from(
            &arena,
            deep_chain,
            &allowed,
            &mut comp_memo
        ));

        // 2. Deep XOR chain and deep Add/Sub chain exceeding `MAX_EXPR_DEPTH`.
        let mut deep_xor = x0;
        let mut deep_add = x0;
        for i in 0..(MAX_EXPR_DEPTH + 64) {
            let term = arena.rotl(x1, SymVal::konst(((i % 7) + 1) as u128, 8));
            deep_xor = arena.xor(deep_xor, term);
            deep_add = if i % 2 == 0 {
                arena.add(deep_add, term)
            } else {
                arena.sub(deep_add, term)
            };
        }
        let mut xor_terms = Vec::new();
        flatten_xor_terms(&arena, deep_xor, &empty_cut, &mut xor_terms);
        assert!(!xor_terms.is_empty());
        assert!(xor_terms.len() <= MAX_EXPR_DEPTH + 1);

        let mut add_terms = Vec::new();
        flatten_add_terms(&arena, deep_add, true, &empty_cut, &mut add_terms);
        assert!(!add_terms.is_empty());
        assert!(add_terms.len() <= MAX_EXPR_DEPTH + 1);
    }

    #[test]
    fn s16_auto_goal_pruned_early_branch_never_returns_unsat() {
        use lyse_proto::caps::TargetFormatIsa;

        // Case 1: ExtractedGoal::Unsat after pruning an early-returning branch under `Auto`.
        //   cmp byte ptr [rdi], 0x42
        //   je .loop1
        //   mov eax, 1        ; early return pruned under Auto (pushes [rdi] == 0x42)
        //   ret
        // .loop1:
        //   mov ecx, 32
        // .L1:
        //   dec ecx
        //   jnz .L1
        //   cmp byte ptr [rdi], 0x43
        //   je .loop2
        //   xor eax, eax      ; early return pruned under Auto (pushes [rdi] == 0x43)
        //   ret
        // .loop2:
        //   mov ecx, 32
        // .L2:
        //   dec ecx
        //   jnz .L2
        //   mov eax, 1
        //   ret
        let code_extracted_unsat: Vec<u8> = vec![
            0x80, 0x3f, 0x42, // cmp byte ptr [rdi], 0x42
            0x74, 0x06, // je +6
            0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
            0xc3, // ret
            0xb9, 0x20, 0x00, 0x00, 0x00, // mov ecx, 32
            0xff, 0xc9, // dec ecx
            0x75, 0xfc, // jnz -4
            0x80, 0x3f, 0x43, // cmp byte ptr [rdi], 0x43
            0x74, 0x03, // je +3
            0x31, 0xc0, // xor eax, eax
            0xc3, // ret
            0xb9, 0x20, 0x00, 0x00, 0x00, // mov ecx, 32
            0xff, 0xc9, // dec ecx
            0x75, 0xfc, // jnz -4
            0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
            0xc3, // ret
        ];

        // Case 2: InvertOutcome::Unsat after pruning an early-returning branch under `Auto`
        //   (path constraints `[rdi] != 0x42` and `[rdi] == 0x42` solved via SAT -> Unsat).
        let code_invert_unsat: Vec<u8> = vec![
            0x80, 0x3f, 0x42, // cmp byte ptr [rdi], 0x42
            0x75, 0x06, // jne +6
            0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
            0xc3, // ret
            0xb9, 0x20, 0x00, 0x00, 0x00, // mov ecx, 32
            0xff, 0xc9, // dec ecx
            0x75, 0xfc, // jnz -4
            0x80, 0x3f, 0x42, // cmp byte ptr [rdi], 0x42
            0x74, 0x03, // je +3
            0x31, 0xc0, // xor eax, eax
            0xc3, // ret
            0xb9, 0x20, 0x00, 0x00, 0x00, // mov ecx, 32
            0xff, 0xc9, // dec ecx
            0x75, 0xfc, // jnz -4
            0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
            0xc3, // ret
        ];

        let sleigh_dir = default_sleigh_processors_dir();
        for (label, code) in [
            ("extracted_unsat", code_extracted_unsat),
            ("invert_unsat", code_invert_unsat),
        ] {
            let target = make_synthetic_target(
                TargetFormatIsa::ElfX86_64,
                0x40_1000,
                code,
                None,
                Vec::new(),
                HashMap::new(),
            );
            let req = SolveTransformRequest {
                slice_sha256: target.slice_sha256,
                entry_va: 0x40_1000,
                mode: SolveMode::Invert,
                inputs: vec![SolveInputSpec::SymBuf { arg_idx: 0, len: 1 }],
                goal: SolveGoal::Auto,
                max_steps: 50_000,
                timeout_ms: 5_000,
            };
            let res = solve_transform(&target, &sleigh_dir, &req);
            assert!(res.validate().is_ok(), "s16 ({label}) validate: {res:?}");
            assert!(res.answers(&req), "s16 ({label}) answers");
            assert_ne!(
                res.status,
                SolveStatus::Unsat,
                "Auto with pruned early-returning branch ({label}) must NEVER return Unsat: {res:?}"
            );
            assert_eq!(res.status, SolveStatus::Unknown);
            assert_eq!(res.unknown_reason, SolveUnknownReason::SymbolicBranch);
        }
    }

    #[test]
    fn x86_64_sse2_vectorized_check_secret_with_psllw_inverts_and_verifies() {
        use lyse_proto::caps::TargetFormatIsa;

        let expected_plain: [u8; 16] = *b"EARLY_EXIT_OK_42";
        let mut add_vec = [0u8; 16];
        let mut xor_vec = [0u8; 16];
        let mut target_bytes = [0u8; 16];
        for i in 0..16 {
            add_vec[i] = 0x11u8.wrapping_add((i as u8).wrapping_mul(5));
            xor_vec[i] = 0xa5u8 ^ ((i as u8).wrapping_mul(13));
            let x = expected_plain[i].wrapping_mul(37).wrapping_add(add_vec[i]);
            target_bytes[i] = x.rotate_left(3) ^ xor_vec[i];
        }

        // .rodata at 0x40_2000 (16-byte aligned tables):
        //   +0x00: MUL37_W   ([37u16; 8])
        //   +0x10: MASK_00FF ([0x00ffu16; 8])
        //   +0x20: ADD_VEC
        //   +0x30: MASK_F8   ([0xf8u8; 16])
        //   +0x40: MASK_07   ([0x07u8; 16])
        //   +0x50: XOR_VEC
        //   +0x60: TARGET
        let rodata_va = 0x40_2000u64;
        let mut rodata = Vec::with_capacity(0x70);
        for _ in 0..8 {
            rodata.extend_from_slice(&37u16.to_le_bytes());
        }
        for _ in 0..8 {
            rodata.extend_from_slice(&0x00ffu16.to_le_bytes());
        }
        rodata.extend_from_slice(&add_vec);
        rodata.extend_from_slice(&[0xf8u8; 16]);
        rodata.extend_from_slice(&[0x07u8; 16]);
        rodata.extend_from_slice(&xor_vec);
        rodata.extend_from_slice(&target_bytes);

        // Exact GCC -O2 SSE2 vectorized `check_secret(const uint8_t *in)` sequence:
        //   movabs rsi, 0x402000
        //   movdqu xmm0, [rdi]
        //   pxor   xmm5, xmm5
        //   movdqa xmm1, xmm0
        //   punpcklbw xmm0, xmm5
        //   punpckhbw xmm1, xmm5
        //   movdqu xmm2, [rsi]
        //   pmullw xmm0, xmm2
        //   pmullw xmm1, xmm2
        //   movdqu xmm2, [rsi + 0x10]
        //   pand   xmm0, xmm2
        //   pand   xmm1, xmm2
        //   packuswb xmm0, xmm1
        //   paddb  xmm0, [rsi + 0x20]
        //   movdqa xmm1, xmm0
        //   psrlw  xmm0, 5
        //   psllw  xmm1, 3
        //   pand   xmm0, [rsi + 0x40]
        //   pand   xmm1, [rsi + 0x30]
        //   por    xmm0, xmm1
        //   pxor   xmm0, [rsi + 0x50]
        //   pcmpeqb xmm0, [rsi + 0x60]
        //   pmovmskb eax, xmm0
        //   cmp    eax, 0xffff
        //   sete   al
        //   movzx  eax, al
        //   ret
        let mut code = Vec::new();
        code.extend_from_slice(&[0x48, 0xbe]);
        code.extend_from_slice(&rodata_va.to_le_bytes());
        code.extend_from_slice(&[
            0xf3, 0x0f, 0x6f, 0x07, // movdqu xmm0, [rdi]
            0x66, 0x0f, 0xef, 0xed, // pxor xmm5, xmm5
            0x66, 0x0f, 0x6f, 0xc8, // movdqa xmm1, xmm0
            0x66, 0x0f, 0x60, 0xc5, // punpcklbw xmm0, xmm5
            0x66, 0x0f, 0x68, 0xcd, // punpckhbw xmm1, xmm5
            0xf3, 0x0f, 0x6f, 0x16, // movdqu xmm2, [rsi]
            0x66, 0x0f, 0xd5, 0xc2, // pmullw xmm0, xmm2
            0x66, 0x0f, 0xd5, 0xca, // pmullw xmm1, xmm2
            0xf3, 0x0f, 0x6f, 0x56, 0x10, // movdqu xmm2, [rsi + 0x10]
            0x66, 0x0f, 0xdb, 0xc2, // pand xmm0, xmm2
            0x66, 0x0f, 0xdb, 0xca, // pand xmm1, xmm2
            0x66, 0x0f, 0x67, 0xc1, // packuswb xmm0, xmm1
            0x66, 0x0f, 0xfc, 0x46, 0x20, // paddb xmm0, [rsi + 0x20]
            0x66, 0x0f, 0x6f, 0xc8, // movdqa xmm1, xmm0
            0x66, 0x0f, 0x71, 0xd0, 0x05, // psrlw xmm0, 5
            0x66, 0x0f, 0x71, 0xf1, 0x03, // psllw xmm1, 3
            0x66, 0x0f, 0xdb, 0x46, 0x40, // pand xmm0, [rsi + 0x40]
            0x66, 0x0f, 0xdb, 0x4e, 0x30, // pand xmm1, [rsi + 0x30]
            0x66, 0x0f, 0xeb, 0xc1, // por xmm0, xmm1
            0x66, 0x0f, 0xef, 0x46, 0x50, // pxor xmm0, [rsi + 0x50]
            0x66, 0x0f, 0x74, 0x46, 0x60, // pcmpeqb xmm0, [rsi + 0x60]
            0x66, 0x0f, 0xd7, 0xc0, // pmovmskb eax, xmm0
            0x3d, 0xff, 0xff, 0x00, 0x00, // cmp eax, 0xffff
            0x0f, 0x94, 0xc0, // sete al
            0x0f, 0xb6, 0xc0, // movzx eax, al
            0xc3, // ret
        ]);

        let target = make_synthetic_target(
            TargetFormatIsa::ElfX86_64,
            0x40_1000,
            code,
            Some((rodata_va, rodata)),
            Vec::new(),
            HashMap::new(),
        );
        let sleigh_dir = default_sleigh_processors_dir();
        let req = SolveTransformRequest {
            slice_sha256: target.slice_sha256,
            entry_va: 0x40_1000,
            mode: SolveMode::Invert,
            inputs: vec![SolveInputSpec::SymBuf {
                arg_idx: 0,
                len: 16,
            }],
            goal: SolveGoal::Auto,
            max_steps: 200_000,
            timeout_ms: 5_000,
        };
        let res = solve_transform(&target, &sleigh_dir, &req);
        assert!(res.validate().is_ok(), "x86_64 sse2 validate: {res:?}");
        assert!(res.answers(&req), "x86_64 sse2 answers");
        assert_eq!(res.status, SolveStatus::Sat, "x86_64 sse2 status: {res:?}");
        assert!(res.verified_forward);
        assert_eq!(res.solutions[0].bytes.as_slice(), &expected_plain);
    }

    #[test]
    fn x86_64_ssse3_pshufb_permutation_and_xor_inverts_and_verifies() {
        use lyse_proto::caps::TargetFormatIsa;

        let expected_plain: [u8; 16] = *b"PSHUFB_X86_64_OK";
        let perm_mask: [u8; 16] = [15, 10, 5, 0, 14, 9, 4, 1, 13, 8, 3, 2, 12, 7, 6, 11];
        let xor_key: [u8; 16] = [
            0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93, 0x23, 0x84, 0x62, 0x64, 0x33, 0x83,
            0x27, 0x95,
        ];
        let shuffled = crypto_isa::x86_pshufb_128(expected_plain, perm_mask);
        let mut target_bytes = [0u8; 16];
        for i in 0..16 {
            target_bytes[i] = shuffled[i] ^ xor_key[i];
        }

        let rodata_va = 0x40_2000u64;
        let mut rodata = Vec::with_capacity(0x30);
        rodata.extend_from_slice(&perm_mask);
        rodata.extend_from_slice(&xor_key);
        rodata.extend_from_slice(&target_bytes);

        let mut code = Vec::new();
        code.extend_from_slice(&[0x48, 0xbe]);
        code.extend_from_slice(&rodata_va.to_le_bytes());
        code.extend_from_slice(&[
            0xf3, 0x0f, 0x6f, 0x07, // movdqu xmm0, [rdi]
            0x66, 0x0f, 0x38, 0x00, 0x06, // pshufb xmm0, [rsi]
            0x66, 0x0f, 0xef, 0x46, 0x10, // pxor xmm0, [rsi + 0x10]
            0x66, 0x0f, 0x74, 0x46, 0x20, // pcmpeqb xmm0, [rsi + 0x20]
            0x66, 0x0f, 0xd7, 0xc0, // pmovmskb eax, xmm0
            0x3d, 0xff, 0xff, 0x00, 0x00, // cmp eax, 0xffff
            0x0f, 0x94, 0xc0, // sete al
            0x0f, 0xb6, 0xc0, // movzx eax, al
            0xc3, // ret
        ]);

        let target = make_synthetic_target(
            TargetFormatIsa::ElfX86_64,
            0x40_1000,
            code,
            Some((rodata_va, rodata)),
            Vec::new(),
            HashMap::new(),
        );
        let sleigh_dir = default_sleigh_processors_dir();
        let req = SolveTransformRequest {
            slice_sha256: target.slice_sha256,
            entry_va: 0x40_1000,
            mode: SolveMode::Invert,
            inputs: vec![SolveInputSpec::SymBuf {
                arg_idx: 0,
                len: 16,
            }],
            goal: SolveGoal::Auto,
            max_steps: 100_000,
            timeout_ms: 5_000,
        };
        let res = solve_transform(&target, &sleigh_dir, &req);
        assert!(res.validate().is_ok(), "pshufb validate: {res:?}");
        assert!(res.answers(&req), "pshufb answers");
        assert_eq!(res.status, SolveStatus::Sat, "pshufb status: {res:?}");
        assert!(res.verified_forward);
        assert_eq!(res.solutions[0].bytes.as_slice(), &expected_plain);
    }

    #[test]
    fn x86_64_symbolic_sse_simd_ops_match_concrete_execution() {
        use lyse_proto::caps::TargetFormatIsa;

        // Exercise symbolic lowering for: psllw, psraw, pshufb (symbolic control mask!),
        // pmovzxbw, pmovsxbw, pmulld, pmuldq, pmulhw, pmulhuw, packsswb, packssdw, packusdw,
        // pblendw, pblendvb — and assert symbolic evaluation matches `crypto_isa` bit-for-bit.
        // Inputs:
        //   arg0 (`rdi`): 16-byte symbolic buffer `a`
        //   arg1 (`rsi`): 16-byte symbolic buffer `b`
        //   arg2 (`rdx`): 16-byte symbolic buffer `mask` (also used for `pblendvb` via `xmm0`)
        // Writes result back to `[rdi]`.
        let sleigh_dir = default_sleigh_processors_dir();
        let sample_a: [u8; 16] = [
            0x81, 0x00, 0xfe, 0x02, 0xff, 0x01, 0x80, 0x7f, 0x12, 0x34, 0xab, 0xcd, 0xef, 0x05,
            0x7e, 0x82,
        ];
        let sample_b: [u8; 16] = [
            0x0f, 0x80, 0x13, 0x00, 0xff, 0x07, 0x08, 0x7f, 0x03, 0x00, 0x00, 0x00, 0xfe, 0xff,
            0xff, 0xff,
        ];
        let sample_m: [u8; 16] = [
            0x80, 0x00, 0xff, 0x7f, 0x00, 0x80, 0x00, 0x00, 0x81, 0x01, 0x80, 0x7e, 0x00, 0x00,
            0xff, 0x80,
        ];
        let a_u128 = u128::from_le_bytes(sample_a);
        let b_u128 = u128::from_le_bytes(sample_b);
        let m_u128 = u128::from_le_bytes(sample_m);

        let cases: &[(&str, Vec<u8>, u128)] = &[
            (
                "psllw_imm",
                vec![0x66, 0x0f, 0x71, 0xf1, 0x03], // psllw xmm1, 3
                crypto_isa::x86_psllw_128(a_u128, 3),
            ),
            (
                "psllw_sym_cnt",
                vec![0x66, 0x0f, 0xf1, 0xca], // psllw xmm1, xmm2 (count >= 16 -> 0)
                crypto_isa::x86_psllw_128(a_u128, b_u128 as u64),
            ),
            (
                "psraw_imm",
                vec![0x66, 0x0f, 0x71, 0xe1, 0x05], // psraw xmm1, 5
                crypto_isa::x86_psraw_128(a_u128, 5),
            ),
            (
                "psraw_sym_cnt",
                vec![0x66, 0x0f, 0xe1, 0xca], // psraw xmm1, xmm2 (count >= 15 -> sign fill)
                crypto_isa::x86_psraw_128(a_u128, b_u128 as u64),
            ),
            (
                "pshufb_sym_ctrl",
                vec![0x66, 0x0f, 0x38, 0x00, 0xca], // pshufb xmm1, xmm2
                u128::from_le_bytes(crypto_isa::x86_pshufb_128(sample_a, sample_b)),
            ),
            (
                "pmovzxbw",
                vec![0x66, 0x0f, 0x38, 0x30, 0xca], // pmovzxbw xmm1, xmm2
                crypto_isa::x86_pmovzxbw(b_u128 as u64),
            ),
            (
                "pmovsxbw",
                vec![0x66, 0x0f, 0x38, 0x20, 0xca], // pmovsxbw xmm1, xmm2
                crypto_isa::x86_pmovsxbw(b_u128 as u64),
            ),
            (
                "pmovzxbd",
                vec![0x66, 0x0f, 0x38, 0x31, 0xca], // pmovzxbd xmm1, xmm2
                crypto_isa::x86_pmovzxbd(b_u128 as u32),
            ),
            (
                "pmovsxbd",
                vec![0x66, 0x0f, 0x38, 0x21, 0xca], // pmovsxbd xmm1, xmm2
                crypto_isa::x86_pmovsxbd(b_u128 as u32),
            ),
            (
                "pmovzxbq",
                vec![0x66, 0x0f, 0x38, 0x32, 0xca], // pmovzxbq xmm1, xmm2
                crypto_isa::x86_pmovzxbq(b_u128 as u16),
            ),
            (
                "pmovsxbq",
                vec![0x66, 0x0f, 0x38, 0x22, 0xca], // pmovsxbq xmm1, xmm2
                crypto_isa::x86_pmovsxbq(b_u128 as u16),
            ),
            (
                "pmovzxwd",
                vec![0x66, 0x0f, 0x38, 0x33, 0xca], // pmovzxwd xmm1, xmm2
                crypto_isa::x86_pmovzxwd(b_u128 as u64),
            ),
            (
                "pmovsxwd",
                vec![0x66, 0x0f, 0x38, 0x23, 0xca], // pmovsxwd xmm1, xmm2
                crypto_isa::x86_pmovsxwd(b_u128 as u64),
            ),
            (
                "pmovzxwq",
                vec![0x66, 0x0f, 0x38, 0x34, 0xca], // pmovzxwq xmm1, xmm2
                crypto_isa::x86_pmovzxwq(b_u128 as u32),
            ),
            (
                "pmovsxwq",
                vec![0x66, 0x0f, 0x38, 0x24, 0xca], // pmovsxwq xmm1, xmm2
                crypto_isa::x86_pmovsxwq(b_u128 as u32),
            ),
            (
                "pmovzxdq",
                vec![0x66, 0x0f, 0x38, 0x35, 0xca], // pmovzxdq xmm1, xmm2
                crypto_isa::x86_pmovzxdq(b_u128 as u64),
            ),
            (
                "pmovsxdq",
                vec![0x66, 0x0f, 0x38, 0x25, 0xca], // pmovsxdq xmm1, xmm2
                crypto_isa::x86_pmovsxdq(b_u128 as u64),
            ),
            (
                "pmulld",
                vec![0x66, 0x0f, 0x38, 0x40, 0xca], // pmulld xmm1, xmm2
                crypto_isa::x86_pmulld(a_u128, b_u128),
            ),
            (
                "pmuldq",
                vec![0x66, 0x0f, 0x38, 0x28, 0xca], // pmuldq xmm1, xmm2
                crypto_isa::x86_pmuldq(a_u128, b_u128),
            ),
            (
                "pmulhw",
                vec![0x66, 0x0f, 0xe5, 0xca], // pmulhw xmm1, xmm2
                crypto_isa::x86_pmulhw_128(a_u128, b_u128),
            ),
            (
                "pmulhuw",
                vec![0x66, 0x0f, 0xe4, 0xca], // pmulhuw xmm1, xmm2
                crypto_isa::x86_pmulhuw_128(a_u128, b_u128),
            ),
            (
                "packsswb",
                vec![0x66, 0x0f, 0x63, 0xca], // packsswb xmm1, xmm2
                crypto_isa::x86_packsswb_128(a_u128, b_u128),
            ),
            (
                "packssdw",
                vec![0x66, 0x0f, 0x6b, 0xca], // packssdw xmm1, xmm2
                crypto_isa::x86_packssdw_128(a_u128, b_u128),
            ),
            (
                "packusdw",
                vec![0x66, 0x0f, 0x38, 0x2b, 0xca], // packusdw xmm1, xmm2
                crypto_isa::x86_packusdw(a_u128, b_u128),
            ),
            (
                "pblendw",
                vec![0x66, 0x0f, 0x3a, 0x0e, 0xca, 0xa5], // pblendw xmm1, xmm2, 0xa5
                crypto_isa::x86_pblendw(a_u128, b_u128, 0xa5),
            ),
            (
                "pblendvb",
                vec![0x66, 0x0f, 0x38, 0x10, 0xca], // pblendvb xmm1, xmm2 (<xmm0>)
                crypto_isa::x86_pblendvb(a_u128, b_u128, m_u128),
            ),
        ];

        let mut all_sym = Vec::with_capacity(48);
        all_sym.extend_from_slice(&sample_a);
        all_sym.extend_from_slice(&sample_b);
        all_sym.extend_from_slice(&sample_m);

        for (label, op_bytes, expected) in cases {
            let mut code = Vec::new();
            code.extend_from_slice(&[
                0xf3, 0x0f, 0x6f, 0x0f, // movdqu xmm1, [rdi]
                0xf3, 0x0f, 0x6f, 0x16, // movdqu xmm2, [rsi]
                0xf3, 0x0f, 0x6f, 0x02, // movdqu xmm0, [rdx]
            ]);
            code.extend_from_slice(op_bytes);
            code.extend_from_slice(&[
                0xf3, 0x0f, 0x7f, 0x0f, // movdqu [rdi], xmm1
                0xc3, // ret
            ]);
            let target = make_synthetic_target(
                TargetFormatIsa::ElfX86_64,
                0x40_1000,
                code,
                None,
                Vec::new(),
                HashMap::new(),
            );
            let req = SolveTransformRequest {
                slice_sha256: target.slice_sha256,
                entry_va: 0x40_1000,
                mode: SolveMode::Summary,
                inputs: vec![
                    SolveInputSpec::SymBuf {
                        arg_idx: 0,
                        len: 16,
                    },
                    SolveInputSpec::SymBuf {
                        arg_idx: 1,
                        len: 16,
                    },
                    SolveInputSpec::SymBuf {
                        arg_idx: 2,
                        len: 16,
                    },
                ],
                goal: SolveGoal::OutBufEq {
                    arg_idx: 0,
                    bytes: expected.to_le_bytes().to_vec(),
                },
                max_steps: 50_000,
                timeout_ms: 5_000,
            };

            let abi_kind = target.abi_kind().unwrap();
            let mut vm = acquire_lifter_vm(&target, &sleigh_dir, abi_kind).unwrap();
            let abi_regs = AbiRegs::resolve(&vm.cpu, abi_kind).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut sym_vm = SymVm::new(
                &target,
                &mut vm,
                abi_kind,
                abi_regs.clone(),
                &req,
                50_000,
                deadline,
            );
            let exec_out = sym_vm
                .run()
                .unwrap_or_else(|e| panic!("symbolic run failed for {label}: {e:?}"));
            let out_bytes = &exec_out.final_buf_bytes[&0];
            let mut memo = HashMap::new();
            let overrides = HashMap::new();
            let mut got = [0u8; 16];
            for i in 0..16 {
                got[i] = sym_vm
                    .arena
                    .eval_concrete(out_bytes[i], &all_sym, &overrides, &mut memo)
                    .unwrap_or_else(|| panic!("eval_concrete failed for {label} byte {i}"))
                    as u8;
            }
            drop(sym_vm);
            assert_eq!(
                u128::from_le_bytes(got),
                *expected,
                "symbolic mismatch for {label}"
            );

            // Concrete forward verification agrees with symbolic output.
            let sols = vec![
                SolvedArg {
                    arg_idx: 0,
                    bytes: sample_a.to_vec(),
                },
                SolvedArg {
                    arg_idx: 1,
                    bytes: sample_b.to_vec(),
                },
                SolvedArg {
                    arg_idx: 2,
                    bytes: sample_m.to_vec(),
                },
            ];
            let verified = verify_forward(
                &mut vm,
                &abi_regs,
                abi_kind,
                &req,
                &sols,
                None,
                None,
                HashMap::new(),
                deadline,
            );
            release_lifter_vm(vm, &sleigh_dir, abi_kind, true);
            assert!(verified, "concrete verify_forward failed for {label}");
        }
    }
}
