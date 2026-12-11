#![forbid(unsafe_code)]

//! Zone 2A `w-sleigh` protocol: pure-static transform solving (`SolveTransform`) and
//! capability-gated concrete micro-emulation (`EvalFn`) over SLEIGH p-code.
//!
//! Every type is closed (INV-RED-1, INV-RED-7): `u8` enums, integers, virtual addresses,
//! and capped raw byte buffers. No field carries target-derived text; target bytes travel
//! only as bounded `Vec<u8>` and are rendered as hex by the CLI. Encoders and decoders
//! both run the same `validate` so an over-cap or self-contradictory message is rejected
//! on either side. `answers` binds a result to the request it claims to answer; the guest
//! supervisor and `lysed` both check it before a result leaves Zone 2A or reaches a client.

use core::fmt;

use super::{Decoder, Encoder, WireCodec, WireError, get_count};
use crate::id::SliceSha256;

/// Argument indexes (`arg_idx`) are below this bound: integer and pointer arguments of
/// the target calling convention, in order.
pub const MAX_CALL_ARGS: u8 = 8;
/// Cap on [`SolveTransformRequest::inputs`].
pub const MAX_SOLVE_INPUTS: usize = 8;
/// Cap on every byte buffer of the solver protocol (symbolic and concrete inputs, goal
/// bytes, stage targets, solutions).
pub const MAX_SOLVE_BUF_BYTES: usize = 512;
/// Cap on [`SolveTransformResult::stages`].
pub const MAX_SOLVE_STAGES: usize = 64;
/// Cap on [`SolveTransformResult::solutions`].
pub const MAX_SOLVE_SOLUTIONS: usize = 8;
/// Upper bound on [`SolveTransformRequest::timeout_ms`]. One solve holds the binary's
/// single Zone 2A channel (INV-2A-3), so it stays well below the daemon's RPC timeout.
pub const MAX_SOLVE_TIMEOUT_MS: u32 = 60_000;
/// Cap on [`EvalFnRequest::args`].
pub const MAX_EVAL_ARGS: usize = 8;
/// Cap on an [`EvalArg::Buf`] and on each returned output buffer.
pub const MAX_EVAL_BUF_BYTES: usize = 4096;
/// Cap on [`EvalFnRequest::taps`].
pub const MAX_EVAL_TAPS: usize = 8;
/// Cap on [`EvalTap::len`] and on the bytes of each [`EvalTapHit`].
pub const MAX_EVAL_TAP_BYTES: u16 = 512;
/// Cap on [`EvalFnRequest::captures`].
pub const MAX_EVAL_CAPTURES: usize = 8;
/// Cap on [`EvalCaptureRange::len`] and on the bytes of each [`EvalMemDiff`].
pub const MAX_EVAL_CAPTURE_BYTES: u32 = 4096;
/// Cap on [`EvalFnResult::out_bufs`].
pub const MAX_EVAL_OUT_BUFS: usize = 8;
/// Cap on [`EvalFnResult::mem_diffs`].
pub const MAX_EVAL_MEM_DIFFS: usize = 16;
/// Cap on [`EvalFnResult::tap_hits`].
pub const MAX_EVAL_TAP_HITS: usize = 32;
/// Cap on each byte vector of an [`EvalProbeSummary`].
pub const MAX_EVAL_PROBE_BYTES: usize = 512;
/// Upper bound on [`EvalFnRequest::max_insns`].
pub const MAX_EVAL_INSNS: u64 = 100_000_000;

/// A closed `#[repr(u8)]` enum with `ALL`, `as_u8`, `from_u8`, `as_str`, `Display`, and
/// `FromStr`. Codes and names are frozen once published.
macro_rules! closed_u8_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident = $code:literal => $label:literal, )+
        }
    ) => {
        $(#[$meta])*
        #[repr(u8)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name {
            $( $(#[$vmeta])* $variant = $code, )+
        }

        impl $name {
            pub const ALL: [Self; [$($code),+].len()] = [$(Self::$variant),+];

            pub const fn as_u8(self) -> u8 {
                self as u8
            }

            pub const fn from_u8(v: u8) -> Option<Self> {
                match v {
                    $( $code => Some(Self::$variant), )+
                    _ => None,
                }
            }

            pub const fn as_str(self) -> &'static str {
                match self {
                    $( Self::$variant => $label, )+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl core::str::FromStr for $name {
            type Err = WireError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::ALL
                    .into_iter()
                    .find(|v| v.as_str() == s)
                    .ok_or(WireError::InvalidEnum)
            }
        }
    };
}

closed_u8_enum! {
    /// What [`SolveTransformRequest`] asks for.
    pub enum SolveMode {
        /// Lift and decompose the transform into stages; solve nothing.
        Summary = 1 => "summary",
        /// Decompose, then invert stage by stage (algebraic first, SAT/SMT for the rest)
        /// to find inputs that reach the goal.
        Invert = 2 => "invert",
    }
}

closed_u8_enum! {
    /// Algebraic class of one recovered [`TransformStage`].
    pub enum StageKind {
        /// Byte substitution through a lookup table.
        SubBytes = 1 => "sub-bytes",
        /// Linear map over GF(2) (bit permutation, XOR network, MixColumns-like).
        Gf2Linear = 2 => "gf2-linear",
        /// `x * a + b mod 2^n` (or another modulus).
        AffineMod = 3 => "affine-mod",
        /// Add-rotate-XOR round function.
        Arx = 4 => "arx",
        /// Feistel network round.
        Feistel = 5 => "feistel",
        /// XOR with a constant (keystream or fixed key).
        ConstXor = 6 => "const-xor",
        /// Lane-wise nonlinear function without a table (e.g. chi-like).
        LaneNonlinear = 7 => "lane-nonlinear",
        /// The final comparison against a target value.
        FinalCompare = 8 => "final-compare",
        /// A stage with no inverse (hash compression, truncation, lossy map).
        NonInvertible = 9 => "non-invertible",
    }
}

closed_u8_enum! {
    /// Why a solve ended without a definite answer. `None` for definite answers.
    pub enum SolveUnknownReason {
        None = 0 => "none",
        Timeout = 1 => "timeout",
        ConflictLimit = 2 => "conflict-limit",
        InsnLimit = 3 => "insn-limit",
        UnstubbedCall = 4 => "unstubbed-call",
        SymbolicBranch = 5 => "symbolic-branch",
        NonInvertibleStage = 6 => "non-invertible-stage",
        UnsupportedArch = 7 => "unsupported-arch",
        NoGoalFound = 8 => "no-goal-found",
        NonlinearDepth = 9 => "nonlinear-depth",
    }
}

closed_u8_enum! {
    /// Outcome of a [`SolveTransformRequest`].
    pub enum SolveStatus {
        /// `Summary` mode: stages recovered, nothing solved.
        SummaryOnly = 1 => "summary-only",
        /// A solution reaches the goal.
        Sat = 2 => "sat",
        /// No input reaches the goal.
        Unsat = 3 => "unsat",
        /// Budget or modelling limit; see [`SolveUnknownReason`].
        Unknown = 4 => "unknown",
        /// The function or architecture cannot be lifted; see [`SolveUnknownReason`].
        Unsupported = 5 => "unsupported",
    }
}

closed_u8_enum! {
    /// What [`EvalFnRequest`] asks for.
    pub enum EvalMode {
        /// Call the function once with the given arguments.
        Call = 1 => "call",
        /// Gray-box diffusion and keystream probe over the buffer arguments.
        Probe = 2 => "probe",
    }
}

closed_u8_enum! {
    /// Outcome of an [`EvalFnRequest`].
    pub enum EvalStatus {
        /// The function returned.
        Ok = 1 => "ok",
        /// `max_insns` ran out.
        BudgetExceeded = 2 => "budget-exceeded",
        /// Invalid memory access or undefined instruction at `detail_va`.
        Fault = 3 => "fault",
        /// A call to an unmodelled external function at `detail_va`.
        UnstubbedCall = 4 => "unstubbed-call",
        /// The function or architecture cannot be emulated.
        Unsupported = 5 => "unsupported",
    }
}

/// One input of the transform under solve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SolveInputSpec {
    /// A symbolic buffer of `len` (`1..=512`) bytes, passed by pointer.
    SymBuf { arg_idx: u8, len: u16 },
    /// A concrete integer argument.
    ConstU64 { arg_idx: u8, val: u64 },
    /// A concrete buffer (`<= 512` bytes), passed by pointer.
    ConstBuf { arg_idx: u8, bytes: Vec<u8> },
}

impl SolveInputSpec {
    pub const fn arg_idx(&self) -> u8 {
        match self {
            Self::SymBuf { arg_idx, .. }
            | Self::ConstU64 { arg_idx, .. }
            | Self::ConstBuf { arg_idx, .. } => *arg_idx,
        }
    }
}

/// The condition an `Invert` solve must reach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SolveGoal {
    /// Take the final equality or target comparison from the return value or the
    /// deciding branch predicate.
    Auto,
    RetEq(u64),
    RetNe(u64),
    /// The buffer behind argument `arg_idx` equals `bytes` (`1..=512` bytes) on return.
    OutBufEq {
        arg_idx: u8,
        bytes: Vec<u8>,
    },
}

/// One recovered stage of a transform, in data-flow order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransformStage {
    /// The function implementing the stage (the entry itself when inlined).
    pub callee_va: u64,
    pub kind: StageKind,
    pub in_bits: u16,
    pub out_bits: u16,
    /// GF(2) rank for linear stages; at most `min(in_bits, out_bits)`.
    pub rank: Option<u16>,
    pub invertible: bool,
    /// Lookup table of a `SubBytes`-like stage.
    pub table_va: Option<u64>,
    /// Table entries; only with `table_va`.
    pub table_len: Option<u32>,
    /// Whether the table is a permutation; only with `table_va`.
    pub table_bijective: Option<bool>,
    /// Address of the comparison target or constant operand.
    pub target_va: Option<u64>,
    /// The comparison target or constant operand bytes (`<= 512`).
    pub target_bytes: Vec<u8>,
    pub rounds: u16,
    /// Numeric stage detail defined by `w-sleigh` (never text).
    pub detail_code: u16,
}

/// Solved bytes of one symbolic input buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolvedArg {
    pub arg_idx: u8,
    pub bytes: Vec<u8>,
}

/// `DaemonRequest::SolveTransform` / `WorkerRequest::SolveTransform`: lift `entry_va`
/// statically and decompose (and with `Invert`, invert) its transform. No target code runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolveTransformRequest {
    pub slice_sha256: SliceSha256,
    pub entry_va: u64,
    pub mode: SolveMode,
    /// At most [`MAX_SOLVE_INPUTS`], with distinct `arg_idx < MAX_CALL_ARGS`. `Invert`
    /// needs at least one `SymBuf`.
    pub inputs: Vec<SolveInputSpec>,
    pub goal: SolveGoal,
    /// Lifting budget in p-code steps (`w-sleigh` applies its own floor and ceiling).
    pub max_steps: u32,
    /// Solver wall-clock budget, `1..=MAX_SOLVE_TIMEOUT_MS`.
    pub timeout_ms: u32,
}

/// Reply to a [`SolveTransformRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolveTransformResult {
    pub status: SolveStatus,
    /// `None` exactly when `status` is `SummaryOnly`, `Sat`, or `Unsat`.
    pub unknown_reason: SolveUnknownReason,
    pub stages: Vec<TransformStage>,
    /// Non-empty exactly when `status` is `Sat`.
    pub solutions: Vec<SolvedArg>,
    /// The solutions were replayed forward through the lifted transform and reach the
    /// goal. Only with `Sat`.
    pub verified_forward: bool,
    pub insns_lifted: u32,
    /// At most `stages.len()`.
    pub stages_inverted: u16,
    pub elapsed_ms: u32,
}

/// One argument of an [`EvalFnRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvalArg {
    U64(u64),
    /// A buffer (`<= 4096` bytes) passed by pointer.
    Buf(Vec<u8>),
}

/// Read `len` (`1..=512`) bytes behind argument `arg_idx` each time execution reaches `va`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalTap {
    pub va: u64,
    pub arg_idx: u8,
    pub len: u16,
}

/// Bytes read by an [`EvalTap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalTapHit {
    pub va: u64,
    pub arg_idx: u8,
    pub bytes: Vec<u8>,
}

/// A memory range (`1..=4096` bytes) read back after the call. Its mapped bytes are
/// reported as [`EvalMemDiff`]s whether or not the call changed them; unmapped bytes are
/// left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalCaptureRange {
    pub va: u64,
    pub len: u32,
}

/// Post-call contents of one mapped run of bytes inside a requested
/// [`EvalCaptureRange`], changed by the call or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalMemDiff {
    pub va: u64,
    pub bytes: Vec<u8>,
}

/// Result of an `EvalMode::Probe` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalProbeSummary {
    /// The output is the input XOR a fixed keystream.
    pub is_affine_xor: bool,
    /// That keystream (`<= 512` bytes) when `is_affine_xor`.
    pub keystream: Vec<u8>,
    /// Per input byte, how many output bytes it influences (`<= 512` entries).
    pub byte_influence_counts: Vec<u8>,
}

/// `DaemonRequest::EvalFn` / `WorkerRequest::EvalFn`: emulate `entry_va` on SLEIGH p-code
/// inside Zone 2A. Off unless `lysed` runs with `--enable-eval`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalFnRequest {
    pub slice_sha256: SliceSha256,
    pub entry_va: u64,
    /// `Probe` needs at least one non-empty `Buf` argument; it probes the first one.
    pub mode: EvalMode,
    pub args: Vec<EvalArg>,
    pub taps: Vec<EvalTap>,
    pub captures: Vec<EvalCaptureRange>,
    /// Instruction budget, `1..=MAX_EVAL_INSNS`.
    pub max_insns: u64,
}

/// Reply to an [`EvalFnRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalFnResult {
    pub status: EvalStatus,
    /// Faulting or unstubbed-call address for `Fault` and `UnstubbedCall`.
    pub detail_va: u64,
    pub ret: u64,
    pub insns: u64,
    /// Final contents of `Buf` arguments: `(arg_idx, bytes)`, distinct indexes, each
    /// as long as the argument.
    pub out_bufs: Vec<(u8, Vec<u8>)>,
    pub mem_diffs: Vec<EvalMemDiff>,
    pub tap_hits: Vec<EvalTapHit>,
    /// Only for `EvalMode::Probe`.
    pub probe: Option<EvalProbeSummary>,
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn check_len(len: usize, cap: usize) -> Result<(), WireError> {
    if len > cap {
        Err(WireError::SizeLimitExceeded)
    } else {
        Ok(())
    }
}

fn check_arg_idx(arg_idx: u8) -> Result<(), WireError> {
    if arg_idx >= MAX_CALL_ARGS {
        Err(WireError::InvalidField)
    } else {
        Ok(())
    }
}

/// Every index is in range and none repeats.
fn check_distinct_args(idxs: impl Iterator<Item = u8>) -> Result<(), WireError> {
    let mut seen = 0u8;
    for i in idxs {
        check_arg_idx(i)?;
        if seen & (1 << i) != 0 {
            return Err(WireError::InvalidField);
        }
        seen |= 1 << i;
    }
    Ok(())
}

/// A length in `1..=cap`: over the cap is a size error, zero an invalid field.
fn check_nonzero_len(len: u64, cap: u64) -> Result<(), WireError> {
    if len > cap {
        Err(WireError::SizeLimitExceeded)
    } else if len == 0 {
        Err(WireError::InvalidField)
    } else {
        Ok(())
    }
}

impl TransformStage {
    pub fn validate(&self) -> Result<(), WireError> {
        check_len(self.target_bytes.len(), MAX_SOLVE_BUF_BYTES)?;
        if self
            .rank
            .is_some_and(|r| r > self.in_bits.min(self.out_bits))
        {
            return Err(WireError::InvalidField);
        }
        if self.kind == StageKind::NonInvertible && self.invertible {
            return Err(WireError::InvalidField);
        }
        if self.table_va.is_none() && (self.table_len.is_some() || self.table_bijective.is_some()) {
            return Err(WireError::InvalidField);
        }
        Ok(())
    }
}

impl SolveTransformRequest {
    pub fn validate(&self) -> Result<(), WireError> {
        check_len(self.inputs.len(), MAX_SOLVE_INPUTS)?;
        check_distinct_args(self.inputs.iter().map(SolveInputSpec::arg_idx))?;
        for input in &self.inputs {
            match input {
                SolveInputSpec::SymBuf { len, .. } => {
                    check_nonzero_len(u64::from(*len), MAX_SOLVE_BUF_BYTES as u64)?;
                }
                SolveInputSpec::ConstU64 { .. } => {}
                SolveInputSpec::ConstBuf { bytes, .. } => {
                    check_len(bytes.len(), MAX_SOLVE_BUF_BYTES)?;
                }
            }
        }
        if let SolveGoal::OutBufEq { arg_idx, bytes } = &self.goal {
            check_arg_idx(*arg_idx)?;
            check_nonzero_len(bytes.len() as u64, MAX_SOLVE_BUF_BYTES as u64)?;
        }
        if self.mode == SolveMode::Invert
            && !self
                .inputs
                .iter()
                .any(|i| matches!(i, SolveInputSpec::SymBuf { .. }))
        {
            return Err(WireError::InvalidField);
        }
        if self.timeout_ms == 0 || self.timeout_ms > MAX_SOLVE_TIMEOUT_MS {
            return Err(WireError::InvalidField);
        }
        Ok(())
    }

    /// The length of the `SymBuf` input at `arg_idx`, if there is one.
    pub fn sym_buf_len(&self, arg_idx: u8) -> Option<u16> {
        self.inputs.iter().find_map(|i| match i {
            SolveInputSpec::SymBuf { arg_idx: a, len } if *a == arg_idx => Some(*len),
            _ => None,
        })
    }
}

impl SolveTransformResult {
    pub fn validate(&self) -> Result<(), WireError> {
        check_len(self.stages.len(), MAX_SOLVE_STAGES)?;
        check_len(self.solutions.len(), MAX_SOLVE_SOLUTIONS)?;
        for stage in &self.stages {
            stage.validate()?;
        }
        check_distinct_args(self.solutions.iter().map(|s| s.arg_idx))?;
        for s in &self.solutions {
            check_len(s.bytes.len(), MAX_SOLVE_BUF_BYTES)?;
        }
        let definite = matches!(
            self.status,
            SolveStatus::SummaryOnly | SolveStatus::Sat | SolveStatus::Unsat
        );
        let sat = self.status == SolveStatus::Sat;
        if definite != (self.unknown_reason == SolveUnknownReason::None)
            || sat == self.solutions.is_empty()
            || (self.verified_forward && !sat)
            || usize::from(self.stages_inverted) > self.stages.len()
        {
            return Err(WireError::InvalidField);
        }
        Ok(())
    }

    /// `true` when this result can answer `req`: `Summary` never solves and `Invert`
    /// never stops at a summary, and every solution fills one requested `SymBuf` exactly.
    pub fn answers(&self, req: &SolveTransformRequest) -> bool {
        let mode_ok = match req.mode {
            SolveMode::Summary => !matches!(self.status, SolveStatus::Sat | SolveStatus::Unsat),
            SolveMode::Invert => self.status != SolveStatus::SummaryOnly,
        };
        mode_ok
            && self
                .solutions
                .iter()
                .all(|s| req.sym_buf_len(s.arg_idx).map(usize::from) == Some(s.bytes.len()))
    }
}

impl EvalFnRequest {
    pub fn validate(&self) -> Result<(), WireError> {
        check_len(self.args.len(), MAX_EVAL_ARGS)?;
        check_len(self.taps.len(), MAX_EVAL_TAPS)?;
        check_len(self.captures.len(), MAX_EVAL_CAPTURES)?;
        for a in &self.args {
            if let EvalArg::Buf(b) = a {
                check_len(b.len(), MAX_EVAL_BUF_BYTES)?;
            }
        }
        for t in &self.taps {
            check_arg_idx(t.arg_idx)?;
            check_nonzero_len(u64::from(t.len), u64::from(MAX_EVAL_TAP_BYTES))?;
        }
        for c in &self.captures {
            check_nonzero_len(u64::from(c.len), u64::from(MAX_EVAL_CAPTURE_BYTES))?;
            if c.va.checked_add(u64::from(c.len)).is_none() {
                return Err(WireError::InvalidField);
            }
        }
        if self.mode == EvalMode::Probe
            && !self
                .args
                .iter()
                .any(|a| matches!(a, EvalArg::Buf(b) if !b.is_empty()))
        {
            return Err(WireError::InvalidField);
        }
        if self.max_insns == 0 || self.max_insns > MAX_EVAL_INSNS {
            return Err(WireError::InvalidField);
        }
        Ok(())
    }
}

impl EvalFnResult {
    pub fn validate(&self) -> Result<(), WireError> {
        check_len(self.out_bufs.len(), MAX_EVAL_OUT_BUFS)?;
        check_len(self.mem_diffs.len(), MAX_EVAL_MEM_DIFFS)?;
        check_len(self.tap_hits.len(), MAX_EVAL_TAP_HITS)?;
        check_distinct_args(self.out_bufs.iter().map(|(i, _)| *i))?;
        for (_, b) in &self.out_bufs {
            check_len(b.len(), MAX_EVAL_BUF_BYTES)?;
        }
        for d in &self.mem_diffs {
            check_nonzero_len(d.bytes.len() as u64, u64::from(MAX_EVAL_CAPTURE_BYTES))?;
        }
        for h in &self.tap_hits {
            check_arg_idx(h.arg_idx)?;
            check_len(h.bytes.len(), usize::from(MAX_EVAL_TAP_BYTES))?;
        }
        if let Some(p) = &self.probe {
            check_len(p.keystream.len(), MAX_EVAL_PROBE_BYTES)?;
            check_len(p.byte_influence_counts.len(), MAX_EVAL_PROBE_BYTES)?;
            if !p.is_affine_xor && !p.keystream.is_empty() {
                return Err(WireError::InvalidField);
            }
        }
        if self.status == EvalStatus::Unsupported
            && (self.insns != 0
                || !self.out_bufs.is_empty()
                || !self.mem_diffs.is_empty()
                || !self.tap_hits.is_empty()
                || self.probe.is_some())
        {
            return Err(WireError::InvalidField);
        }
        Ok(())
    }

    /// `true` when this result can answer `req`: the probe summary only for `Probe`,
    /// output buffers only for `Buf` arguments and as long as them, tap hits only for
    /// requested taps, and memory diffs only inside requested capture ranges.
    pub fn answers(&self, req: &EvalFnRequest) -> bool {
        let probe_ok = self.probe.is_none() || req.mode == EvalMode::Probe;
        let bufs_ok = self.out_bufs.iter().all(|(i, bytes)| {
            matches!(req.args.get(usize::from(*i)), Some(EvalArg::Buf(b)) if b.len() == bytes.len())
        });
        let taps_ok = self.tap_hits.iter().all(|h| {
            req.taps.iter().any(|t| {
                t.va == h.va && t.arg_idx == h.arg_idx && h.bytes.len() <= usize::from(t.len)
            })
        });
        let diffs_ok = self.mem_diffs.iter().all(|d| {
            d.va.checked_add(d.bytes.len() as u64).is_some_and(|end| {
                req.captures
                    .iter()
                    .any(|c| c.va <= d.va && c.va.saturating_add(u64::from(c.len)) >= end)
            })
        });
        probe_ok && bufs_ok && taps_ok && diffs_ok
    }
}

// ---------------------------------------------------------------------------
// Codecs
// ---------------------------------------------------------------------------

fn put_count(enc: &mut Encoder, n: usize) {
    enc.put_u32(n as u32);
}

fn put_opt_u16(enc: &mut Encoder, v: Option<u16>) {
    enc.put_bool(v.is_some());
    if let Some(v) = v {
        enc.put_u16(v);
    }
}

fn put_opt_u32(enc: &mut Encoder, v: Option<u32>) {
    enc.put_bool(v.is_some());
    if let Some(v) = v {
        enc.put_u32(v);
    }
}

fn put_opt_bool(enc: &mut Encoder, v: Option<bool>) {
    enc.put_bool(v.is_some());
    if let Some(v) = v {
        enc.put_bool(v);
    }
}

fn get_opt_u16(dec: &mut Decoder<'_>) -> Result<Option<u16>, WireError> {
    Ok(if dec.bool()? { Some(dec.u16()?) } else { None })
}

fn get_opt_u32(dec: &mut Decoder<'_>) -> Result<Option<u32>, WireError> {
    Ok(if dec.bool()? { Some(dec.u32()?) } else { None })
}

fn get_opt_bool(dec: &mut Decoder<'_>) -> Result<Option<bool>, WireError> {
    Ok(if dec.bool()? { Some(dec.bool()?) } else { None })
}

fn get_enum<T>(dec: &mut Decoder<'_>, from: fn(u8) -> Option<T>) -> Result<T, WireError> {
    from(dec.u8()?).ok_or(WireError::InvalidEnum)
}

pub(super) fn put_solve_transform_request(
    enc: &mut Encoder,
    r: &SolveTransformRequest,
) -> Result<(), WireError> {
    r.validate()?;
    enc.put_raw(r.slice_sha256.as_bytes());
    enc.put_u64(r.entry_va);
    enc.put_u8(r.mode.as_u8());
    put_count(enc, r.inputs.len());
    for input in &r.inputs {
        match input {
            SolveInputSpec::SymBuf { arg_idx, len } => {
                enc.put_u8(1);
                enc.put_u8(*arg_idx);
                enc.put_u16(*len);
            }
            SolveInputSpec::ConstU64 { arg_idx, val } => {
                enc.put_u8(2);
                enc.put_u8(*arg_idx);
                enc.put_u64(*val);
            }
            SolveInputSpec::ConstBuf { arg_idx, bytes } => {
                enc.put_u8(3);
                enc.put_u8(*arg_idx);
                enc.put_bytes(bytes, MAX_SOLVE_BUF_BYTES)?;
            }
        }
    }
    match &r.goal {
        SolveGoal::Auto => enc.put_u8(1),
        SolveGoal::RetEq(v) => {
            enc.put_u8(2);
            enc.put_u64(*v);
        }
        SolveGoal::RetNe(v) => {
            enc.put_u8(3);
            enc.put_u64(*v);
        }
        SolveGoal::OutBufEq { arg_idx, bytes } => {
            enc.put_u8(4);
            enc.put_u8(*arg_idx);
            enc.put_bytes(bytes, MAX_SOLVE_BUF_BYTES)?;
        }
    }
    enc.put_u32(r.max_steps);
    enc.put_u32(r.timeout_ms);
    Ok(())
}

pub(super) fn get_solve_transform_request(
    dec: &mut Decoder<'_>,
) -> Result<SolveTransformRequest, WireError> {
    let slice_sha256 = SliceSha256::from_bytes(dec.fixed::<32>()?);
    let entry_va = dec.u64()?;
    let mode = get_enum(dec, SolveMode::from_u8)?;
    let n = get_count(dec, MAX_SOLVE_INPUTS)?;
    let mut inputs = Vec::with_capacity(n);
    for _ in 0..n {
        inputs.push(match dec.u8()? {
            1 => SolveInputSpec::SymBuf {
                arg_idx: dec.u8()?,
                len: dec.u16()?,
            },
            2 => SolveInputSpec::ConstU64 {
                arg_idx: dec.u8()?,
                val: dec.u64()?,
            },
            3 => SolveInputSpec::ConstBuf {
                arg_idx: dec.u8()?,
                bytes: dec.bytes(MAX_SOLVE_BUF_BYTES)?,
            },
            t => return Err(WireError::UnknownTag(t)),
        });
    }
    let goal = match dec.u8()? {
        1 => SolveGoal::Auto,
        2 => SolveGoal::RetEq(dec.u64()?),
        3 => SolveGoal::RetNe(dec.u64()?),
        4 => SolveGoal::OutBufEq {
            arg_idx: dec.u8()?,
            bytes: dec.bytes(MAX_SOLVE_BUF_BYTES)?,
        },
        t => return Err(WireError::UnknownTag(t)),
    };
    let r = SolveTransformRequest {
        slice_sha256,
        entry_va,
        mode,
        inputs,
        goal,
        max_steps: dec.u32()?,
        timeout_ms: dec.u32()?,
    };
    r.validate()?;
    Ok(r)
}

pub(super) fn put_solve_transform_result(
    enc: &mut Encoder,
    r: &SolveTransformResult,
) -> Result<(), WireError> {
    r.validate()?;
    enc.put_u8(r.status.as_u8());
    enc.put_u8(r.unknown_reason.as_u8());
    put_count(enc, r.stages.len());
    for s in &r.stages {
        enc.put_u64(s.callee_va);
        enc.put_u8(s.kind.as_u8());
        enc.put_u16(s.in_bits);
        enc.put_u16(s.out_bits);
        put_opt_u16(enc, s.rank);
        enc.put_bool(s.invertible);
        enc.put_opt_u64(s.table_va);
        put_opt_u32(enc, s.table_len);
        put_opt_bool(enc, s.table_bijective);
        enc.put_opt_u64(s.target_va);
        enc.put_bytes(&s.target_bytes, MAX_SOLVE_BUF_BYTES)?;
        enc.put_u16(s.rounds);
        enc.put_u16(s.detail_code);
    }
    put_count(enc, r.solutions.len());
    for s in &r.solutions {
        enc.put_u8(s.arg_idx);
        enc.put_bytes(&s.bytes, MAX_SOLVE_BUF_BYTES)?;
    }
    enc.put_bool(r.verified_forward);
    enc.put_u32(r.insns_lifted);
    enc.put_u16(r.stages_inverted);
    enc.put_u32(r.elapsed_ms);
    Ok(())
}

pub(super) fn get_solve_transform_result(
    dec: &mut Decoder<'_>,
) -> Result<SolveTransformResult, WireError> {
    let status = get_enum(dec, SolveStatus::from_u8)?;
    let unknown_reason = get_enum(dec, SolveUnknownReason::from_u8)?;
    let n = get_count(dec, MAX_SOLVE_STAGES)?;
    let mut stages = Vec::with_capacity(n);
    for _ in 0..n {
        stages.push(TransformStage {
            callee_va: dec.u64()?,
            kind: get_enum(dec, StageKind::from_u8)?,
            in_bits: dec.u16()?,
            out_bits: dec.u16()?,
            rank: get_opt_u16(dec)?,
            invertible: dec.bool()?,
            table_va: dec.opt_u64()?,
            table_len: get_opt_u32(dec)?,
            table_bijective: get_opt_bool(dec)?,
            target_va: dec.opt_u64()?,
            target_bytes: dec.bytes(MAX_SOLVE_BUF_BYTES)?,
            rounds: dec.u16()?,
            detail_code: dec.u16()?,
        });
    }
    let n = get_count(dec, MAX_SOLVE_SOLUTIONS)?;
    let mut solutions = Vec::with_capacity(n);
    for _ in 0..n {
        solutions.push(SolvedArg {
            arg_idx: dec.u8()?,
            bytes: dec.bytes(MAX_SOLVE_BUF_BYTES)?,
        });
    }
    let r = SolveTransformResult {
        status,
        unknown_reason,
        stages,
        solutions,
        verified_forward: dec.bool()?,
        insns_lifted: dec.u32()?,
        stages_inverted: dec.u16()?,
        elapsed_ms: dec.u32()?,
    };
    r.validate()?;
    Ok(r)
}

pub(super) fn put_eval_fn_request(enc: &mut Encoder, r: &EvalFnRequest) -> Result<(), WireError> {
    r.validate()?;
    enc.put_raw(r.slice_sha256.as_bytes());
    enc.put_u64(r.entry_va);
    enc.put_u8(r.mode.as_u8());
    put_count(enc, r.args.len());
    for a in &r.args {
        match a {
            EvalArg::U64(v) => {
                enc.put_u8(1);
                enc.put_u64(*v);
            }
            EvalArg::Buf(b) => {
                enc.put_u8(2);
                enc.put_bytes(b, MAX_EVAL_BUF_BYTES)?;
            }
        }
    }
    put_count(enc, r.taps.len());
    for t in &r.taps {
        enc.put_u64(t.va);
        enc.put_u8(t.arg_idx);
        enc.put_u16(t.len);
    }
    put_count(enc, r.captures.len());
    for c in &r.captures {
        enc.put_u64(c.va);
        enc.put_u32(c.len);
    }
    enc.put_u64(r.max_insns);
    Ok(())
}

pub(super) fn get_eval_fn_request(dec: &mut Decoder<'_>) -> Result<EvalFnRequest, WireError> {
    let slice_sha256 = SliceSha256::from_bytes(dec.fixed::<32>()?);
    let entry_va = dec.u64()?;
    let mode = get_enum(dec, EvalMode::from_u8)?;
    let n = get_count(dec, MAX_EVAL_ARGS)?;
    let mut args = Vec::with_capacity(n);
    for _ in 0..n {
        args.push(match dec.u8()? {
            1 => EvalArg::U64(dec.u64()?),
            2 => EvalArg::Buf(dec.bytes(MAX_EVAL_BUF_BYTES)?),
            t => return Err(WireError::UnknownTag(t)),
        });
    }
    let n = get_count(dec, MAX_EVAL_TAPS)?;
    let mut taps = Vec::with_capacity(n);
    for _ in 0..n {
        taps.push(EvalTap {
            va: dec.u64()?,
            arg_idx: dec.u8()?,
            len: dec.u16()?,
        });
    }
    let n = get_count(dec, MAX_EVAL_CAPTURES)?;
    let mut captures = Vec::with_capacity(n);
    for _ in 0..n {
        captures.push(EvalCaptureRange {
            va: dec.u64()?,
            len: dec.u32()?,
        });
    }
    let r = EvalFnRequest {
        slice_sha256,
        entry_va,
        mode,
        args,
        taps,
        captures,
        max_insns: dec.u64()?,
    };
    r.validate()?;
    Ok(r)
}

pub(super) fn put_eval_fn_result(enc: &mut Encoder, r: &EvalFnResult) -> Result<(), WireError> {
    r.validate()?;
    enc.put_u8(r.status.as_u8());
    enc.put_u64(r.detail_va);
    enc.put_u64(r.ret);
    enc.put_u64(r.insns);
    put_count(enc, r.out_bufs.len());
    for (i, b) in &r.out_bufs {
        enc.put_u8(*i);
        enc.put_bytes(b, MAX_EVAL_BUF_BYTES)?;
    }
    put_count(enc, r.mem_diffs.len());
    for d in &r.mem_diffs {
        enc.put_u64(d.va);
        enc.put_bytes(&d.bytes, MAX_EVAL_CAPTURE_BYTES as usize)?;
    }
    put_count(enc, r.tap_hits.len());
    for h in &r.tap_hits {
        enc.put_u64(h.va);
        enc.put_u8(h.arg_idx);
        enc.put_bytes(&h.bytes, usize::from(MAX_EVAL_TAP_BYTES))?;
    }
    enc.put_bool(r.probe.is_some());
    if let Some(p) = &r.probe {
        enc.put_bool(p.is_affine_xor);
        enc.put_bytes(&p.keystream, MAX_EVAL_PROBE_BYTES)?;
        enc.put_bytes(&p.byte_influence_counts, MAX_EVAL_PROBE_BYTES)?;
    }
    Ok(())
}

pub(super) fn get_eval_fn_result(dec: &mut Decoder<'_>) -> Result<EvalFnResult, WireError> {
    let status = get_enum(dec, EvalStatus::from_u8)?;
    let detail_va = dec.u64()?;
    let ret = dec.u64()?;
    let insns = dec.u64()?;
    let n = get_count(dec, MAX_EVAL_OUT_BUFS)?;
    let mut out_bufs = Vec::with_capacity(n);
    for _ in 0..n {
        out_bufs.push((dec.u8()?, dec.bytes(MAX_EVAL_BUF_BYTES)?));
    }
    let n = get_count(dec, MAX_EVAL_MEM_DIFFS)?;
    let mut mem_diffs = Vec::with_capacity(n);
    for _ in 0..n {
        mem_diffs.push(EvalMemDiff {
            va: dec.u64()?,
            bytes: dec.bytes(MAX_EVAL_CAPTURE_BYTES as usize)?,
        });
    }
    let n = get_count(dec, MAX_EVAL_TAP_HITS)?;
    let mut tap_hits = Vec::with_capacity(n);
    for _ in 0..n {
        tap_hits.push(EvalTapHit {
            va: dec.u64()?,
            arg_idx: dec.u8()?,
            bytes: dec.bytes(usize::from(MAX_EVAL_TAP_BYTES))?,
        });
    }
    let probe = if dec.bool()? {
        Some(EvalProbeSummary {
            is_affine_xor: dec.bool()?,
            keystream: dec.bytes(MAX_EVAL_PROBE_BYTES)?,
            byte_influence_counts: dec.bytes(MAX_EVAL_PROBE_BYTES)?,
        })
    } else {
        None
    };
    let r = EvalFnResult {
        status,
        detail_va,
        ret,
        insns,
        out_bufs,
        mem_diffs,
        tap_hits,
        probe,
    };
    r.validate()?;
    Ok(r)
}

impl WireCodec for SolveTransformRequest {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        put_solve_transform_request(enc, self)
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        get_solve_transform_request(dec)
    }
}

impl WireCodec for SolveTransformResult {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        put_solve_transform_result(enc, self)
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        get_solve_transform_result(dec)
    }
}

impl WireCodec for EvalFnRequest {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        put_eval_fn_request(enc, self)
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        get_eval_fn_request(dec)
    }
}

impl WireCodec for EvalFnResult {
    fn encode_body(&self, enc: &mut Encoder) -> Result<(), WireError> {
        put_eval_fn_result(enc, self)
    }

    fn decode_body(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        get_eval_fn_result(dec)
    }
}

#[cfg(test)]
mod tests;
