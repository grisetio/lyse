#![deny(unsafe_op_in_unsafe_fn)]

//! Zone 2B verification coordinator: validates inputs, recomputes `slice_sha256`
//! and `fn_content_hash` v1 (INV-2B-7), dispatches `bytes` mode (§7.4), or spawns
//! the three isolated `equiv` processes (`target-emu`, `candidate-emu`, `harness`)
//! per INV-2B-5 and INV-2B-6.

use std::fs::File;
use std::io::{self, BufReader, BufWriter};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use lyse_proto::attest::{
    AssumptionCode, BlockCoverage, CheckMode, DataModel, InconclusiveReason, TargetArchAbi,
    TargetTriple, Verdict,
};
use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::claim::{ClaimValue, ImplClaimValue};
use lyse_proto::id::{FnContentHash, FnHashAlg, FnId, Sha256};
use lyse_proto::wire::TypedVerdict;

use crate::abi::STUB_TRAMPOLINE_BASE;
use crate::binary::{ParsedTarget, parse_target_slice};
use crate::bytes_mode::{check_const_bytes, check_impl_bytes};
use crate::compile::{CompileError, compile_candidate_object, relocate_candidate_object};
use crate::dictionary::root_dictionary;
use crate::harness::{FD_CAND_RX, FD_CAND_TX, FD_TARGET_RX, FD_TARGET_TX};
use crate::ipc::{
    EmuInit, EmuReady, EmuRole, HarnessInit, HarnessResult, LoadedStub, read_ipc_frame,
    write_ipc_frame,
};

/// Default per-case instruction budget for `icicle-vm` emulation, shared by the root function
/// and every in-binary callee it reaches.
pub const DEFAULT_INSN_BUDGET: u64 = 100_000;

/// Maximum call nesting below the root function in `target-emu` closure mode.
pub const MAX_CLOSURE_CALL_DEPTH: u32 = 32;

/// Runtime configuration for `w-verify`.
#[derive(Debug, Clone)]
pub struct VerifierConfig {
    /// Directory containing `x86/data/languages/x86.ldefs` and
    /// `AARCH64/data/languages/AARCH64.ldefs` (e.g. `$GHIDRA_SRC/Ghidra/Processors`).
    pub sleigh_processors_dir: PathBuf,
    /// Optional explicit path to `clang`.
    pub clang_path: Option<PathBuf>,
    /// Optional scratch directory for temporary candidate `.c`/`.o` files.
    pub scratch_dir: Option<PathBuf>,
    /// Optional explicit path to the `w-verify` executable used to spawn child roles.
    pub worker_exe: Option<PathBuf>,
    /// Maximum emulated instructions per test case before `BudgetExhausted`.
    pub insn_budget: u64,
    /// Skip `lyse-jail` lockdown (for test harnesses only).
    pub no_jail_for_test: bool,
}

impl Default for VerifierConfig {
    fn default() -> Self {
        Self {
            sleigh_processors_dir: default_sleigh_processors_dir(),
            clang_path: None,
            scratch_dir: None,
            worker_exe: None,
            insn_budget: DEFAULT_INSN_BUDGET,
            no_jail_for_test: false,
        }
    }
}

/// Resolve the default Ghidra SLEIGH processors directory from environment variables.
pub fn default_sleigh_processors_dir() -> PathBuf {
    if let Ok(p) = std::env::var("LYSE_SLEIGH_DIR")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    if let Ok(p) = std::env::var("GHIDRA_SRC")
        && !p.is_empty()
    {
        return PathBuf::from(p).join("Ghidra/Processors");
    }
    PathBuf::from("/usr/share/lyse/sleigh/Ghidra/Processors")
}

/// Request parameters matching `WorkerRequest::VerifyCheck`.
#[derive(Debug, Clone)]
pub struct VerifyRequest {
    pub nonce: [u8; 32],
    pub seed: [u8; 32],
    pub fn_id: FnId,
    pub expected_fn_hash: FnContentHash,
    pub mode: CheckMode,
    pub claim_value: ClaimValue,
    pub min_block_coverage_bps: u32,
    pub max_cases: u32,
}

#[derive(Debug)]
pub enum VerifyError {
    InvalidClaim(String),
    /// The sample or its slice does not parse or load.
    Binary(String),
    /// `clang` is missing or cannot be started.
    ClangUnavailable(String),
    /// The pinned `ld.lld` is missing.
    LldUnavailable(String),
    /// A SLEIGH / `icicle-vm` emulator failed to initialize.
    EmuInit(String),
    ProcessSpawn(String),
    Ipc(String),
}

/// `TypedError::detail` of the `WorkerFailed` error `w-verify` reports for each
/// [`VerifyError`] class.
pub mod verify_detail {
    /// The claim failed validation before any work ran.
    pub const INVALID_CLAIM: u64 = 1;
    /// SLEIGH / `icicle-vm` emulator initialization.
    pub const EMU_INIT: u64 = 10;
    /// `clang` missing or failed to start.
    pub const CLANG: u64 = 11;
    /// The pinned `ld.lld` is missing.
    pub const LLD: u64 = 12;
    /// The sample or slice failed to parse or load.
    pub const BINARY: u64 = 13;
    /// Process spawn, pipe, or IPC failure.
    pub const IO: u64 = 14;
}

impl VerifyError {
    /// The [`verify_detail`] code of this error.
    pub fn detail_code(&self) -> u64 {
        match self {
            Self::InvalidClaim(_) => verify_detail::INVALID_CLAIM,
            Self::EmuInit(_) => verify_detail::EMU_INIT,
            Self::ClangUnavailable(_) => verify_detail::CLANG,
            Self::LldUnavailable(_) => verify_detail::LLD,
            Self::Binary(_) => verify_detail::BINARY,
            Self::ProcessSpawn(_) | Self::Ipc(_) => verify_detail::IO,
        }
    }
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidClaim(s) => write!(f, "invalid claim: {s}"),
            Self::Binary(s) => write!(f, "binary error: {s}"),
            Self::ClangUnavailable(s) => write!(f, "clang unavailable: {s}"),
            Self::LldUnavailable(s) => write!(f, "ld.lld unavailable: {s}"),
            Self::EmuInit(s) => write!(f, "emulator init error: {s}"),
            Self::ProcessSpawn(s) => write!(f, "process spawn error: {s}"),
            Self::Ipc(s) => write!(f, "ipc error: {s}"),
        }
    }
}

impl std::error::Error for VerifyError {}

fn default_unsupported_abi() -> TargetArchAbi {
    TargetArchAbi {
        triple: TargetTriple::X86_64LinuxGnu,
        data_model: DataModel::Lp64,
    }
}

/// Execute a complete Zone 2B `VerifyCheck` request against immutable `sample_bytes`.
pub fn run_verify_check(
    config: &VerifierConfig,
    sample_bytes: &[u8],
    req: &VerifyRequest,
) -> Result<TypedVerdict, VerifyError> {
    req.claim_value
        .validate()
        .map_err(|e| VerifyError::InvalidClaim(e.to_string()))?;

    let target = parse_target_slice(sample_bytes, req.fn_id.slice_id)
        .map_err(|e| VerifyError::Binary(e.to_string()))?;

    let (Some(isa), Some(arch_abi)) = (target.isa, target.arch_abi) else {
        return Ok(TypedVerdict {
            nonce: req.nonce,
            slice_sha256: target.slice_sha256,
            fn_content_hash: req.expected_fn_hash,
            target_arch_abi: default_unsupported_abi(),
            coverage: BlockCoverage {
                hit_blocks: 0,
                total_blocks: 0,
            },
            cases_run: 0,
            unsupported_insns: 0,
            fp_simd_insns: 0,
            unstubbed_calls: 0,
            budget_exhausted: false,
            assumptions: Vec::new(),
            verdict: Verdict::Unsupported,
            fail_feedback: None,
        });
    };

    match (req.mode, &req.claim_value) {
        (CheckMode::Bytes, ClaimValue::Const(const_val)) => {
            Ok(check_const_bytes(req.nonce, &target, arch_abi, const_val))
        }
        (CheckMode::Bytes, ClaimValue::Impl(impl_val)) => {
            let Some((func, recomputed_hash)) = target.analyze_function(req.fn_id.entry_va) else {
                return Ok(fn_hash_mismatch_verdict(
                    req.nonce,
                    &target,
                    arch_abi,
                    FnContentHash {
                        alg: FnHashAlg::LyseFnHashV1,
                        hash: Sha256::ZERO,
                    },
                ));
            };
            if !fn_hash_matches_expected(req.expected_fn_hash, recomputed_hash) {
                return Ok(fn_hash_mismatch_verdict(
                    req.nonce,
                    &target,
                    arch_abi,
                    recomputed_hash,
                ));
            }
            check_impl_bytes(
                req.nonce,
                &target,
                isa,
                arch_abi,
                req.fn_id.entry_va,
                func.span(),
                recomputed_hash,
                impl_val,
                config.clang_path.as_deref(),
                config.scratch_dir.as_deref(),
            )
        }
        (CheckMode::Equiv, ClaimValue::Impl(impl_val)) => {
            run_equiv_check(config, &target, arch_abi, req, impl_val)
        }
        _ => Ok(TypedVerdict {
            nonce: req.nonce,
            slice_sha256: target.slice_sha256,
            fn_content_hash: req.expected_fn_hash,
            target_arch_abi: arch_abi,
            coverage: BlockCoverage {
                hit_blocks: 0,
                total_blocks: 0,
            },
            cases_run: 0,
            unsupported_insns: 0,
            fp_simd_insns: 0,
            unstubbed_calls: 0,
            budget_exhausted: false,
            assumptions: Vec::new(),
            verdict: Verdict::Unsupported,
            fail_feedback: None,
        }),
    }
}

/// Enforce `INV-2B-7` when a non-zero `expected_fn_hash` is provided.
///
/// When `expected.hash == Sha256::ZERO` (first verification of a claim or
/// post-refinement re-check where `lyse-trustd` requests fresh binding under
/// `INV-ID-3`), mismatch rejection is skipped and the recomputed hash is always
/// returned in `TypedVerdict::fn_content_hash`.
fn fn_hash_matches_expected(expected: FnContentHash, recomputed: FnContentHash) -> bool {
    expected.hash == Sha256::ZERO || recomputed == expected
}

fn fn_hash_mismatch_verdict(
    nonce: [u8; 32],
    target: &ParsedTarget,
    arch_abi: TargetArchAbi,
    recomputed_hash: FnContentHash,
) -> TypedVerdict {
    TypedVerdict {
        nonce,
        slice_sha256: target.slice_sha256,
        fn_content_hash: recomputed_hash,
        target_arch_abi: arch_abi,
        coverage: BlockCoverage {
            hit_blocks: 0,
            total_blocks: 0,
        },
        cases_run: 0,
        unsupported_insns: 0,
        fp_simd_insns: 0,
        unstubbed_calls: 0,
        budget_exhausted: false,
        assumptions: Vec::new(),
        verdict: Verdict::Inconclusive(InconclusiveReason::FnHashMismatch),
        fail_feedback: None,
    }
}

/// How a candidate that did not build is reported (INV-ATT-5).
///
/// A missing `clang` is a broken verifier, not a property of the claim, so it is
/// an error. Every other build failure is `Inconclusive`: the claim was never
/// run, so it neither passed nor failed, and nothing from clang's diagnostics
/// (which quote the source and may name target symbols) reaches the verdict.
pub(crate) fn candidate_failure_reason(e: CompileError) -> Result<InconclusiveReason, VerifyError> {
    match e {
        CompileError::ClangNotFound(s) => Err(VerifyError::ClangUnavailable(s)),
        CompileError::UnsupportedRelocation(_) => Ok(InconclusiveReason::RelocError),
        CompileError::DisallowedSource(_)
        | CompileError::CompileFailed(_)
        | CompileError::ObjectParseFailed(_)
        | CompileError::NoFunctionFound => Ok(InconclusiveReason::CompileError),
    }
}

/// The verdict for a candidate that could not be compiled or relocated: no case
/// ran, no feedback.
fn candidate_rejected_verdict(
    nonce: [u8; 32],
    target: &ParsedTarget,
    arch_abi: TargetArchAbi,
    recomputed_hash: FnContentHash,
    total_blocks: u32,
    assumptions: Vec<AssumptionCode>,
    reason: InconclusiveReason,
) -> TypedVerdict {
    TypedVerdict {
        nonce,
        slice_sha256: target.slice_sha256,
        fn_content_hash: recomputed_hash,
        target_arch_abi: arch_abi,
        coverage: BlockCoverage {
            hit_blocks: 0,
            total_blocks,
        },
        cases_run: 0,
        unsupported_insns: 0,
        fp_simd_insns: 0,
        unstubbed_calls: 0,
        budget_exhausted: false,
        assumptions,
        verdict: Verdict::Inconclusive(reason),
        fail_feedback: None,
    }
}

fn build_equiv_assumptions(
    format_isa: TargetFormatIsa,
    claim: &ImplClaimValue,
) -> Vec<AssumptionCode> {
    // Integer SIMD executes under its SLEIGH semantics, so no `NoSimd` assumption is made;
    // floating-point p-code still ends a case (`NoFloatingPoint`).
    let mut a = vec![
        AssumptionCode::BoundedCorpus,
        AssumptionCode::NoFloatingPoint,
        AssumptionCode::SingleThreaded,
        AssumptionCode::DeterministicMemory,
    ];
    if !claim.stub_spec.is_empty() {
        a.push(AssumptionCode::StubbedExternals);
    }
    if !claim.input_domain.is_empty() {
        a.push(AssumptionCode::ConstrainedInputDomain);
    }
    if format_isa == TargetFormatIsa::MachoArm64e {
        a.push(AssumptionCode::PacIgnored);
    }
    if format_isa == TargetFormatIsa::PeX86_64 {
        a.push(AssumptionCode::AbiSubset);
    }
    a.sort();
    a.dedup();
    a
}

fn run_equiv_check(
    config: &VerifierConfig,
    target: &ParsedTarget,
    arch_abi: TargetArchAbi,
    req: &VerifyRequest,
    claim: &ImplClaimValue,
) -> Result<TypedVerdict, VerifyError> {
    // Step 1: Recompute `fn_content_hash` v1 with `lyse-disasm` (INV-2B-7).
    let Some((func, recomputed_hash)) = target.analyze_function(req.fn_id.entry_va) else {
        return Ok(fn_hash_mismatch_verdict(
            req.nonce,
            target,
            arch_abi,
            FnContentHash {
                alg: FnHashAlg::LyseFnHashV1,
                hash: Sha256::ZERO,
            },
        ));
    };
    if !fn_hash_matches_expected(req.expected_fn_hash, recomputed_hash) {
        return Ok(fn_hash_mismatch_verdict(
            req.nonce,
            target,
            arch_abi,
            recomputed_hash,
        ));
    }

    let assumptions = build_equiv_assumptions(target.format_isa, claim);
    let total_blocks = func.blocks.len() as u32;

    // Step 2: Compile candidate C source for the exact target triple & data model (INV-2B-5).
    let obj_bytes = match compile_candidate_object(
        &claim.source,
        arch_abi,
        config.clang_path.as_deref(),
        config.scratch_dir.as_deref(),
    ) {
        Ok(b) => b,
        Err(e) => {
            return Ok(candidate_rejected_verdict(
                req.nonce,
                target,
                arch_abi,
                recomputed_hash,
                total_blocks,
                assumptions,
                candidate_failure_reason(e)?,
            ));
        }
    };

    // Step 3: Relocate candidate `.o` at a disjoint VA range (INV-2B-6).
    let relocated = match relocate_candidate_object(
        &obj_bytes,
        &target.candidate_data_segments,
        &claim.stub_spec,
    ) {
        Ok(r) => r,
        Err(_) => {
            return Ok(candidate_rejected_verdict(
                req.nonce,
                target,
                arch_abi,
                recomputed_hash,
                total_blocks,
                assumptions,
                InconclusiveReason::RelocError,
            ));
        }
    };

    // Build target and candidate stub tables.
    let mut target_stubs = Vec::with_capacity(claim.stub_spec.len());
    let mut cand_stubs = Vec::with_capacity(claim.stub_spec.len());
    for (idx, st) in claim.stub_spec.iter().enumerate() {
        let Some(tva) = target.resolve_stub_target(st.target) else {
            return Ok(TypedVerdict {
                nonce: req.nonce,
                slice_sha256: target.slice_sha256,
                fn_content_hash: recomputed_hash,
                target_arch_abi: arch_abi,
                coverage: BlockCoverage {
                    hit_blocks: 0,
                    total_blocks,
                },
                cases_run: 0,
                unsupported_insns: 0,
                fp_simd_insns: 0,
                unstubbed_calls: 1,
                budget_exhausted: false,
                assumptions,
                verdict: Verdict::Inconclusive(InconclusiveReason::UnstubbedCall),
                fail_feedback: None,
            });
        };
        target_stubs.push(LoadedStub {
            va: tva,
            arity: st.arity,
            behavior: st.behavior,
        });
        cand_stubs.push(LoadedStub {
            va: STUB_TRAMPOLINE_BASE + (idx as u64) * 0x1000,
            arity: st.arity,
            behavior: st.behavior,
        });
    }

    // Coverage is anchored on the root function's blocks (switch case blocks included, via the
    // jump tables recovered from `data_regions`); execution may run through the whole closure.
    let target_blocks: Vec<u64> = func.blocks.iter().map(|b| b.start_va).collect();

    let mut sorted_domain = claim.input_domain.clone();
    sorted_domain.sort_by_key(|d| d.param_index);
    let input_param_types = sorted_domain
        .iter()
        .map(|d| d.param_type)
        .collect::<Vec<_>>();

    let sleigh_dir = config
        .sleigh_processors_dir
        .to_str()
        .ok_or_else(|| VerifyError::EmuInit("non-UTF-8 sleigh_processors_dir".into()))?
        .to_string();

    // Target emulator init: receives target code + data, ZERO seed, ZERO candidate.
    let target_init = EmuInit {
        role: EmuRole::Target,
        target_arch_abi: arch_abi,
        sleigh_processors_dir: sleigh_dir.clone(),
        entry_va: req.fn_id.entry_va,
        segments: target.target_segments.clone(),
        stubs: target_stubs,
        target_blocks,
        closure_code_ranges: target.closure_code_ranges.clone(),
        max_call_depth: MAX_CLOSURE_CALL_DEPTH,
        input_param_types: input_param_types.clone(),
        insn_budget: config.insn_budget,
    };

    // Candidate emulator init (INV-2B-5, INV-2B-6):
    // Maps ONLY target non-executable data segments + relocated candidate `.o`.
    // NEVER receives target executable segments, seed, or target outputs!
    let mut cand_segments = target.candidate_data_segments.clone();
    cand_segments.extend(relocated.segments);
    let cand_init = EmuInit {
        role: EmuRole::Candidate,
        target_arch_abi: arch_abi,
        sleigh_processors_dir: sleigh_dir,
        entry_va: relocated.entry_va,
        segments: cand_segments,
        stubs: cand_stubs,
        target_blocks: Vec::new(),
        closure_code_ranges: Vec::new(),
        max_call_depth: 0,
        input_param_types,
        insn_budget: config.insn_budget,
    };

    let harness_init = HarnessInit {
        seed: req.seed,
        input_domain: claim.input_domain.clone(),
        max_cases: req.max_cases,
        min_block_coverage_bps: req.min_block_coverage_bps,
        total_blocks,
        base_assumptions: assumptions.clone(),
        dictionary: root_dictionary(&func),
    };

    let exe = resolve_worker_exe(config.worker_exe.as_deref())?;
    let hres = run_three_process_equiv(
        &exe,
        config.no_jail_for_test,
        &target_init,
        &cand_init,
        &harness_init,
    )?;

    Ok(TypedVerdict {
        nonce: req.nonce,
        slice_sha256: target.slice_sha256,
        fn_content_hash: recomputed_hash,
        target_arch_abi: arch_abi,
        coverage: hres.coverage,
        cases_run: hres.cases_run,
        unsupported_insns: hres.unsupported_insns,
        fp_simd_insns: hres.fp_simd_insns,
        unstubbed_calls: hres.unstubbed_calls,
        budget_exhausted: hres.budget_exhausted,
        assumptions,
        verdict: hres.verdict,
        fail_feedback: hres.fail_feedback,
    })
}

fn resolve_worker_exe(explicit: Option<&Path>) -> Result<PathBuf, VerifyError> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    std::env::current_exe()
        .map_err(|e| VerifyError::ProcessSpawn(format!("current_exe failed: {e}")))
}

fn create_cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0i32; 2];
    // Safety: `fds` is a valid 2-element array for `pipe(2)`.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    for fd in fds {
        // Safety: newly created valid pipe descriptor.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            return Err(err);
        }
    }
    // Safety: ownership transferred into `OwnedFd`.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn spawn_emulator_child(
    exe: &Path,
    role_flag: &str,
    no_jail_for_test: bool,
    stdin_fd: OwnedFd,
    stdout_fd: OwnedFd,
) -> Result<Child, VerifyError> {
    let mut cmd = Command::new(exe);
    cmd.arg("--role").arg(role_flag);
    if no_jail_for_test {
        cmd.arg("--no-jail-for-test");
    }
    cmd.stdin(Stdio::from(stdin_fd))
        .stdout(Stdio::from(stdout_fd))
        .stderr(Stdio::null());
    cmd.spawn()
        .map_err(|e| VerifyError::ProcessSpawn(format!("failed to spawn {role_flag}: {e}")))
}

fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Spawn `target-emu`, `candidate-emu`, and `harness` as three separate OS processes
/// connected exclusively by anonymous pipes (INV-2B-5, INV-2B-6).
fn run_three_process_equiv(
    exe: &Path,
    no_jail_for_test: bool,
    target_init: &EmuInit,
    cand_init: &EmuInit,
    harness_init: &HarnessInit,
) -> Result<HarnessResult, VerifyError> {
    let (h2t_r, h2t_w) =
        create_cloexec_pipe().map_err(|e| VerifyError::ProcessSpawn(format!("pipe h2t: {e}")))?;
    let (t2h_r, t2h_w) =
        create_cloexec_pipe().map_err(|e| VerifyError::ProcessSpawn(format!("pipe t2h: {e}")))?;
    let (h2c_r, h2c_w) =
        create_cloexec_pipe().map_err(|e| VerifyError::ProcessSpawn(format!("pipe h2c: {e}")))?;
    let (c2h_r, c2h_w) =
        create_cloexec_pipe().map_err(|e| VerifyError::ProcessSpawn(format!("pipe c2h: {e}")))?;

    let mut target_child = spawn_emulator_child(exe, "target-emu", no_jail_for_test, h2t_r, t2h_w)?;
    let mut cand_child =
        match spawn_emulator_child(exe, "candidate-emu", no_jail_for_test, h2c_r, c2h_w) {
            Ok(c) => c,
            Err(e) => {
                kill_and_reap(&mut target_child);
                return Err(e);
            }
        };

    // Wrap the coordinator's ends of the emulator pipes in `File`s to send `EmuInit`
    // and verify `EmuReady` before handing the raw descriptors to `harness`.
    let mut h2t_w_file = File::from(h2t_w);
    let mut t2h_r_file = File::from(t2h_r);
    let mut h2c_w_file = File::from(h2c_w);
    let mut c2h_r_file = File::from(c2h_r);

    let init_both = (|| -> Result<(), VerifyError> {
        write_ipc_frame(&mut h2t_w_file, &target_init.encode())
            .map_err(|e| VerifyError::Ipc(format!("write TargetInit: {e}")))?;
        write_ipc_frame(&mut h2c_w_file, &cand_init.encode())
            .map_err(|e| VerifyError::Ipc(format!("write CandidateInit: {e}")))?;

        let t_ready_bytes = read_ipc_frame(&mut t2h_r_file)
            .map_err(|e| VerifyError::Ipc(format!("read target EmuReady: {e}")))?
            .ok_or_else(|| VerifyError::EmuInit("target-emu exited during init".into()))?;
        match EmuReady::decode(&t_ready_bytes)
            .map_err(|e| VerifyError::Ipc(format!("decode target EmuReady: {e}")))?
        {
            EmuReady::Ok => {}
            EmuReady::Err(msg) => {
                return Err(VerifyError::EmuInit(format!("target-emu: {msg}")));
            }
        }

        let c_ready_bytes = read_ipc_frame(&mut c2h_r_file)
            .map_err(|e| VerifyError::Ipc(format!("read candidate EmuReady: {e}")))?
            .ok_or_else(|| VerifyError::EmuInit("candidate-emu exited during init".into()))?;
        match EmuReady::decode(&c_ready_bytes)
            .map_err(|e| VerifyError::Ipc(format!("decode candidate EmuReady: {e}")))?
        {
            EmuReady::Ok => {}
            EmuReady::Err(msg) => {
                return Err(VerifyError::EmuInit(format!("candidate-emu: {msg}")));
            }
        }
        Ok(())
    })();

    if let Err(e) = init_both {
        drop(h2t_w_file);
        drop(t2h_r_file);
        drop(h2c_w_file);
        drop(c2h_r_file);
        kill_and_reap(&mut target_child);
        kill_and_reap(&mut cand_child);
        return Err(e);
    }

    // Spawn the seeded `harness` process, atomically wiring the 4 emulator pipes
    // onto FDs 3..=6 inside `pre_exec` so parallel invocations never race.
    let src_fds = [
        h2t_w_file.as_raw_fd(),
        t2h_r_file.as_raw_fd(),
        h2c_w_file.as_raw_fd(),
        c2h_r_file.as_raw_fd(),
    ];
    let dst_fds = [FD_TARGET_TX, FD_TARGET_RX, FD_CAND_TX, FD_CAND_RX];

    let mut harness_cmd = Command::new(exe);
    harness_cmd.arg("--role").arg("harness");
    if no_jail_for_test {
        harness_cmd.arg("--no-jail-for-test");
    }
    harness_cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    // Safety: `pre_exec` runs only async-signal-safe `fcntl`/`dup2`/`close` syscalls
    // between `fork` and `execve` in the child process.
    unsafe {
        harness_cmd.pre_exec(move || {
            let mut tmps = [0i32; 4];
            for (i, &src) in src_fds.iter().enumerate() {
                let t = libc::fcntl(src, libc::F_DUPFD_CLOEXEC, 10);
                if t < 0 {
                    return Err(io::Error::last_os_error());
                }
                tmps[i] = t;
            }
            for i in 0..4 {
                if libc::dup2(tmps[i], dst_fds[i]) < 0 {
                    return Err(io::Error::last_os_error());
                }
                libc::close(tmps[i]);
            }
            Ok(())
        });
    }

    let mut harness_child = match harness_cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            drop(h2t_w_file);
            drop(t2h_r_file);
            drop(h2c_w_file);
            drop(c2h_r_file);
            kill_and_reap(&mut target_child);
            kill_and_reap(&mut cand_child);
            return Err(VerifyError::ProcessSpawn(format!(
                "failed to spawn harness: {e}"
            )));
        }
    };

    // Close parent's copies of the 4 emulator pipes so EOF propagates cleanly
    // when `harness` finishes!
    drop(h2t_w_file);
    drop(t2h_r_file);
    drop(h2c_w_file);
    drop(c2h_r_file);

    let run_harness = (|| -> Result<HarnessResult, VerifyError> {
        let h_stdin = harness_child
            .stdin
            .take()
            .ok_or_else(|| VerifyError::Ipc("missing harness stdin".into()))?;
        let h_stdout = harness_child
            .stdout
            .take()
            .ok_or_else(|| VerifyError::Ipc("missing harness stdout".into()))?;

        {
            let mut w = BufWriter::new(h_stdin);
            write_ipc_frame(&mut w, &harness_init.encode())
                .map_err(|e| VerifyError::Ipc(format!("write HarnessInit: {e}")))?;
        }

        let mut r = BufReader::new(h_stdout);
        let res_bytes = read_ipc_frame(&mut r)
            .map_err(|e| VerifyError::Ipc(format!("read HarnessResult: {e}")))?
            .ok_or_else(|| VerifyError::Ipc("harness closed stdout without result".into()))?;
        HarnessResult::decode(&res_bytes)
            .map_err(|e| VerifyError::Ipc(format!("decode HarnessResult: {e}")))
    })();

    let harness_status = harness_child.wait();
    let _ = target_child.wait();
    let _ = cand_child.wait();

    match (run_harness, harness_status) {
        (Ok(res), Ok(st)) if st.success() => Ok(res),
        (Ok(_), Ok(st)) => Err(VerifyError::Ipc(format!("harness exited with {st}"))),
        (Err(e), _) => {
            kill_and_reap(&mut harness_child);
            kill_and_reap(&mut target_child);
            kill_and_reap(&mut cand_child);
            Err(e)
        }
        (Ok(_), Err(e)) => Err(VerifyError::Ipc(format!("wait harness failed: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_build_failures_map_to_typed_reasons() {
        let reason = |e| candidate_failure_reason(e).ok();
        assert!(matches!(
            candidate_failure_reason(CompileError::ClangNotFound("x".into())),
            Err(VerifyError::ClangUnavailable(_))
        ));
        for e in [
            CompileError::DisallowedSource("x".into()),
            CompileError::CompileFailed("x".into()),
            CompileError::ObjectParseFailed("x".into()),
            CompileError::NoFunctionFound,
        ] {
            assert_eq!(reason(e), Some(InconclusiveReason::CompileError));
        }
        assert_eq!(
            reason(CompileError::UnsupportedRelocation("x".into())),
            Some(InconclusiveReason::RelocError)
        );
    }

    #[test]
    fn each_error_class_has_its_own_detail_code() {
        let errs = [
            VerifyError::InvalidClaim("x".into()),
            VerifyError::EmuInit("x".into()),
            VerifyError::ClangUnavailable("x".into()),
            VerifyError::LldUnavailable("x".into()),
            VerifyError::Binary("x".into()),
            VerifyError::Ipc("x".into()),
        ];
        let codes: Vec<u64> = errs.iter().map(VerifyError::detail_code).collect();
        assert_eq!(codes, [1, 10, 11, 12, 13, 14]);
        assert_eq!(VerifyError::ProcessSpawn("x".into()).detail_code(), 14);
    }
}
