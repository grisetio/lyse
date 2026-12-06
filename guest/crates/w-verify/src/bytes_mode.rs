#![forbid(unsafe_code)]

//! Wave 1 `check --mode bytes` verification (§7.4).
//!
//! - `const` claims: resolves VA range in the target's mapped segments, compares
//!   exact bytes, computes `range-v1` SHA-256, sets `coverage = 0/0`.
//! - `impl` claims: compiles candidate C source via `clang`, extracts compiled
//!   function bytes and relocation ranges via `object`, zeroes relocated operand
//!   fields on both sides, and checks exact byte equality.

use std::path::Path;

use lyse_disasm::{Isa, decoder_for};
use lyse_proto::attest::{
    AssumptionCode, BlockCoverage, FailFeedback, ObservableKind, TargetArchAbi, Verdict,
};
use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::claim::{ConstClaimValue, ImplClaimValue};
use lyse_proto::id::{FnContentHash, Sha256};
use lyse_proto::wire::TypedVerdict;

use crate::binary::ParsedTarget;
use crate::compile::{compile_candidate_object, extract_candidate_function_bytes};

/// Execute `check --mode bytes` for a `const` claim (§7.4).
pub fn check_const_bytes(
    nonce: [u8; 32],
    target: &ParsedTarget,
    arch_abi: TargetArchAbi,
    claim: &ConstClaimValue,
) -> TypedVerdict {
    let mut assumptions = Vec::new();
    if target.format_isa == TargetFormatIsa::PeX86_64 {
        assumptions.push(AssumptionCode::ConstOnly);
    }

    let actual = match target.read_va_bytes(claim.va, claim.len) {
        Ok(bytes) => bytes,
        Err(_) => {
            return TypedVerdict {
                nonce,
                slice_sha256: target.slice_sha256,
                fn_content_hash: FnContentHash::compute_range_v1(&[]),
                target_arch_abi: arch_abi,
                coverage: BlockCoverage {
                    hit_blocks: 0,
                    total_blocks: 0,
                },
                cases_run: 1,
                unsupported_insns: 0,
                fp_simd_insns: 0,
                unstubbed_calls: 0,
                budget_exhausted: false,
                assumptions,
                verdict: Verdict::Fail,
                fail_feedback: Some(FailFeedback {
                    diverging_input: claim.va.to_le_bytes().to_vec(),
                    observable: ObservableKind::OutBuffer,
                    target_pc: claim.va,
                }),
            };
        }
    };

    let range_hash = FnContentHash::compute_range_v1(&actual);

    if actual == claim.bytes {
        TypedVerdict {
            nonce,
            slice_sha256: target.slice_sha256,
            fn_content_hash: range_hash,
            target_arch_abi: arch_abi,
            coverage: BlockCoverage {
                hit_blocks: 0,
                total_blocks: 0,
            },
            cases_run: 1,
            unsupported_insns: 0,
            fp_simd_insns: 0,
            unstubbed_calls: 0,
            budget_exhausted: false,
            assumptions,
            verdict: Verdict::Pass,
            fail_feedback: None,
        }
    } else {
        // Stingy failure feedback (INV-ATT-5): report ONLY the offset of the first
        // mismatching byte, NEVER the actual target bytes!
        let first_diff = actual
            .iter()
            .zip(claim.bytes.iter())
            .position(|(a, b)| a != b)
            .unwrap_or(0) as u64;
        TypedVerdict {
            nonce,
            slice_sha256: target.slice_sha256,
            fn_content_hash: range_hash,
            target_arch_abi: arch_abi,
            coverage: BlockCoverage {
                hit_blocks: 0,
                total_blocks: 0,
            },
            cases_run: 1,
            unsupported_insns: 0,
            fp_simd_insns: 0,
            unstubbed_calls: 0,
            budget_exhausted: false,
            assumptions,
            verdict: Verdict::Fail,
            fail_feedback: Some(FailFeedback {
                diverging_input: first_diff.to_le_bytes().to_vec(),
                observable: ObservableKind::OutBuffer,
                target_pc: claim.va.saturating_add(first_diff),
            }),
        }
    }
}

/// Mask operand bytes covered by `reloc_ranges` in both `cand` and `target` (§7.4).
fn mask_relocations_in_place(
    isa: Isa,
    entry_va: u64,
    cand: &mut [u8],
    target: &mut [u8],
    reloc_ranges: &[(usize, usize)],
) {
    let dec = decoder_for(isa);
    for &(off, len) in reloc_ranges {
        match isa {
            Isa::X86_64 => {
                let end = off.saturating_add(len).min(cand.len()).min(target.len());
                if off < end {
                    cand[off..end].fill(0);
                    target[off..end].fill(0);
                }
            }
            Isa::Aarch64 => {
                // On AArch64, relocations patch operand bitfields inside a 4-byte
                // instruction word; use `lyse-disasm`'s relocation mask to zero only
                // the operand bits while keeping the opcode bits intact.
                let insn_off = off & !3;
                if insn_off + 4 <= cand.len() && insn_off + 4 <= target.len() {
                    let lo = off - insn_off;
                    let hi = (lo + len).min(4);
                    let mut c_insn = dec.decode(entry_va + insn_off as u64, &cand[insn_off..insn_off + 4]);
                    let mut t_insn =
                        dec.decode(entry_va + insn_off as u64, &target[insn_off..insn_off + 4]);
                    dec.mask_relocation(&mut c_insn, lo, hi);
                    dec.mask_relocation(&mut t_insn, lo, hi);
                    let c_norm = c_insn.normalized();
                    let t_norm = t_insn.normalized();
                    cand[insn_off..insn_off + 4].copy_from_slice(&c_norm[..4]);
                    target[insn_off..insn_off + 4].copy_from_slice(&t_norm[..4]);
                }
            }
        }
    }
}

/// Execute `check --mode bytes` for an `impl` claim (§7.4).
#[allow(clippy::too_many_arguments)]
pub fn check_impl_bytes(
    nonce: [u8; 32],
    target: &ParsedTarget,
    isa: Isa,
    arch_abi: TargetArchAbi,
    entry_va: u64,
    fn_span: (u64, u64),
    recomputed_hash: FnContentHash,
    claim: &ImplClaimValue,
    clang_path: Option<&Path>,
    scratch_dir: Option<&Path>,
) -> TypedVerdict {
    // §8.1 capability matrix: `pe-x86_64` `check-bytes` is `const_only`.
    if target.format_isa == TargetFormatIsa::PeX86_64 {
        return TypedVerdict {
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
            assumptions: vec![AssumptionCode::ConstOnly],
            verdict: Verdict::Unsupported,
            fail_feedback: None,
        };
    }

    let obj_bytes = match compile_candidate_object(&claim.source, arch_abi, clang_path, scratch_dir)
    {
        Ok(b) => b,
        Err(_) => {
            return TypedVerdict {
                nonce,
                slice_sha256: target.slice_sha256,
                fn_content_hash: recomputed_hash,
                target_arch_abi: arch_abi,
                coverage: BlockCoverage {
                    hit_blocks: 0,
                    total_blocks: 0,
                },
                cases_run: 1,
                unsupported_insns: 0,
                fp_simd_insns: 0,
                unstubbed_calls: 0,
                budget_exhausted: false,
                assumptions: Vec::new(),
                verdict: Verdict::Fail,
                fail_feedback: Some(FailFeedback {
                    diverging_input: Vec::new(),
                    observable: ObservableKind::OutBuffer,
                    target_pc: entry_va,
                }),
            };
        }
    };

    let compiled = match extract_candidate_function_bytes(&obj_bytes, isa) {
        Ok(c) => c,
        Err(_) => {
            return TypedVerdict {
                nonce,
                slice_sha256: target.slice_sha256,
                fn_content_hash: recomputed_hash,
                target_arch_abi: arch_abi,
                coverage: BlockCoverage {
                    hit_blocks: 0,
                    total_blocks: 0,
                },
                cases_run: 1,
                unsupported_insns: 0,
                fp_simd_insns: 0,
                unstubbed_calls: 0,
                budget_exhausted: false,
                assumptions: Vec::new(),
                verdict: Verdict::Fail,
                fail_feedback: Some(FailFeedback {
                    diverging_input: Vec::new(),
                    observable: ObservableKind::OutBuffer,
                    target_pc: entry_va,
                }),
            };
        }
    };

    let span_len = fn_span.1.saturating_sub(entry_va) as u32;
    let target_bytes = match target.read_va_bytes(entry_va, span_len) {
        Ok(b) => b,
        Err(_) => {
            return TypedVerdict {
                nonce,
                slice_sha256: target.slice_sha256,
                fn_content_hash: FnContentHash {
                    alg: recomputed_hash.alg,
                    hash: Sha256::ZERO,
                },
                target_arch_abi: arch_abi,
                coverage: BlockCoverage {
                    hit_blocks: 0,
                    total_blocks: 0,
                },
                cases_run: 1,
                unsupported_insns: 0,
                fp_simd_insns: 0,
                unstubbed_calls: 0,
                budget_exhausted: false,
                assumptions: Vec::new(),
                verdict: Verdict::Fail,
                fail_feedback: Some(FailFeedback {
                    diverging_input: Vec::new(),
                    observable: ObservableKind::OutBuffer,
                    target_pc: entry_va,
                }),
            };
        }
    };

    let mut cand_masked = compiled.bytes;
    let mut target_masked = target_bytes;

    if cand_masked.len() != target_masked.len() {
        let diff_off = cand_masked.len().min(target_masked.len()) as u64;
        return TypedVerdict {
            nonce,
            slice_sha256: target.slice_sha256,
            fn_content_hash: recomputed_hash,
            target_arch_abi: arch_abi,
            coverage: BlockCoverage {
                hit_blocks: 0,
                total_blocks: 0,
            },
            cases_run: 1,
            unsupported_insns: 0,
            fp_simd_insns: 0,
            unstubbed_calls: 0,
            budget_exhausted: false,
            assumptions: Vec::new(),
            verdict: Verdict::Fail,
            fail_feedback: Some(FailFeedback {
                diverging_input: diff_off.to_le_bytes().to_vec(),
                observable: ObservableKind::OutBuffer,
                target_pc: entry_va.saturating_add(diff_off),
            }),
        };
    }

    mask_relocations_in_place(
        isa,
        entry_va,
        &mut cand_masked,
        &mut target_masked,
        &compiled.reloc_ranges,
    );

    if cand_masked == target_masked {
        TypedVerdict {
            nonce,
            slice_sha256: target.slice_sha256,
            fn_content_hash: recomputed_hash,
            target_arch_abi: arch_abi,
            coverage: BlockCoverage {
                hit_blocks: 0,
                total_blocks: 0,
            },
            cases_run: 1,
            unsupported_insns: 0,
            fp_simd_insns: 0,
            unstubbed_calls: 0,
            budget_exhausted: false,
            assumptions: Vec::new(),
            verdict: Verdict::Pass,
            fail_feedback: None,
        }
    } else {
        let first_diff = cand_masked
            .iter()
            .zip(target_masked.iter())
            .position(|(a, b)| a != b)
            .unwrap_or(0) as u64;
        TypedVerdict {
            nonce,
            slice_sha256: target.slice_sha256,
            fn_content_hash: recomputed_hash,
            target_arch_abi: arch_abi,
            coverage: BlockCoverage {
                hit_blocks: 0,
                total_blocks: 0,
            },
            cases_run: 1,
            unsupported_insns: 0,
            fp_simd_insns: 0,
            unstubbed_calls: 0,
            budget_exhausted: false,
            assumptions: Vec::new(),
            verdict: Verdict::Fail,
            fail_feedback: Some(FailFeedback {
                diverging_input: first_diff.to_le_bytes().to_vec(),
                observable: ObservableKind::OutBuffer,
                target_pc: entry_va.saturating_add(first_diff),
            }),
        }
    }
}
