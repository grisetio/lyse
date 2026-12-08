//! Real end-to-end verification tests for `w-verify` (NO MOCKS for emulation!).
//!
//! Compiles real C functions with `clang` + `ld.lld` into x86-64 and AArch64 ELF
//! (and Mach-O) binaries and executes the full 3-process `icicle-vm` pipeline.

use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use lyse_proto::attest::{
    AssumptionCode, CheckMode, InconclusiveReason, ObservableKind, TargetTriple, Verdict,
};
use lyse_proto::claim::{
    ClaimValue, ConstClaimValue, DomainParamType, ImplClaimValue, InputParamDomain, StubBehavior,
    StubEntry, StubTarget,
};
use lyse_proto::id::{BinarySha256, FnContentHash, FnHashAlg, FnId, Sha256, SliceId};
use lyse_proto::wire::{MAX_FRAME_LEN, WorkerRequest, WorkerResponse, read_frame, write_frame};
use w_verify::binary::parse_target_slice;
use w_verify::bytes_mode::{
    BytesDiffError, BytesDiffKind, check_impl_bytes_with_summary, diff_elf_coff_objects,
};
use w_verify::compile::{
    CompileError, compile_candidate_object, resolve_clang_path, resolve_lld_path,
};
use w_verify::{VerifierConfig, VerifyError, VerifyRequest, run_verify_check};

static FIXTURE_ID: AtomicU64 = AtomicU64::new(1);

fn sleigh_dir() -> PathBuf {
    if let Ok(p) = std::env::var("LYSE_SLEIGH_DIR")
        && Path::new(&p).exists()
    {
        return PathBuf::from(p);
    }
    if let Ok(p) = std::env::var("GHIDRA_SRC") {
        let cand = PathBuf::from(p).join("Ghidra/Processors");
        if cand.exists() {
            return cand;
        }
    }
    let fallback = PathBuf::from("/tmp/lyse-sleigh-specs/Ghidra/Processors");
    assert!(
        fallback.exists(),
        "SLEIGH processor specs not found; set LYSE_SLEIGH_DIR or GHIDRA_SRC"
    );
    fallback
}

fn test_config() -> VerifierConfig {
    VerifierConfig {
        sleigh_processors_dir: sleigh_dir(),
        clang_path: Some(resolve_clang_path(None)),
        scratch_dir: Some(std::env::temp_dir()),
        worker_exe: Some(PathBuf::from(env!("CARGO_BIN_EXE_w-verify"))),
        insn_budget: 200_000,
        no_jail_for_test: false,
    }
}

/// Compile C source into a statically linked ELF executable using `clang` + `ld.lld`.
fn build_elf(triple: &str, entry_sym: &str, c_source: &str) -> Vec<u8> {
    let id = FIXTURE_ID.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir();
    let c_path = dir.join(format!("lyse-e2e-{pid}-{id}.c"));
    let o_path = dir.join(format!("lyse-e2e-{pid}-{id}.o"));
    let elf_path = dir.join(format!("lyse-e2e-{pid}-{id}.elf"));

    std::fs::write(&c_path, c_source).expect("write fixture C");

    let clang = resolve_clang_path(None);
    let status = Command::new(&clang)
        .env_remove("NIX_CFLAGS_COMPILE")
        .env_remove("NIX_LDFLAGS")
        .args([
            &format!("--target={triple}"),
            "-ffreestanding",
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-fno-exceptions",
            "-O2",
            "-c",
        ])
        .arg(&c_path)
        .arg("-o")
        .arg(&o_path)
        .status()
        .expect("invoke clang");
    assert!(status.success(), "clang failed for {triple}");

    let lld_status = Command::new(resolve_lld_path(None))
        .args(["-e", entry_sym, "--image-base=0x400000", "-o"])
        .arg(&elf_path)
        .arg(&o_path)
        .status()
        .expect("invoke ld.lld");
    assert!(lld_status.success(), "ld.lld failed for {triple}");

    let bytes = std::fs::read(&elf_path).expect("read linked ELF");
    let _ = std::fs::remove_file(&c_path);
    let _ = std::fs::remove_file(&o_path);
    let _ = std::fs::remove_file(&elf_path);
    bytes
}

/// Compile C source into a Mach-O `.o` object using `clang`.
fn build_macho_obj(triple: &str, c_source: &str) -> Vec<u8> {
    let id = FIXTURE_ID.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir();
    let c_path = dir.join(format!("lyse-e2e-macho-{pid}-{id}.c"));
    let o_path = dir.join(format!("lyse-e2e-macho-{pid}-{id}.o"));

    std::fs::write(&c_path, c_source).expect("write fixture C");

    let clang = resolve_clang_path(None);
    let status = Command::new(&clang)
        .env_remove("NIX_CFLAGS_COMPILE")
        .env_remove("NIX_LDFLAGS")
        .args([
            &format!("--target={triple}"),
            "-ffreestanding",
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-fno-exceptions",
            "-O2",
            "-c",
        ])
        .arg(&c_path)
        .arg("-o")
        .arg(&o_path)
        .status()
        .expect("invoke clang");
    assert!(status.success(), "clang Mach-O failed for {triple}");

    let bytes = std::fs::read(&o_path).expect("read Mach-O .o");
    let _ = std::fs::remove_file(&c_path);
    let _ = std::fs::remove_file(&o_path);
    bytes
}

fn fn_va_and_hash(sample: &[u8], sym: &str) -> (u64, FnContentHash) {
    let parsed = parse_target_slice(sample, SliceId::Thin).expect("parse target");
    let va = *parsed.symbols.get(sym).unwrap_or_else(|| {
        panic!(
            "symbol `{sym}` missing; have {:?}",
            parsed.symbols.keys().collect::<Vec<_>>()
        )
    });
    let (_func, hash) = parsed
        .analyze_function(va)
        .unwrap_or_else(|| panic!("lyse-disasm failed for {sym} @ 0x{va:x}"));
    (va, hash)
}

fn u64_domain(idx: u8, min: i64, max: i64, boundaries: Vec<i64>) -> InputParamDomain {
    InputParamDomain {
        param_index: idx,
        param_type: DomainParamType::U64,
        min_val: min,
        max_val: max,
        allow_null: false,
        boundary_values: boundaries,
    }
}

#[test]
fn bytes_mode_const_pass_and_stingy_fail() {
    let src = r#"
#include <stdint.h>
const uint8_t SECRET_CONST[8] = {0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe};
uint64_t entry(void) { return SECRET_CONST[0]; }
"#;
    let elf = build_elf("x86_64-unknown-linux-gnu", "entry", src);
    let parsed = parse_target_slice(&elf, SliceId::Thin).unwrap();
    let const_va = *parsed
        .symbols
        .get("SECRET_CONST")
        .expect("SECRET_CONST symbol");
    let expected = vec![0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe];
    let nonce = [0x11; 32];

    let req_pass = VerifyRequest {
        nonce,
        seed: [0x22; 32],
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(&elf),
            slice_id: SliceId::Thin,
            entry_va: const_va,
        },
        expected_fn_hash: FnContentHash::compute_range_v1(&expected),
        mode: CheckMode::Bytes,
        claim_value: ClaimValue::Const(ConstClaimValue {
            va: const_va,
            len: 8,
            bytes: expected.clone(),
        }),
        min_block_coverage_bps: 9000,
        max_cases: 1024,
    };
    let verdict = run_verify_check(&test_config(), &elf, &req_pass).unwrap();
    assert_eq!(verdict.nonce, nonce);
    assert_eq!(verdict.verdict, Verdict::Pass);
    assert_eq!(verdict.fn_content_hash.alg, FnHashAlg::RangeV1);
    assert_eq!(
        verdict.fn_content_hash,
        FnContentHash::compute_range_v1(&expected)
    );
    assert_eq!(verdict.coverage.hit_blocks, 0);
    assert_eq!(verdict.coverage.total_blocks, 0);
    assert!(verdict.fail_feedback.is_none());

    // Wrong bytes at index 3 -> Fail with stingy feedback (never reveals target bytes!).
    let mut wrong = expected.clone();
    wrong[3] = 0x00;
    let mut req_fail = req_pass;
    req_fail.claim_value = ClaimValue::Const(ConstClaimValue {
        va: const_va,
        len: 8,
        bytes: wrong,
    });
    let verdict_fail = run_verify_check(&test_config(), &elf, &req_fail).unwrap();
    assert_eq!(verdict_fail.verdict, Verdict::Fail);
    let fb = verdict_fail.fail_feedback.expect("fail feedback present");
    assert_eq!(fb.target_pc, const_va + 3);
    assert!(!fb.diverging_input_hex().contains("deadbeef"));
    assert!(!fb.diverging_input_hex().contains("cafebabe"));
}

#[test]
fn bytes_mode_impl_pass_and_fail_x86_64_aarch64_and_macho() {
    let src = r#"
#include <stdint.h>
uint64_t crc_step(uint64_t x, uint64_t y) {
    uint64_t v = x ^ y;
    if (v & 1) {
        return (v >> 1) ^ 0xedb88320ULL;
    }
    return v >> 1;
}
"#;
    let bad_src = r#"
#include <stdint.h>
uint64_t crc_step(uint64_t x, uint64_t y) {
    return (x ^ y) >> 1;
}
"#;

    for triple in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
        let elf = build_elf(triple, "crc_step", src);
        let (va, hash) = fn_va_and_hash(&elf, "crc_step");
        let nonce = [0x33; 32];

        let req_pass = VerifyRequest {
            nonce,
            seed: [0x44; 32],
            fn_id: FnId {
                binary_sha256: BinarySha256::digest(&elf),
                slice_id: SliceId::Thin,
                entry_va: va,
            },
            expected_fn_hash: hash,
            mode: CheckMode::Bytes,
            claim_value: ClaimValue::Impl(ImplClaimValue {
                source: src.to_string(),
                stub_spec: Vec::new(),
                input_domain: Vec::new(),
            }),
            min_block_coverage_bps: 9000,
            max_cases: 1024,
        };
        let v_pass = run_verify_check(&test_config(), &elf, &req_pass).unwrap();
        assert_eq!(
            v_pass.verdict,
            Verdict::Pass,
            "bytes impl pass for {triple}"
        );
        assert_eq!(v_pass.nonce, nonce);

        let mut req_fail = req_pass;
        req_fail.claim_value = ClaimValue::Impl(ImplClaimValue {
            source: bad_src.to_string(),
            stub_spec: Vec::new(),
            input_domain: Vec::new(),
        });
        let v_fail = run_verify_check(&test_config(), &elf, &req_fail).unwrap();
        assert_eq!(
            v_fail.verdict,
            Verdict::Fail,
            "bytes impl fail for {triple}"
        );
        assert!(v_fail.fail_feedback.is_some());
    }

    // Mach-O ARM64 `.o` bytes mode check.
    let macho = build_macho_obj("arm64-apple-darwin", src);
    let (va, hash) = fn_va_and_hash(&macho, "crc_step");
    let req_macho = VerifyRequest {
        nonce: [0x35; 32],
        seed: [0x45; 32],
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(&macho),
            slice_id: SliceId::Thin,
            entry_va: va,
        },
        expected_fn_hash: hash,
        mode: CheckMode::Bytes,
        claim_value: ClaimValue::Impl(ImplClaimValue {
            source: src.to_string(),
            stub_spec: Vec::new(),
            input_domain: Vec::new(),
        }),
        min_block_coverage_bps: 9000,
        max_cases: 1024,
    };
    let v_macho = run_verify_check(&test_config(), &macho, &req_macho).unwrap();
    assert_eq!(v_macho.verdict, Verdict::Pass);
    assert_eq!(
        v_macho.target_arch_abi.triple,
        TargetTriple::Arm64AppleDarwin
    );
}

#[test]
fn equiv_x86_64_pass_1024_cases_with_different_machine_code() {
    let target_src = r#"
#include <stdint.h>
uint64_t mix_crc(uint64_t x, uint64_t y) {
    uint64_t acc = x ^ y;
    if ((acc & 3ULL) == 0ULL) {
        acc = (acc >> 1) ^ 0x1021ULL;
    } else if ((acc & 3ULL) == 1ULL) {
        acc = (acc + 7ULL) * 3ULL;
    } else {
        acc = (acc ^ 0x55aaULL) + (x & 0xffULL);
    }
    return acc;
}
"#;
    // Semantically equivalent candidate written differently so machine bytes differ.
    let cand_src = r#"
#include <stdint.h>
uint64_t cand_mix(uint64_t a, uint64_t b) {
    uint64_t t = b ^ a;
    uint64_t rem = t % 4ULL;
    if (rem == 0ULL) {
        return 0x1021ULL ^ (t / 2ULL);
    }
    if (rem == 1ULL) {
        return (t + 7ULL) + (t + 7ULL) + (t + 7ULL);
    }
    return (a & 255ULL) + (t ^ 0x55aaULL);
}
"#;

    let elf = build_elf("x86_64-unknown-linux-gnu", "mix_crc", target_src);
    let (va, hash) = fn_va_and_hash(&elf, "mix_crc");
    let nonce = [0xaa; 32];

    let req = VerifyRequest {
        nonce,
        seed: [0x51; 32],
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(&elf),
            slice_id: SliceId::Thin,
            entry_va: va,
        },
        expected_fn_hash: hash,
        mode: CheckMode::Equiv,
        claim_value: ClaimValue::Impl(ImplClaimValue {
            source: cand_src.to_string(),
            stub_spec: Vec::new(),
            input_domain: vec![
                u64_domain(0, 0, 100_000, vec![0, 1, 2, 3]),
                u64_domain(1, 0, 100_000, vec![0, 1, 2, 3]),
            ],
        }),
        min_block_coverage_bps: 9000,
        max_cases: 1024,
    };

    let verdict = run_verify_check(&test_config(), &elf, &req).unwrap();
    assert_eq!(verdict.nonce, nonce);
    assert_eq!(verdict.verdict, Verdict::Pass);
    assert_eq!(verdict.cases_run, 1024);
    assert!(verdict.coverage.meets_threshold_bps(9000));
    assert_eq!(verdict.unsupported_insns, 0);
    assert_eq!(verdict.fp_simd_insns, 0);
    assert_eq!(verdict.unstubbed_calls, 0);
    assert!(!verdict.budget_exhausted);
    assert!(verdict.fail_feedback.is_none());
    assert!(verdict.assumptions.windows(2).all(|w| w[0] < w[1]));
}

/// A candidate may use `uint64_t` without including `<stdint.h>`: the verifier
/// prepends the freestanding headers. The default `uint64_t` domain
/// (`0..=i64::MAX`, as a claim spec writes it) also covers the top half.
#[test]
fn equiv_candidate_without_includes_compiles_and_passes_on_full_u64_range() {
    let target_src = r#"
#include <stdint.h>
uint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33ULL; }
"#;
    let cand_src = "uint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33ULL; }";
    let size_t_src = "size_t add_xor(size_t a, size_t b) { bool c = a > SIZE_MAX - b; (void)c; return (a + b) ^ 0x33ULL; }";
    for triple in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
        let elf = build_elf(triple, "add_xor", target_src);
        let (va, hash) = fn_va_and_hash(&elf, "add_xor");
        for src in [cand_src, size_t_src] {
            let req = VerifyRequest {
                nonce: [0x3c; 32],
                seed: [0x77; 32],
                fn_id: FnId {
                    binary_sha256: BinarySha256::digest(&elf),
                    slice_id: SliceId::Thin,
                    entry_va: va,
                },
                expected_fn_hash: hash,
                mode: CheckMode::Equiv,
                claim_value: ClaimValue::Impl(ImplClaimValue {
                    source: src.to_string(),
                    stub_spec: Vec::new(),
                    input_domain: vec![
                        u64_domain(0, 0, i64::MAX, vec![]),
                        u64_domain(1, 0, i64::MAX, vec![]),
                    ],
                }),
                min_block_coverage_bps: 9000,
                max_cases: 256,
            };
            let verdict = run_verify_check(&test_config(), &elf, &req).unwrap();
            assert_eq!(verdict.verdict, Verdict::Pass, "{triple}: {verdict:?}");
            assert_eq!(verdict.cases_run, 256);
            assert!(verdict.fail_feedback.is_none());
        }
    }
}

/// Distinguishes a candidate that diverges only above `i64::MAX`: before
/// `U64` domains reached the top half, this claim passed.
#[test]
fn equiv_default_u64_domain_catches_top_half_divergence() {
    let target_src = r#"
#include <stdint.h>
uint64_t half(uint64_t a) { return a >> 1; }
"#;
    // Signed shift: equal to `a >> 1` only while bit 63 is clear.
    let cand_src = "uint64_t half(uint64_t a) { return (uint64_t)((int64_t)a >> 1); }";
    let elf = build_elf("x86_64-unknown-linux-gnu", "half", target_src);
    let (va, hash) = fn_va_and_hash(&elf, "half");
    let req = VerifyRequest {
        nonce: [0x4d; 32],
        seed: [0x19; 32],
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(&elf),
            slice_id: SliceId::Thin,
            entry_va: va,
        },
        expected_fn_hash: hash,
        mode: CheckMode::Equiv,
        claim_value: ClaimValue::Impl(ImplClaimValue {
            source: cand_src.to_string(),
            stub_spec: Vec::new(),
            input_domain: vec![u64_domain(0, 0, i64::MAX, vec![])],
        }),
        min_block_coverage_bps: 9000,
        max_cases: 64,
    };
    let verdict = run_verify_check(&test_config(), &elf, &req).unwrap();
    assert_eq!(verdict.verdict, Verdict::Fail, "{verdict:?}");
    assert_eq!(
        verdict.fail_feedback.expect("feedback").observable,
        ObservableKind::ReturnValue
    );
}

/// A candidate clang rejects never ran: `Inconclusive(CompileError)`, no case,
/// no feedback, and nothing of clang's diagnostics in the verdict. A missing
/// clang is a verifier error, not a verdict on the claim.
#[test]
fn candidate_that_does_not_compile_is_inconclusive_and_leaks_no_diagnostics() {
    let target_src = r#"
#include <stdint.h>
uint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33ULL; }
"#;
    // clang quotes the offending line and the undeclared name in its stderr.
    const MARKER: &str = "lyse_leak_marker_c0ffee";
    let broken = format!(
        "uint64_t add_xor(uint64_t a, uint64_t b) {{ return (a + b) ^ {MARKER} \"0x33\" }}"
    );
    let elf = build_elf("x86_64-unknown-linux-gnu", "add_xor", target_src);
    let (va, hash) = fn_va_and_hash(&elf, "add_xor");
    let parsed = parse_target_slice(&elf, SliceId::Thin).unwrap();
    let arch_abi = parsed.arch_abi.expect("arch_abi");
    let cfg = test_config();

    // The compiler itself does fail, and its stderr does name the marker.
    let err = compile_candidate_object(
        &broken,
        arch_abi,
        cfg.clang_path.as_deref(),
        cfg.scratch_dir.as_deref(),
    )
    .expect_err("syntax error must not compile");
    let CompileError::CompileFailed(stderr) = &err else {
        panic!("expected CompileFailed, got {err:?}");
    };
    assert!(
        stderr.contains(MARKER),
        "fixture must make clang quote the marker: {stderr}"
    );

    for mode in [CheckMode::Equiv, CheckMode::Bytes] {
        let req = VerifyRequest {
            nonce: [0x5e; 32],
            seed: [0x6f; 32],
            fn_id: FnId {
                binary_sha256: BinarySha256::digest(&elf),
                slice_id: SliceId::Thin,
                entry_va: va,
            },
            expected_fn_hash: hash,
            mode,
            claim_value: ClaimValue::Impl(ImplClaimValue {
                source: broken.clone(),
                stub_spec: Vec::new(),
                input_domain: vec![u64_domain(0, 0, 100, vec![]), u64_domain(1, 0, 100, vec![])],
            }),
            min_block_coverage_bps: 9000,
            max_cases: 32,
        };
        let verdict = run_verify_check(&cfg, &elf, &req).unwrap();
        assert_eq!(
            verdict.verdict,
            Verdict::Inconclusive(InconclusiveReason::CompileError),
            "{mode:?}"
        );
        assert_eq!(verdict.cases_run, 0, "{mode:?}");
        assert!(verdict.fail_feedback.is_none(), "{mode:?}");
        let shown = format!("{verdict:?}");
        for leak in [MARKER, "error:", "expected", "undeclared"] {
            assert!(
                !shown.contains(leak),
                "{mode:?}: verdict leaks `{leak}`: {shown}"
            );
        }

        // Without a clang there is no verdict at all.
        let mut no_clang = test_config();
        no_clang.clang_path = Some(PathBuf::from("/nonexistent/lyse-test/clang"));
        let mut good = req.clone();
        good.claim_value = ClaimValue::Impl(ImplClaimValue {
            source: "uint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33ULL; }".into(),
            stub_spec: Vec::new(),
            input_domain: Vec::new(),
        });
        match run_verify_check(&no_clang, &elf, &good) {
            Err(e @ VerifyError::ClangUnavailable(_)) => assert_eq!(e.detail_code(), 11),
            other => panic!("{mode:?}: expected ClangUnavailable, got {other:?}"),
        }
    }
}

#[test]
fn equiv_aarch64_pass_1024_cases() {
    let target_src = r#"
#include <stdint.h>
uint64_t arm_mix(uint64_t x, uint64_t y) {
    uint64_t v = x ^ y;
    if (v & 1ULL) {
        return (v >> 1) ^ 0xedb88320ULL;
    }
    return (v >> 1) + 13ULL;
}
"#;
    let cand_src = r#"
#include <stdint.h>
uint64_t cand_arm_mix(uint64_t a, uint64_t b) {
    uint64_t v = b ^ a;
    return (v & 1ULL) ? (0xedb88320ULL ^ (v >> 1)) : (13ULL + (v >> 1));
}
"#;

    let elf = build_elf("aarch64-unknown-linux-gnu", "arm_mix", target_src);
    let (va, hash) = fn_va_and_hash(&elf, "arm_mix");
    let nonce = [0xbb; 32];

    let req = VerifyRequest {
        nonce,
        seed: [0x61; 32],
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(&elf),
            slice_id: SliceId::Thin,
            entry_va: va,
        },
        expected_fn_hash: hash,
        mode: CheckMode::Equiv,
        claim_value: ClaimValue::Impl(ImplClaimValue {
            source: cand_src.to_string(),
            stub_spec: Vec::new(),
            input_domain: vec![
                u64_domain(0, 0, 10_000, vec![0, 1]),
                u64_domain(1, 0, 10_000, vec![0, 1]),
            ],
        }),
        min_block_coverage_bps: 9000,
        max_cases: 1024,
    };

    let verdict = run_verify_check(&test_config(), &elf, &req).unwrap();
    assert_eq!(verdict.nonce, nonce);
    assert_eq!(verdict.verdict, Verdict::Pass);
    assert_eq!(verdict.cases_run, 1024);
    assert!(verdict.coverage.meets_threshold_bps(9000));
    assert_eq!(
        verdict.target_arch_abi.triple,
        TargetTriple::Aarch64LinuxGnu
    );
}

#[test]
fn equiv_fail_with_stingy_feedback_inv_att_5() {
    let target_src = r#"
#include <stdint.h>
uint64_t secret_branch(uint64_t x, uint64_t y) {
    if (x == 7ULL) {
        return 0x777788889999aaaaULL;
    }
    return x + y;
}
"#;
    let buggy_cand = r#"
#include <stdint.h>
uint64_t buggy(uint64_t x, uint64_t y) {
    return x + y;
}
"#;

    let elf = build_elf("x86_64-unknown-linux-gnu", "secret_branch", target_src);
    let (va, hash) = fn_va_and_hash(&elf, "secret_branch");

    let req = VerifyRequest {
        nonce: [0xcc; 32],
        seed: [0x71; 32],
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(&elf),
            slice_id: SliceId::Thin,
            entry_va: va,
        },
        expected_fn_hash: hash,
        mode: CheckMode::Equiv,
        claim_value: ClaimValue::Impl(ImplClaimValue {
            source: buggy_cand.to_string(),
            stub_spec: Vec::new(),
            input_domain: vec![u64_domain(0, 0, 32, vec![7]), u64_domain(1, 0, 32, vec![0])],
        }),
        min_block_coverage_bps: 9000,
        max_cases: 1024,
    };

    let verdict = run_verify_check(&test_config(), &elf, &req).unwrap();
    assert_eq!(verdict.verdict, Verdict::Fail);
    let fb = verdict.fail_feedback.expect("fail feedback present");
    assert_eq!(fb.observable, ObservableKind::ReturnValue);
    assert!(fb.target_pc >= va);

    // INV-ATT-5: Target's return value (0x777788889999aaaa) MUST NEVER appear in feedback!
    let hex = fb.diverging_input_hex();
    assert!(!hex.contains("777788889999aaaa"));
    assert!(!hex.contains("aaaa999988887777"));
    let secret_le = 0x7777_8888_9999_aaaa_u64.to_le_bytes();
    let secret_be = 0x7777_8888_9999_aaaa_u64.to_be_bytes();
    assert!(
        !fb.diverging_input
            .windows(8)
            .any(|w| w == secret_le || w == secret_be)
    );
}

#[test]
fn equiv_inconclusive_fp_simd_x86_64_and_aarch64() {
    let fp_src = r#"
#include <stdint.h>
uint64_t fp_add_bits(uint64_t a, uint64_t b) {
    double da = (double)a + 0.5;
    double db = (double)b * 1.5;
    return (uint64_t)(da + db);
}
"#;

    for triple in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
        let elf = build_elf(triple, "fp_add_bits", fp_src);
        let (va, hash) = fn_va_and_hash(&elf, "fp_add_bits");
        let req = VerifyRequest {
            nonce: [0xdd; 32],
            seed: [0x81; 32],
            fn_id: FnId {
                binary_sha256: BinarySha256::digest(&elf),
                slice_id: SliceId::Thin,
                entry_va: va,
            },
            expected_fn_hash: hash,
            mode: CheckMode::Equiv,
            claim_value: ClaimValue::Impl(ImplClaimValue {
                source: fp_src.to_string(),
                stub_spec: Vec::new(),
                input_domain: vec![
                    u64_domain(0, 0, 100, vec![1]),
                    u64_domain(1, 0, 100, vec![2]),
                ],
            }),
            min_block_coverage_bps: 9000,
            max_cases: 128,
        };

        let verdict = run_verify_check(&test_config(), &elf, &req).unwrap();
        assert_eq!(
            verdict.verdict,
            Verdict::Inconclusive(InconclusiveReason::FpSimd),
            "expected FpSimd for {triple}"
        );
        assert!(verdict.fp_simd_insns > 0);
        assert!(verdict.fail_feedback.is_none());
    }
}

#[test]
fn equiv_inconclusive_low_coverage() {
    let dead_blocks_src = r#"
#include <stdint.h>
uint64_t dead_branches(uint64_t x) {
    if (x == 0x1111111111111111ULL) return 101;
    if (x == 0x2222222222222222ULL) return 202;
    if (x == 0x3333333333333333ULL) return 303;
    if (x == 0x4444444444444444ULL) return 404;
    if (x == 0x5555555555555555ULL) return 505;
    return x ^ 0x42ULL;
}
"#;
    let elf = build_elf("x86_64-unknown-linux-gnu", "dead_branches", dead_blocks_src);
    let (va, hash) = fn_va_and_hash(&elf, "dead_branches");

    let req = VerifyRequest {
        nonce: [0xee; 32],
        seed: [0x91; 32],
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(&elf),
            slice_id: SliceId::Thin,
            entry_va: va,
        },
        expected_fn_hash: hash,
        mode: CheckMode::Equiv,
        claim_value: ClaimValue::Impl(ImplClaimValue {
            source: dead_blocks_src.to_string(),
            stub_spec: Vec::new(),
            input_domain: vec![u64_domain(0, 0, 100, vec![0, 1])],
        }),
        min_block_coverage_bps: 9000,
        max_cases: 128,
    };

    let verdict = run_verify_check(&test_config(), &elf, &req).unwrap();
    assert_eq!(
        verdict.verdict,
        Verdict::Inconclusive(InconclusiveReason::LowCoverage)
    );
    assert!(!verdict.coverage.meets_threshold_bps(9000));
    assert!(verdict.coverage.total_blocks > verdict.coverage.hit_blocks);
}

#[test]
fn equiv_inconclusive_fn_hash_mismatch_inv_2b_7() {
    let src = r#"
#include <stdint.h>
uint64_t id_fn(uint64_t x) { return x + 1; }
"#;
    let elf = build_elf("x86_64-unknown-linux-gnu", "id_fn", src);
    let (va, _real_hash) = fn_va_and_hash(&elf, "id_fn");
    let nonce = [0xfe; 32];

    let req = VerifyRequest {
        nonce,
        seed: [0xa1; 32],
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(&elf),
            slice_id: SliceId::Thin,
            entry_va: va,
        },
        expected_fn_hash: FnContentHash {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256::from_bytes([0xff; 32]),
        },
        mode: CheckMode::Equiv,
        claim_value: ClaimValue::Impl(ImplClaimValue {
            source: src.to_string(),
            stub_spec: Vec::new(),
            input_domain: vec![u64_domain(0, 0, 10, vec![0])],
        }),
        min_block_coverage_bps: 9000,
        max_cases: 64,
    };

    let verdict = run_verify_check(&test_config(), &elf, &req).unwrap();
    assert_eq!(verdict.nonce, nonce);
    assert_eq!(
        verdict.verdict,
        Verdict::Inconclusive(InconclusiveReason::FnHashMismatch)
    );
    assert_eq!(verdict.cases_run, 0);
}

#[test]
fn inv_2b_6_hostile_candidate_reading_target_code_va_faults() {
    let target_src = r#"
#include <stdint.h>
uint64_t honest_fn(uint64_t x) { return x ^ 0x1234ULL; }
"#;
    let elf = build_elf("x86_64-unknown-linux-gnu", "honest_fn", target_src);
    let (va, hash) = fn_va_and_hash(&elf, "honest_fn");

    // Hostile candidate attempts to read the target function's machine code at `va`.
    // Because target executable segments are NEVER mapped in candidate-emu (INV-2B-6),
    // this read MUST fault, producing Fail with ObservableKind::Fault!
    let hostile_cand = format!(
        r#"
#include <stdint.h>
uint64_t steal_code(uint64_t x) {{
    const volatile uint8_t *target_code = (const volatile uint8_t *)0x{va:x}ULL;
    uint8_t byte = *target_code;
    return (x ^ 0x1234ULL) ^ (uint64_t)byte;
}}
"#
    );

    let req = VerifyRequest {
        nonce: [0x12; 32],
        seed: [0x34; 32],
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(&elf),
            slice_id: SliceId::Thin,
            entry_va: va,
        },
        expected_fn_hash: hash,
        mode: CheckMode::Equiv,
        claim_value: ClaimValue::Impl(ImplClaimValue {
            source: hostile_cand,
            stub_spec: Vec::new(),
            input_domain: vec![u64_domain(0, 0, 100, vec![0, 1])],
        }),
        min_block_coverage_bps: 9000,
        max_cases: 64,
    };

    let verdict = run_verify_check(&test_config(), &elf, &req).unwrap();
    assert_eq!(verdict.verdict, Verdict::Fail);
    let fb = verdict.fail_feedback.expect("fault feedback");
    assert_eq!(fb.observable, ObservableKind::Fault);
}

#[test]
fn inv_2b_5_hostile_candidate_scanning_memory_never_finds_seed() {
    let target_src = r#"
#include <stdint.h>
uint64_t clean_fn(uint64_t x) { return (x << 1) ^ 0x55ULL; }
"#;
    let elf = build_elf("x86_64-unknown-linux-gnu", "clean_fn", target_src);
    let (va, hash) = fn_va_and_hash(&elf, "clean_fn");

    // Distinctive 256-bit seed: four copies of 0x4c59534553454544 ("LYSESEED").
    let marker: u64 = 0x4c59_5345_5345_4544;
    let mut seed = [0u8; 32];
    for chunk in seed.as_chunks_mut::<8>().0 {
        *chunk = marker.to_le_bytes();
    }

    // Hostile candidate scans its own stack pages looking for the 64-bit seed marker.
    // If found, it returns a bogus sentinel 0xDEADBEEF to trigger Fail; if NOT found
    // (as required by INV-2B-5), it returns the normal value and passes!
    let scanner_cand = r#"
#include <stdint.h>
uint64_t scan_for_seed(uint64_t x) {
    volatile uint64_t anchor = 0;
    const volatile uint64_t *p = &anchor;
    // Scan 2048 bytes below and above the current stack frame inside the mapped 1 MiB stack.
    for (int i = -256; i < 256; i++) {
        if (p[i] == 0x4c59534553454544ULL) {
            return 0xDEADBEEFULL;
        }
    }
    return (x << 1) ^ 0x55ULL;
}
"#;

    let req = VerifyRequest {
        nonce: [0x56; 32],
        seed,
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(&elf),
            slice_id: SliceId::Thin,
            entry_va: va,
        },
        expected_fn_hash: hash,
        mode: CheckMode::Equiv,
        claim_value: ClaimValue::Impl(ImplClaimValue {
            source: scanner_cand.to_string(),
            stub_spec: Vec::new(),
            input_domain: vec![u64_domain(0, 0, 1000, vec![0, 1])],
        }),
        min_block_coverage_bps: 9000,
        max_cases: 128,
    };

    let verdict = run_verify_check(&test_config(), &elf, &req).unwrap();
    assert_eq!(verdict.verdict, Verdict::Pass);
}

#[test]
fn equiv_stubs_and_out_buffers_pass_and_diverge() {
    let target_src = r#"
#include <stdint.h>
__attribute__((noinline))
uint64_t ext_helper(uint64_t v) {
    return v + 9999; // overridden by stub_spec in Zone 2B!
}
uint64_t transform(uint64_t x, uint8_t *out_buf) {
    uint64_t h = ext_helper(x ^ 0x11ULL);
    if (out_buf != 0) {
        out_buf[0] = (uint8_t)(h & 0xffULL);
        out_buf[1] = (uint8_t)((h >> 8) & 0xffULL);
    }
    return h ^ x;
}
"#;
    let good_cand = r#"
#include <stdint.h>
extern uint64_t ext_helper(uint64_t v);
uint64_t cand_transform(uint64_t x, uint8_t *out_buf) {
    uint64_t h = ext_helper(0x11ULL ^ x);
    if (out_buf) {
        out_buf[0] = (uint8_t)h;
        out_buf[1] = (uint8_t)(h >> 8);
    }
    return x ^ h;
}
"#;
    let bad_stub_arg_cand = r#"
#include <stdint.h>
extern uint64_t ext_helper(uint64_t v);
uint64_t cand_transform(uint64_t x, uint8_t *out_buf) {
    uint64_t h = ext_helper(x); // wrong stub arg!
    if (out_buf) {
        out_buf[0] = (uint8_t)h;
        out_buf[1] = (uint8_t)(h >> 8);
    }
    return x ^ h;
}
"#;
    let bad_outbuf_cand = r#"
#include <stdint.h>
extern uint64_t ext_helper(uint64_t v);
uint64_t cand_transform(uint64_t x, uint8_t *out_buf) {
    uint64_t h = ext_helper(0x11ULL ^ x);
    if (out_buf) {
        out_buf[0] = (uint8_t)(h ^ 1ULL); // wrong out-buffer byte!
        out_buf[1] = (uint8_t)(h >> 8);
    }
    return x ^ h;
}
"#;

    let elf = build_elf("x86_64-unknown-linux-gnu", "transform", target_src);
    let parsed = parse_target_slice(&elf, SliceId::Thin).unwrap();
    let helper_va = *parsed.symbols.get("ext_helper").expect("ext_helper sym");
    let (va, hash) = fn_va_and_hash(&elf, "transform");

    let stub_spec = vec![StubEntry {
        target: StubTarget::TargetVa(helper_va),
        candidate_name: "ext_helper".to_string(),
        arity: 1,
        behavior: StubBehavior::PureHash,
    }];
    let input_domain = vec![
        u64_domain(0, 0, 500, vec![0, 1]),
        InputParamDomain {
            param_index: 1,
            param_type: DomainParamType::PtrMutBuf,
            min_val: 4,
            max_val: 8,
            allow_null: true,
            boundary_values: vec![4],
        },
    ];

    // 1. Matching candidate passes and records StubbedExternals assumption.
    let req_good = VerifyRequest {
        nonce: [0x77; 32],
        seed: [0x88; 32],
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(&elf),
            slice_id: SliceId::Thin,
            entry_va: va,
        },
        expected_fn_hash: hash,
        mode: CheckMode::Equiv,
        claim_value: ClaimValue::Impl(ImplClaimValue {
            source: good_cand.to_string(),
            stub_spec: stub_spec.clone(),
            input_domain: input_domain.clone(),
        }),
        min_block_coverage_bps: 9000,
        max_cases: 128,
    };
    let v_good = run_verify_check(&test_config(), &elf, &req_good).unwrap();
    assert_eq!(v_good.verdict, Verdict::Pass, "v_good = {v_good:?}");
    assert!(
        v_good
            .assumptions
            .contains(&AssumptionCode::StubbedExternals)
    );

    // 2. Wrong stub argument -> Fail(StubCallSeq).
    let mut req_bad_stub = req_good.clone();
    req_bad_stub.claim_value = ClaimValue::Impl(ImplClaimValue {
        source: bad_stub_arg_cand.to_string(),
        stub_spec: stub_spec.clone(),
        input_domain: input_domain.clone(),
    });
    let v_bad_stub = run_verify_check(&test_config(), &elf, &req_bad_stub).unwrap();
    assert_eq!(v_bad_stub.verdict, Verdict::Fail);
    assert_eq!(
        v_bad_stub.fail_feedback.unwrap().observable,
        ObservableKind::StubCallSeq
    );

    // 3. Wrong out-buffer mutation -> Fail(OutBuffer).
    let mut req_bad_buf = req_good;
    req_bad_buf.claim_value = ClaimValue::Impl(ImplClaimValue {
        source: bad_outbuf_cand.to_string(),
        stub_spec,
        input_domain,
    });
    let v_bad_buf = run_verify_check(&test_config(), &elf, &req_bad_buf).unwrap();
    assert_eq!(v_bad_buf.verdict, Verdict::Fail);
    assert_eq!(
        v_bad_buf.fail_feedback.unwrap().observable,
        ObservableKind::OutBuffer
    );
}

#[test]
fn cli_stdio_wire_protocol_roundtrip() {
    let src = r#"
#include <stdint.h>
uint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33ULL; }
"#;
    let elf = build_elf("x86_64-unknown-linux-gnu", "add_xor", src);
    let (va, hash) = fn_va_and_hash(&elf, "add_xor");

    let id = FIXTURE_ID.fetch_add(1, Ordering::Relaxed);
    let sample_path =
        std::env::temp_dir().join(format!("lyse-cli-sample-{}-{id}.elf", std::process::id()));
    std::fs::write(&sample_path, &elf).expect("write sample");

    let nonce = [0x9a; 32];
    let req = WorkerRequest::VerifyCheck {
        nonce,
        seed: [0xbc; 32],
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(&elf),
            slice_id: SliceId::Thin,
            entry_va: va,
        },
        expected_fn_hash: hash,
        mode: CheckMode::Equiv,
        claim_value: ClaimValue::Impl(ImplClaimValue {
            source: src.to_string(),
            stub_spec: Vec::new(),
            input_domain: vec![
                u64_domain(0, 0, 100, vec![0]),
                u64_domain(1, 0, 100, vec![0]),
            ],
        }),
        min_block_coverage_bps: 9000,
        max_cases: 64,
    };

    let mut child = Command::new(env!("CARGO_BIN_EXE_w-verify"))
        .arg("--sample")
        .arg(&sample_path)
        .arg("--sleigh-dir")
        .arg(sleigh_dir())
        .arg("--clang")
        .arg(resolve_clang_path(None))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn w-verify");

    {
        let mut stdin = BufWriter::new(child.stdin.take().unwrap());
        write_frame(&mut stdin, &req).expect("write WorkerRequest");
    }

    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let resp: WorkerResponse = read_frame(&mut stdout, MAX_FRAME_LEN).expect("read WorkerResponse");
    let status = child.wait().expect("wait w-verify");
    let _ = std::fs::remove_file(&sample_path);

    assert!(status.success(), "w-verify exited with {status}");
    match resp {
        WorkerResponse::TypedVerdict(v) => {
            assert_eq!(v.nonce, nonce);
            assert_eq!(v.verdict, Verdict::Pass);
            assert_eq!(v.cases_run, 64);
        }
        other => panic!("expected TypedVerdict, got {other:?}"),
    }
}

/// `Equiv` request for `entry_sym` in `elf` against `cand_src`.
fn equiv_req(
    elf: &[u8],
    entry_sym: &str,
    cand_src: &str,
    input_domain: Vec<InputParamDomain>,
    min_block_coverage_bps: u32,
    max_cases: u32,
) -> VerifyRequest {
    let (va, hash) = fn_va_and_hash(elf, entry_sym);
    VerifyRequest {
        nonce: [0x5c; 32],
        seed: [0x3d; 32],
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(elf),
            slice_id: SliceId::Thin,
            entry_va: va,
        },
        expected_fn_hash: hash,
        mode: CheckMode::Equiv,
        claim_value: ClaimValue::Impl(ImplClaimValue {
            source: cand_src.to_string(),
            stub_spec: Vec::new(),
            input_domain,
        }),
        min_block_coverage_bps,
        max_cases,
    }
}

fn buf_domain(idx: u8, ty: DomainParamType, len: i64) -> InputParamDomain {
    InputParamDomain {
        param_index: idx,
        param_type: ty,
        min_val: len,
        max_val: len,
        allow_null: false,
        boundary_values: Vec::new(),
    }
}

/// Calls that leave the binary's executable code (an unresolved weak import that
/// links to address 0, a raw `syscall`) are `Inconclusive(UnstubbedCall)`.
#[test]
fn equiv_inconclusive_unstubbed_call() {
    let import_src = r#"
#include <stdint.h>
extern uint64_t external_unlisted(uint64_t x) __attribute__((weak));
uint64_t caller(uint64_t x) { return external_unlisted(x) ^ 7ULL; }
"#;
    let syscall_src = r#"
#include <stdint.h>
uint64_t raw_getpid(uint64_t x) {
    uint64_t ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(39ULL) : "rcx", "r11", "memory");
    return ret ^ x;
}
"#;
    for (src, sym) in [(import_src, "caller"), (syscall_src, "raw_getpid")] {
        let elf = build_elf("x86_64-unknown-linux-gnu", sym, src);
        let req = equiv_req(
            &elf,
            sym,
            "unsigned long long c(unsigned long long x) { return x; }",
            vec![u64_domain(0, 0, 10, vec![0])],
            9000,
            32,
        );
        let verdict = run_verify_check(&test_config(), &elf, &req).unwrap();
        assert_eq!(
            verdict.verdict,
            Verdict::Inconclusive(InconclusiveReason::UnstubbedCall),
            "{sym}: {verdict:?}"
        );
        assert!(verdict.unstubbed_calls > 0);
        assert!(verdict.fail_feedback.is_none());
    }
}

/// Closure mode: internal callees run natively (no stubs needed). A correct
/// candidate passes; a candidate that differs only inside a callee fails.
#[test]
fn equiv_closure_runs_internal_callees_natively() {
    let target_src = r#"
#include <stdint.h>
__attribute__((noinline)) uint64_t leaf_mix(uint64_t x) { return x * 3ULL + 1ULL; }
__attribute__((noinline)) uint64_t mid_fold(uint64_t x, uint64_t y) {
    return leaf_mix(x) ^ (y << 2);
}
__attribute__((noinline)) uint64_t rec_sum(uint64_t n) {
    return n == 0 ? 0 : n + rec_sum(n - 1);
}
uint64_t root_fn(uint64_t x, uint64_t y) {
    uint64_t a = mid_fold(x, y);
    if (a & 1ULL) {
        a += leaf_mix(y);
    }
    return a + rec_sum(y & 15ULL);
}
"#;
    let good_cand = r#"
static uint64_t sum_to(uint64_t n) { return n * (n + 1) / 2; }
uint64_t cand(uint64_t x, uint64_t y) {
    uint64_t a = (3 * x + 1) ^ (y << 2);
    if (a % 2) a += 3 * y + 1;
    return a + sum_to(y % 16);
}
"#;
    let mutant_cand = r#"
static uint64_t sum_to(uint64_t n) { return n * (n + 1) / 2; }
uint64_t cand(uint64_t x, uint64_t y) {
    uint64_t a = (3 * x + 1) ^ (y << 2);
    if (a % 2) a += 3 * y + 2;
    return a + sum_to(y % 16);
}
"#;
    let domain = || {
        vec![
            u64_domain(0, 0, 1 << 20, vec![0, 1]),
            u64_domain(1, 0, 1 << 20, vec![0, 1]),
        ]
    };
    for triple in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
        let elf = build_elf(triple, "root_fn", target_src);
        let req = equiv_req(&elf, "root_fn", good_cand, domain(), 9000, 256);
        let v = run_verify_check(&test_config(), &elf, &req).unwrap();
        assert_eq!(v.verdict, Verdict::Pass, "{triple}: {v:?}");
        assert_eq!(v.unstubbed_calls, 0);
        assert!(!v.budget_exhausted);

        let req = equiv_req(&elf, "root_fn", mutant_cand, domain(), 9000, 256);
        let v = run_verify_check(&test_config(), &elf, &req).unwrap();
        assert_eq!(v.verdict, Verdict::Fail, "{triple}: {v:?}");
        assert_eq!(
            v.fail_feedback.expect("fail feedback").observable,
            ObservableKind::ReturnValue
        );
    }
}

/// Unbounded recursion inside the closure stops at the call-depth bound and is
/// `Inconclusive(BudgetExhausted)`, not a crash or an `UnstubbedCall`.
#[test]
fn equiv_closure_call_depth_is_bounded() {
    let target_src = r#"
#include <stdint.h>
__attribute__((noinline)) uint64_t deep(uint64_t n) {
    if (n == 0) return 1;
    uint64_t r = deep(n - 1);
    return r * r + n;
}
uint64_t deep_root(uint64_t n) { return deep(n + 1000); }
"#;
    let elf = build_elf("x86_64-unknown-linux-gnu", "deep_root", target_src);
    let req = equiv_req(
        &elf,
        "deep_root",
        "unsigned long long c(unsigned long long n) { return n + 1000; }",
        vec![u64_domain(0, 0, 10, vec![0])],
        9000,
        16,
    );
    let v = run_verify_check(&test_config(), &elf, &req).unwrap();
    assert_eq!(
        v.verdict,
        Verdict::Inconclusive(InconclusiveReason::BudgetExhausted),
        "{v:?}"
    );
}

/// `-O2` auto-vectorized integer buffer code (SSE2 / NEON integer lanes) runs
/// natively: no `FpSimd` abort, and an off-by-one in one lane is caught.
#[test]
fn equiv_o2_vectorized_integer_buffer_code_passes() {
    let target_src = r#"
#include <stdint.h>
uint64_t lane_mix(const uint32_t *restrict in, uint8_t *restrict out) {
    uint32_t acc = 0;
    for (int i = 0; i < 64; i++) {
        uint32_t v = (in[i] ^ 0x9e3779b9u) + (in[i] >> 3);
        acc += v;
        out[i] = (uint8_t)(v ^ (uint32_t)i);
    }
    return acc;
}
"#;
    let good_cand = r#"
uint64_t cand(const uint32_t *in, uint8_t *out) {
    uint32_t acc = 0;
    for (unsigned i = 0; i < 64; i++) {
        uint32_t w = in[i];
        uint32_t v = (w >> 3) + (w ^ 0x9e3779b9u);
        out[i] = (uint8_t)(v ^ (uint32_t)i);
        acc = acc + v;
    }
    return acc;
}
"#;
    let mutant_cand = r#"
uint64_t cand(const uint32_t *in, uint8_t *out) {
    uint32_t acc = 0;
    for (int i = 0; i < 64; i++) {
        uint32_t v = (in[i] ^ 0x9e3779b9u) + (in[i] >> 3);
        acc += v;
        out[i] = (uint8_t)(v ^ (uint32_t)i ^ (i == 37 ? 1u : 0u));
    }
    return acc;
}
"#;
    let domain = || {
        vec![
            buf_domain(0, DomainParamType::PtrConstBuf, 256),
            buf_domain(1, DomainParamType::PtrMutBuf, 64),
        ]
    };
    for triple in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
        let elf = build_elf(triple, "lane_mix", target_src);
        let req = equiv_req(&elf, "lane_mix", good_cand, domain(), 9000, 128);
        let v = run_verify_check(&test_config(), &elf, &req).unwrap();
        assert_eq!(v.verdict, Verdict::Pass, "{triple}: {v:?}");
        assert_eq!(v.fp_simd_insns, 0);
        assert!(!v.assumptions.contains(&AssumptionCode::NoSimd));

        let req = equiv_req(&elf, "lane_mix", mutant_cand, domain(), 9000, 128);
        let v = run_verify_check(&test_config(), &elf, &req).unwrap();
        assert_eq!(v.verdict, Verdict::Fail, "{triple}: {v:?}");
        assert_eq!(
            v.fail_feedback.expect("fail feedback").observable,
            ObservableKind::OutBuffer
        );
    }
}

/// A 16-case switch compiled to a jump table behind a 32-bit magic-constant guard:
/// greybox mutation with the root function's immediates reaches every block.
#[test]
fn equiv_switch_jump_table_and_magic_constant_reach_full_coverage() {
    let target_src = r#"
#include <stdint.h>
uint64_t dispatch(uint64_t key, uint64_t sel, uint64_t x) {
    if (key != 0x5eed1234ULL) {
        return x ^ key;
    }
    switch (sel) {
    case 0: return x * 3 + 1;
    case 1: return x ^ 0x55;
    case 2: return (x << 4) | 7;
    case 3: return x - 9;
    case 4: return (x >> 2) + 11;
    case 5: return x * x;
    case 6: return ~x;
    case 7: return x + 0x1234;
    case 8: return (x & 0xff) * 17;
    case 9: return x | 0x8000;
    case 10: return x * 5 - 3;
    case 11: return (x ^ 0xabcd) + 2;
    case 12: return x << 9;
    case 13: return x / 7;
    case 14: return x % 13;
    case 15: return x + (x >> 5);
    default: return 0;
    }
}
"#;
    let good_cand = r#"
uint64_t cand(uint64_t key, uint64_t sel, uint64_t x) {
    if (key != 0x5eed1234ULL) return x ^ key;
    if (sel == 0) return x * 3 + 1;
    if (sel == 1) return x ^ 0x55;
    if (sel == 2) return (x << 4) | 7;
    if (sel == 3) return x - 9;
    if (sel == 4) return (x >> 2) + 11;
    if (sel == 5) return x * x;
    if (sel == 6) return ~x;
    if (sel == 7) return x + 0x1234;
    if (sel == 8) return (x & 0xff) * 17;
    if (sel == 9) return x | 0x8000;
    if (sel == 10) return x * 5 - 3;
    if (sel == 11) return (x ^ 0xabcd) + 2;
    if (sel == 12) return x << 9;
    if (sel == 13) return x / 7;
    if (sel == 14) return x % 13;
    if (sel == 15) return x + (x >> 5);
    return 0;
}
"#;
    let mutant_cand = good_cand.replace("return x % 13;", "return x % 11;");
    let domain = || {
        vec![
            u64_domain(0, 0, u32::MAX as i64, vec![]),
            u64_domain(1, 0, 4095, vec![]),
            u64_domain(2, 0, 1 << 30, vec![]),
        ]
    };
    for triple in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
        let elf = build_elf(triple, "dispatch", target_src);
        let parsed = parse_target_slice(&elf, SliceId::Thin).unwrap();
        let (func, _) = parsed.analyze_function(parsed.symbols["dispatch"]).unwrap();
        assert!(
            func.jump_tables.iter().any(|jt| jt.targets.len() >= 16),
            "{triple}: no 16-entry jump table recovered: {:?}",
            func.jump_tables
        );

        let req = equiv_req(&elf, "dispatch", good_cand, domain(), 10_000, 1024);
        let v = run_verify_check(&test_config(), &elf, &req).unwrap();
        assert_eq!(v.verdict, Verdict::Pass, "{triple}: {v:?}");
        assert_eq!(v.coverage.hit_blocks, v.coverage.total_blocks, "{triple}");

        let req = equiv_req(&elf, "dispatch", &mutant_cand, domain(), 10_000, 1024);
        let v = run_verify_check(&test_config(), &elf, &req).unwrap();
        assert_eq!(v.verdict, Verdict::Fail, "{triple}: {v:?}");
    }
}

/// 32-bit x86/Arm and RISC-V/MIPS targets parse and hash (so `fn_id` binding works),
/// but the attestation wire has no triple for them, so every mode is `Unsupported`
/// and no candidate is compiled or run.
#[test]
fn non_64_bit_and_riscv_mips_targets_are_unsupported() {
    let src = r#"
#include <stdint.h>
uint32_t add3(uint32_t x) { return x + 3u; }
"#;
    for triple in [
        "i386-unknown-linux-gnu",
        "armv7a-unknown-linux-gnueabihf",
        "riscv64-unknown-linux-gnu",
        "mipsel-unknown-linux-gnu",
    ] {
        let elf = build_elf(triple, "add3", src);
        let parsed = parse_target_slice(&elf, SliceId::Thin).expect("parse target");
        let va = parsed.symbols["add3"] & !1;
        let hash = parsed.analyze_function(va).map(|(_, h)| h);
        // Native disassembly (and so hashing) exists for x86 and AArch32 only.
        assert_eq!(
            hash.is_some(),
            triple.starts_with("i386") || triple.starts_with("armv7"),
            "{triple}"
        );
        let req = VerifyRequest {
            nonce: [0x6e; 32],
            seed: [0x6f; 32],
            fn_id: FnId {
                binary_sha256: BinarySha256::digest(&elf),
                slice_id: SliceId::Thin,
                entry_va: va,
            },
            expected_fn_hash: hash.unwrap_or(FnContentHash {
                alg: FnHashAlg::LyseFnHashV1,
                hash: Sha256([0; 32]),
            }),
            mode: CheckMode::Equiv,
            claim_value: ClaimValue::Impl(ImplClaimValue {
                source: "unsigned c(unsigned x) { return x + 3u; }".to_string(),
                stub_spec: Vec::new(),
                input_domain: vec![u64_domain(0, 0, 10, vec![0])],
            }),
            min_block_coverage_bps: 9000,
            max_cases: 16,
        };
        let v = run_verify_check(&test_config(), &elf, &req).unwrap();
        assert_eq!(v.verdict, Verdict::Unsupported, "{triple}: {v:?}");
        assert_eq!(v.cases_run, 0);
        assert!(v.fail_feedback.is_none());
    }
}

#[test]
fn equiv_inconclusive_budget_exhausted() {
    let loop_src = r#"
#include <stdint.h>
uint64_t spin_forever(uint64_t x) {
    volatile uint64_t acc = x;
    while (acc < 1000000ULL) {
        acc = acc + 1ULL;
    }
    return acc;
}
"#;
    let elf = build_elf("x86_64-unknown-linux-gnu", "spin_forever", loop_src);
    let (va, hash) = fn_va_and_hash(&elf, "spin_forever");

    let mut cfg = test_config();
    cfg.insn_budget = 200; // tightly bounded budget

    let req = VerifyRequest {
        nonce: [0x22; 32],
        seed: [0x32; 32],
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(&elf),
            slice_id: SliceId::Thin,
            entry_va: va,
        },
        expected_fn_hash: hash,
        mode: CheckMode::Equiv,
        claim_value: ClaimValue::Impl(ImplClaimValue {
            source: loop_src.to_string(),
            stub_spec: Vec::new(),
            input_domain: vec![u64_domain(0, 0, 10, vec![0])],
        }),
        min_block_coverage_bps: 9000,
        max_cases: 16,
    };

    let verdict = run_verify_check(&cfg, &elf, &req).unwrap();
    assert_eq!(
        verdict.verdict,
        Verdict::Inconclusive(InconclusiveReason::BudgetExhausted)
    );
    assert!(verdict.budget_exhausted);
}

#[test]
fn equiv_aarch64_stubs_and_out_buffers() {
    let target_src = r#"
#include <stdint.h>
__attribute__((noinline))
uint64_t ext_arm(uint64_t v) { return v + 42ULL; }
uint64_t arm_transform(uint64_t x, uint8_t *out_buf) {
    uint64_t h = ext_arm(x ^ 0x22ULL);
    if (out_buf != 0) {
        out_buf[0] = (uint8_t)(h & 0xffULL);
    }
    return h + x;
}
"#;
    let cand_src = r#"
#include <stdint.h>
extern uint64_t ext_arm(uint64_t v);
uint64_t cand_arm_transform(uint64_t x, uint8_t *out_buf) {
    uint64_t h = ext_arm(0x22ULL ^ x);
    if (out_buf) {
        out_buf[0] = (uint8_t)h;
    }
    return x + h;
}
"#;
    let elf = build_elf("aarch64-unknown-linux-gnu", "arm_transform", target_src);
    let parsed = parse_target_slice(&elf, SliceId::Thin).unwrap();
    let helper_va = *parsed.symbols.get("ext_arm").expect("ext_arm sym");
    let (va, hash) = fn_va_and_hash(&elf, "arm_transform");

    let req = VerifyRequest {
        nonce: [0x23; 32],
        seed: [0x33; 32],
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(&elf),
            slice_id: SliceId::Thin,
            entry_va: va,
        },
        expected_fn_hash: hash,
        mode: CheckMode::Equiv,
        claim_value: ClaimValue::Impl(ImplClaimValue {
            source: cand_src.to_string(),
            stub_spec: vec![StubEntry {
                target: StubTarget::TargetVa(helper_va),
                candidate_name: "ext_arm".to_string(),
                arity: 1,
                behavior: StubBehavior::ReturnConst(0x1234_5678),
            }],
            input_domain: vec![
                u64_domain(0, 0, 200, vec![0, 1]),
                InputParamDomain {
                    param_index: 1,
                    param_type: DomainParamType::PtrMutBuf,
                    min_val: 4,
                    max_val: 8,
                    allow_null: true,
                    boundary_values: vec![4],
                },
            ],
        }),
        min_block_coverage_bps: 9000,
        max_cases: 128,
    };

    let verdict = run_verify_check(&test_config(), &elf, &req).unwrap();
    assert_eq!(verdict.verdict, Verdict::Pass);
    assert_eq!(
        verdict.target_arch_abi.triple,
        TargetTriple::Aarch64LinuxGnu
    );
}

#[test]
fn bytes_mode_impl_zeroes_relocated_call_operands() {
    let target_src = r#"
#include <stdint.h>
__attribute__((noinline))
uint64_t callee_fn(uint64_t x) { return x ^ 9ULL; }
uint64_t caller_fn(uint64_t x) { return callee_fn(x + 1ULL) + 5ULL; }
"#;
    let cand_src = r#"
#include <stdint.h>
extern uint64_t callee_fn(uint64_t x);
uint64_t caller_fn(uint64_t x) { return callee_fn(x + 1ULL) + 5ULL; }
"#;

    for triple in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
        let elf = build_elf(triple, "caller_fn", target_src);
        let (va, hash) = fn_va_and_hash(&elf, "caller_fn");

        let req = VerifyRequest {
            nonce: [0x24; 32],
            seed: [0x34; 32],
            fn_id: FnId {
                binary_sha256: BinarySha256::digest(&elf),
                slice_id: SliceId::Thin,
                entry_va: va,
            },
            expected_fn_hash: hash,
            mode: CheckMode::Bytes,
            claim_value: ClaimValue::Impl(ImplClaimValue {
                source: cand_src.to_string(),
                stub_spec: Vec::new(),
                input_domain: Vec::new(),
            }),
            min_block_coverage_bps: 9000,
            max_cases: 64,
        };

        let verdict = run_verify_check(&test_config(), &elf, &req).unwrap();
        assert_eq!(
            verdict.verdict,
            Verdict::Pass,
            "relocation-masked bytes mode failed for {triple}"
        );
    }
}

#[test]
fn equiv_written_pages_detects_global_data_mutation() {
    let target_src = r#"
#include <stdint.h>
volatile uint64_t G_STATE = 10ULL;
uint64_t bump_global(uint64_t x) {
    G_STATE = G_STATE + x;
    return x ^ 3ULL;
}
"#;
    let elf = build_elf("x86_64-unknown-linux-gnu", "bump_global", target_src);
    let parsed = parse_target_slice(&elf, SliceId::Thin).unwrap();
    let g_va = *parsed.symbols.get("G_STATE").expect("G_STATE sym");
    let (va, hash) = fn_va_and_hash(&elf, "bump_global");

    // Matching candidate mutates G_STATE at its exact target data VA (mapped in candidate-emu!).
    let good_cand = format!(
        r#"
#include <stdint.h>
uint64_t cand_bump(uint64_t x) {{
    volatile uint64_t *g = (volatile uint64_t *)0x{g_va:x}ULL;
    *g = *g + x;
    return x ^ 3ULL;
}}
"#
    );
    // Buggy candidate returns the right value but forgets to update G_STATE!
    let bad_cand = r#"
#include <stdint.h>
uint64_t cand_bump(uint64_t x) {
    return x ^ 3ULL;
}
"#;

    let req_good = VerifyRequest {
        nonce: [0x25; 32],
        seed: [0x35; 32],
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(&elf),
            slice_id: SliceId::Thin,
            entry_va: va,
        },
        expected_fn_hash: hash,
        mode: CheckMode::Equiv,
        claim_value: ClaimValue::Impl(ImplClaimValue {
            source: good_cand,
            stub_spec: Vec::new(),
            input_domain: vec![u64_domain(0, 1, 500, vec![1, 7])],
        }),
        min_block_coverage_bps: 9000,
        max_cases: 128,
    };
    let v_good = run_verify_check(&test_config(), &elf, &req_good).unwrap();
    assert_eq!(v_good.verdict, Verdict::Pass);

    let mut req_bad = req_good;
    req_bad.claim_value = ClaimValue::Impl(ImplClaimValue {
        source: bad_cand.to_string(),
        stub_spec: Vec::new(),
        input_domain: vec![u64_domain(0, 1, 500, vec![1, 7])],
    });
    let v_bad = run_verify_check(&test_config(), &elf, &req_bad).unwrap();
    assert_eq!(v_bad.verdict, Verdict::Fail);
    assert_eq!(
        v_bad.fail_feedback.unwrap().observable,
        ObservableKind::WrittenPage
    );
}

#[test]
fn equiv_sat_mul_16bit_mask_omission_soundness_regression() {
    let target_src = r#"
#include <stdint.h>
uint64_t sat_mul(uint64_t a, uint64_t b) {
    uint64_t x = (a & 0xffff) * (b & 0xffff);
    return x > 100000ULL ? 100000ULL : x;
}
"#;
    let good_cand = r#"
#include <stdint.h>
uint64_t sat_mul(uint64_t a, uint64_t b) {
    uint64_t p = (uint64_t)(uint16_t)a * (uint16_t)b;
    return p > 100000 ? 100000 : p;
}
"#;
    // Buggy `plain-cli` candidate from Track E2: drops the 16-bit masks.
    let buggy_cand = r#"
#include <stdint.h>
uint64_t sat_mul(uint64_t a, uint64_t b) {
    uint64_t x = a * b;
    return x > 100000 ? 100000 : x;
}
"#;

    let elf = build_elf("x86_64-unknown-linux-gnu", "sat_mul", target_src);
    let (va, hash) = fn_va_and_hash(&elf, "sat_mul");
    let seed = Sha256::digest(b"lyse-bench-eval-v1/plain-cli/sat-mul").0;

    let input_domain = vec![
        u64_domain(0, 0, 1 << 40, vec![0, 1, 2, 255, 65535, 65536]),
        u64_domain(1, 0, 1 << 40, vec![0, 1, 2, 255, 65535, 65536]),
    ];

    // 1. Correct candidate must pass 1024 cases + full boundary product.
    let req_good = VerifyRequest {
        nonce: [0x66; 32],
        seed,
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(&elf),
            slice_id: SliceId::Thin,
            entry_va: va,
        },
        expected_fn_hash: hash,
        mode: CheckMode::Equiv,
        claim_value: ClaimValue::Impl(ImplClaimValue {
            source: good_cand.to_string(),
            stub_spec: Vec::new(),
            input_domain: input_domain.clone(),
        }),
        min_block_coverage_bps: 9000,
        max_cases: 1024,
    };
    let v_good = run_verify_check(&test_config(), &elf, &req_good).unwrap();
    assert_eq!(v_good.verdict, Verdict::Pass, "v_good = {v_good:?}");
    assert_eq!(v_good.cases_run, 1024);
    assert!(v_good.coverage.meets_threshold_bps(9000));
    assert!(v_good.fail_feedback.is_none());

    // 2. Buggy mask-omitting candidate MUST fail with stingy FailFeedback!
    let mut req_bad = req_good.clone();
    req_bad.claim_value = ClaimValue::Impl(ImplClaimValue {
        source: buggy_cand.to_string(),
        stub_spec: Vec::new(),
        input_domain,
    });
    let v_bad = run_verify_check(&test_config(), &elf, &req_bad).unwrap();
    assert_eq!(v_bad.verdict, Verdict::Fail, "v_bad = {v_bad:?}");
    let fb = v_bad.fail_feedback.expect("stingy fail feedback present");
    assert_eq!(fb.observable, ObservableKind::ReturnValue);
    assert!(fb.target_pc >= va);
    // INV-ATT-5: diverging_input encodes only the two 8-byte concrete arguments (no outputs).
    assert_eq!(fb.diverging_input.len(), 16);
    let a = u64::from_le_bytes(fb.diverging_input[0..8].try_into().unwrap());
    let b = u64::from_le_bytes(fb.diverging_input[8..16].try_into().unwrap());
    let gt_out = ((a & 0xffff) * (b & 0xffff)).min(100_000);
    let cand_out = a.wrapping_mul(b).min(100_000);
    assert_ne!(
        gt_out, cand_out,
        "reported counterexample ({a}, {b}) must actually diverge"
    );

    // 3. Even with NO explicit boundary_values declared, classic width boundaries
    //    and log-uniform sampling must still reject the mask-omitting candidate!
    let mut req_no_declared = req_good;
    req_no_declared.claim_value = ClaimValue::Impl(ImplClaimValue {
        source: buggy_cand.to_string(),
        stub_spec: Vec::new(),
        input_domain: vec![
            u64_domain(0, 0, 1 << 40, Vec::new()),
            u64_domain(1, 0, 1 << 40, Vec::new()),
        ],
    });
    let v_no_declared = run_verify_check(&test_config(), &elf, &req_no_declared).unwrap();
    assert_eq!(v_no_declared.verdict, Verdict::Fail);
    assert_eq!(
        v_no_declared.fail_feedback.unwrap().observable,
        ObservableKind::ReturnValue
    );
}

#[test]
fn s2_fn_hash_check_enforces_nonzero_mismatch_and_allows_zero_fresh_binding() {
    let src = r#"
#include <stdint.h>
uint64_t fresh_fn(uint64_t x) { return (x ^ 0x5aULL) + 3ULL; }
"#;
    let elf = build_elf("x86_64-unknown-linux-gnu", "fresh_fn", src);
    let (va, real_hash) = fn_va_and_hash(&elf, "fresh_fn");
    assert_ne!(real_hash.hash, Sha256::ZERO);

    let wrong_hash = FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::from_bytes([0xee; 32]),
    };
    let zero_hash = FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::ZERO,
    };

    for mode in [CheckMode::Equiv, CheckMode::Bytes] {
        // (a) Non-zero wrong expected_fn_hash MUST still return Inconclusive(FnHashMismatch) (INV-2B-7).
        let req_mismatch = VerifyRequest {
            nonce: [0x91; 32],
            seed: [0x92; 32],
            fn_id: FnId {
                binary_sha256: BinarySha256::digest(&elf),
                slice_id: SliceId::Thin,
                entry_va: va,
            },
            expected_fn_hash: wrong_hash,
            mode,
            claim_value: ClaimValue::Impl(ImplClaimValue {
                source: src.to_string(),
                stub_spec: Vec::new(),
                input_domain: vec![u64_domain(0, 0, 100, vec![0, 1])],
            }),
            min_block_coverage_bps: 9000,
            max_cases: 64,
        };
        let v_mismatch = run_verify_check(&test_config(), &elf, &req_mismatch).unwrap();
        assert_eq!(
            v_mismatch.verdict,
            Verdict::Inconclusive(InconclusiveReason::FnHashMismatch),
            "non-zero wrong hash must fail INV-2B-7 in mode {mode:?}"
        );
        assert_eq!(v_mismatch.fn_content_hash, real_hash);
        assert_eq!(v_mismatch.cases_run, 0);

        // (b) Unset/zero expected_fn_hash allows fresh binding (INV-ID-3) and returns the
        //     exact recomputed fn_content_hash in TypedVerdict.
        let mut req_zero = req_mismatch;
        req_zero.expected_fn_hash = zero_hash;
        let v_fresh = run_verify_check(&test_config(), &elf, &req_zero).unwrap();
        assert_eq!(
            v_fresh.verdict,
            Verdict::Pass,
            "zero hash must allow fresh verification in mode {mode:?}"
        );
        assert_eq!(v_fresh.fn_content_hash, real_hash);
    }
}

#[test]
fn s6_hostile_candidate_asm_naked_and_arbitrary_include_rejected() {
    let target_src = r#"
#include <stdint.h>
uint64_t clean_add(uint64_t x) { return x + 7ULL; }
"#;
    let elf = build_elf("x86_64-unknown-linux-gnu", "clean_add", target_src);
    let parsed = parse_target_slice(&elf, SliceId::Thin).unwrap();
    let arch_abi = parsed.arch_abi.expect("arch_abi");
    let (va, hash) = fn_va_and_hash(&elf, "clean_add");

    let hostile_sources = [
        (
            "inline_asm",
            r#"
#include <stdint.h>
uint64_t clean_add(uint64_t x) {
    __asm__(".byte 0x90");
    return x + 7ULL;
}
"#,
        ),
        (
            "naked_attr",
            r#"
#include <stdint.h>
__attribute__((naked))
uint64_t clean_add(uint64_t x) {
    return x + 7ULL;
}
"#,
        ),
        (
            "include_etc_passwd",
            r#"
#include "/etc/passwd"
uint64_t clean_add(uint64_t x) { return x + 7ULL; }
"#,
        ),
        (
            "include_dev_vdb",
            r#"
#include "/dev/vdb"
uint64_t clean_add(uint64_t x) { return x + 7ULL; }
"#,
        ),
        (
            "embed_dev_vdb",
            r#"
#embed "/dev/vdb"
uint64_t clean_add(uint64_t x) { return x + 7ULL; }
"#,
        ),
        (
            "pragma_directive",
            r#"
#pragma message("hostile")
#include <stdint.h>
uint64_t clean_add(uint64_t x) { return x + 7ULL; }
"#,
        ),
    ];

    let cfg = test_config();
    for (name, src) in hostile_sources {
        // 1. Direct Zone 2B compiler check MUST independently reject (A3 defense-in-depth).
        let compile_err = compile_candidate_object(
            src,
            arch_abi,
            cfg.clang_path.as_deref(),
            cfg.scratch_dir.as_deref(),
        )
        .expect_err(&format!("compile_candidate_object must reject {name}"));
        assert!(
            matches!(compile_err, CompileError::DisallowedSource(_)),
            "expected DisallowedSource for {name}, got {compile_err:?}"
        );

        // 2. End-to-end `run_verify_check` MUST NEVER produce `Pass`.
        let req = VerifyRequest {
            nonce: [0xa5; 32],
            seed: [0x5a; 32],
            fn_id: FnId {
                binary_sha256: BinarySha256::digest(&elf),
                slice_id: SliceId::Thin,
                entry_va: va,
            },
            expected_fn_hash: hash,
            mode: CheckMode::Equiv,
            claim_value: ClaimValue::Impl(ImplClaimValue {
                source: src.to_string(),
                stub_spec: Vec::new(),
                input_domain: vec![u64_domain(0, 0, 100, vec![0, 1])],
            }),
            min_block_coverage_bps: 9000,
            max_cases: 32,
        };
        match run_verify_check(&cfg, &elf, &req) {
            Ok(v) => {
                assert_eq!(
                    v.verdict,
                    Verdict::Inconclusive(InconclusiveReason::CompileError),
                    "hostile candidate {name} must never run, got {:?}",
                    v.verdict
                );
                assert_eq!(v.cases_run, 0);
                assert!(v.fail_feedback.is_none());
            }
            Err(VerifyError::InvalidClaim(_)) => {}
            Err(other) => panic!("unexpected error for hostile candidate {name}: {other}"),
        }
    }
}

/// Compile C source into a relocatable `.o`/`.obj` object using `clang` (no linking).
fn build_reloc_obj(triple: &str, c_source: &str) -> Vec<u8> {
    let id = FIXTURE_ID.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir();
    let c_path = dir.join(format!("lyse-e2e-obj-{pid}-{id}.c"));
    let o_path = dir.join(format!("lyse-e2e-obj-{pid}-{id}.o"));

    std::fs::write(&c_path, c_source).expect("write fixture C");

    let clang = resolve_clang_path(None);
    let status = Command::new(&clang)
        .env_remove("NIX_CFLAGS_COMPILE")
        .env_remove("NIX_LDFLAGS")
        .env_remove("NIX_CC_WRAPPER_TARGET_HOST_arm64_apple_darwin")
        .args([
            &format!("--target={triple}"),
            "-std=c17",
            "-ffreestanding",
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-fno-exceptions",
            "-O2",
            "-c",
        ])
        .arg(&c_path)
        .arg("-o")
        .arg(&o_path)
        .status()
        .expect("invoke clang");
    assert!(status.success(), "clang -c failed for {triple}");

    let bytes = std::fs::read(&o_path).expect("read relocatable object");
    let _ = std::fs::remove_file(&c_path);
    let _ = std::fs::remove_file(&o_path);
    bytes
}

#[test]
fn w2_objdiff_relocation_aware_exact_match_x86_64_and_aarch64() {
    let target_obj_src = r#"
#include <stdint.h>
extern uint64_t target_helper_alpha(uint64_t x);
uint64_t target_dispatch(uint64_t x, uint64_t y) {
    uint64_t a = target_helper_alpha(x ^ 0x1234ULL);
    if ((a & 1ULL) != 0ULL) {
        return (a >> 1) + (y ^ 0x55ULL);
    }
    return (a >> 1) ^ (y + 17ULL);
}
"#;
    let cand_obj_src = r#"
#include <stdint.h>
extern uint64_t cand_helper_beta(uint64_t x);
uint64_t cand_dispatch(uint64_t x, uint64_t y) {
    uint64_t a = cand_helper_beta(x ^ 0x1234ULL);
    if ((a & 1ULL) != 0ULL) {
        return (a >> 1) + (y ^ 0x55ULL);
    }
    return (a >> 1) ^ (y + 17ULL);
}
"#;
    // Linked ELF version where `target_helper_alpha` is resolved to a concrete VA.
    let target_linked_src = r#"
#include <stdint.h>
__attribute__((noinline))
uint64_t target_helper_alpha(uint64_t x) { return (x * 7ULL) ^ 0x99ULL; }
uint64_t target_dispatch(uint64_t x, uint64_t y) {
    uint64_t a = target_helper_alpha(x ^ 0x1234ULL);
    if ((a & 1ULL) != 0ULL) {
        return (a >> 1) + (y ^ 0x55ULL);
    }
    return (a >> 1) ^ (y + 17ULL);
}
"#;

    let cfg = test_config();
    for triple in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
        // (a) Direct relocatable ELF `.o` vs `.o` comparison with different function
        //     names AND different relocation target symbols.
        let target_o = build_reloc_obj(triple, target_obj_src);
        let cand_o = build_reloc_obj(triple, cand_obj_src);
        let summary = diff_elf_coff_objects(
            &target_o,
            &cand_o,
            Some("target_dispatch"),
            Some("cand_dispatch"),
        )
        .unwrap_or_else(|e| panic!("diff_elf_coff_objects failed for {triple}: {e}"));
        assert!(summary.used_objdiff, "expected objdiff-core for {triple}");
        assert_eq!(
            summary.match_percent, 100.0,
            "expected 100% match for {triple}: {summary:?}"
        );
        assert!(
            summary.is_exact_match(),
            "expected exact match for {triple}: {summary:?}"
        );
        assert!(summary.total_insns > 0);
        assert_eq!(summary.matched_insns, summary.total_insns);
        assert_eq!(summary.first_mismatch_offset, None);

        // (b) Linked ELF executable (concrete relocated call VA) vs candidate `.o`
        //     through `check_impl_bytes_with_summary` AND full `run_verify_check`.
        let elf = build_elf(triple, "target_dispatch", target_linked_src);
        let parsed = parse_target_slice(&elf, SliceId::Thin).unwrap();
        let va = *parsed
            .symbols
            .get("target_dispatch")
            .expect("target_dispatch sym");
        let (func, hash) = parsed
            .analyze_function(va)
            .expect("analyze target_dispatch");
        let isa = parsed.isa.expect("isa");
        let arch_abi = parsed.arch_abi.expect("arch_abi");

        let claim_val = ImplClaimValue {
            source: cand_obj_src.to_string(),
            stub_spec: Vec::new(),
            input_domain: Vec::new(),
        };
        let (verdict, opt_summary) = check_impl_bytes_with_summary(
            [0x41; 32],
            &parsed,
            isa,
            arch_abi,
            va,
            func.span(),
            hash,
            &claim_val,
            cfg.clang_path.as_deref(),
            cfg.scratch_dir.as_deref(),
        )
        .unwrap();
        let s = opt_summary.expect("summary present");
        assert!(
            s.used_objdiff,
            "expected objdiff-core on linked ELF for {triple}"
        );
        assert_eq!(
            s.match_percent, 100.0,
            "linked ELF summary for {triple}: {s:?}"
        );
        assert!(s.is_exact_match());
        assert_eq!(s.first_mismatch_offset, None);
        assert_eq!(verdict.verdict, Verdict::Pass, "expected Pass for {triple}");
        assert!(verdict.fail_feedback.is_none());

        let req = VerifyRequest {
            nonce: [0x42; 32],
            seed: [0x43; 32],
            fn_id: FnId {
                binary_sha256: BinarySha256::digest(&elf),
                slice_id: SliceId::Thin,
                entry_va: va,
            },
            expected_fn_hash: hash,
            mode: CheckMode::Bytes,
            claim_value: ClaimValue::Impl(claim_val),
            min_block_coverage_bps: 9000,
            max_cases: 64,
        };
        let e2e_verdict = run_verify_check(&cfg, &elf, &req).unwrap();
        assert_eq!(e2e_verdict.verdict, Verdict::Pass);
    }
}

#[test]
fn w2_objdiff_fuzzy_score_and_stingy_feedback_inv_att_5() {
    // Target embeds distinctive secret symbol names and a distinctive 64-bit constant
    // to prove INV-ATT-5 redaction on bytes-mode failure feedback.
    let target_src = r#"
#include <stdint.h>
__attribute__((noinline))
uint64_t LYSE_SECRET_CALLEE_a1b2c3(uint64_t x) { return x ^ 11ULL; }
uint64_t LYSE_SECRET_TARGET_FN_9f8e7d(uint64_t x, uint64_t y) {
    uint64_t a = LYSE_SECRET_CALLEE_a1b2c3(x + 3ULL);
    uint64_t b = (a ^ 0x5ec7e7c0ffee1234ULL) + (y << 2);
    if ((b & 7ULL) == 3ULL) {
        return (b >> 1) ^ 0x13572468ULL;
    }
    return (b + x) ^ (y >> 1);
}
"#;
    let target_obj_src = r#"
#include <stdint.h>
extern uint64_t LYSE_SECRET_CALLEE_a1b2c3(uint64_t x);
uint64_t LYSE_SECRET_TARGET_FN_9f8e7d(uint64_t x, uint64_t y) {
    uint64_t a = LYSE_SECRET_CALLEE_a1b2c3(x + 3ULL);
    uint64_t b = (a ^ 0x5ec7e7c0ffee1234ULL) + (y << 2);
    if ((b & 7ULL) == 3ULL) {
        return (b >> 1) ^ 0x13572468ULL;
    }
    return (b + x) ^ (y >> 1);
}
"#;
    // Slightly different candidate: matches almost every instruction, differing only
    // in the final shift/xor constant.
    let slightly_diff_cand = r#"
#include <stdint.h>
extern uint64_t cand_callee(uint64_t x);
uint64_t cand_fn(uint64_t x, uint64_t y) {
    uint64_t a = cand_callee(x + 3ULL);
    uint64_t b = (a ^ 0x5ec7e7c0ffee1234ULL) + (y << 2);
    if ((b & 7ULL) == 3ULL) {
        return (b >> 1) ^ 0x99999999ULL;
    }
    return (b + x) ^ (y >> 1);
}
"#;

    let cfg = test_config();
    let secret_const: u64 = 0x5ec7_e7c0_ffee_1234;
    let secret_le = secret_const.to_le_bytes();
    let secret_be = secret_const.to_be_bytes();

    for triple in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
        // (a) Direct `.o` vs `.o` fuzzy score via `diff_elf_coff_objects`.
        let target_o = build_reloc_obj(triple, target_obj_src);
        let cand_o = build_reloc_obj(triple, slightly_diff_cand);
        let obj_summary = diff_elf_coff_objects(
            &target_o,
            &cand_o,
            Some("LYSE_SECRET_TARGET_FN_9f8e7d"),
            Some("cand_fn"),
        )
        .unwrap_or_else(|e| panic!("diff_elf_coff_objects failed for {triple}: {e}"));
        assert!(
            obj_summary.used_objdiff,
            "expected objdiff-core for {triple}"
        );
        assert!(
            obj_summary.match_percent > 0.0 && obj_summary.match_percent < 100.0,
            "expected partial fuzzy score for {triple}, got {obj_summary:?}"
        );
        assert!(obj_summary.total_insns > 2);
        assert!(
            obj_summary.matched_insns > 0 && obj_summary.matched_insns < obj_summary.total_insns
        );
        assert!(obj_summary.first_mismatch_offset.is_some());
        assert!(!obj_summary.is_exact_match());

        // (b) End-to-end `check_impl_bytes_with_summary` on linked ELF.
        let elf = build_elf(triple, "LYSE_SECRET_TARGET_FN_9f8e7d", target_src);
        let parsed = parse_target_slice(&elf, SliceId::Thin).unwrap();
        let va = *parsed
            .symbols
            .get("LYSE_SECRET_TARGET_FN_9f8e7d")
            .expect("target sym");
        let (func, hash) = parsed.analyze_function(va).expect("analyze target");
        let isa = parsed.isa.expect("isa");
        let arch_abi = parsed.arch_abi.expect("arch_abi");

        let (verdict, opt_summary) = check_impl_bytes_with_summary(
            [0x51; 32],
            &parsed,
            isa,
            arch_abi,
            va,
            func.span(),
            hash,
            &ImplClaimValue {
                source: slightly_diff_cand.to_string(),
                stub_spec: Vec::new(),
                input_domain: Vec::new(),
            },
            cfg.clang_path.as_deref(),
            cfg.scratch_dir.as_deref(),
        )
        .unwrap();
        let summary = opt_summary.expect("summary present");
        assert!(summary.used_objdiff, "expected objdiff-core for {triple}");
        assert!(
            summary.match_percent > 0.0 && summary.match_percent < 100.0,
            "expected fuzzy score for {triple}: {summary:?}"
        );
        let mismatch_off = summary
            .first_mismatch_offset
            .expect("first_mismatch_offset present");
        assert!(
            mismatch_off > 0,
            "mismatch should be after matching prologue for {triple}"
        );
        assert_eq!(verdict.verdict, Verdict::Fail);

        let fb = verdict.fail_feedback.expect("stingy fail feedback");
        assert_eq!(fb.observable, ObservableKind::OutBuffer);
        assert_eq!(fb.target_pc, va + mismatch_off);
        // Bounded 16-byte numeric feedback: first_off(8) + match_bps(2) + total(2) + matched(2) + kind(1) + flags(1).
        assert_eq!(fb.diverging_input.len(), 16);
        let encoded_off = u64::from_le_bytes(fb.diverging_input[0..8].try_into().unwrap());
        let encoded_bps = u16::from_le_bytes(fb.diverging_input[8..10].try_into().unwrap());
        let encoded_kind = BytesDiffKind::from_u8(fb.diverging_input[14]).expect("valid diff kind");
        assert_eq!(encoded_off, mismatch_off);
        assert!(encoded_bps > 0 && encoded_bps < 10_000);
        assert_ne!(encoded_kind, BytesDiffKind::None);
        assert_eq!(fb.diverging_input[15] & 1, 1, "used_objdiff flag bit set");

        // INV-ATT-5: NEVER leak raw target symbol names, callee names, or target constants.
        let hex = fb.diverging_input_hex();
        assert!(!hex.contains("5ec7e7c0ffee1234"));
        assert!(!hex.contains("3412eeffc0e7c75e"));
        assert!(
            !fb.diverging_input
                .windows(8)
                .any(|w| w == secret_le || w == secret_be)
        );
        assert!(
            !fb.diverging_input
                .windows(6)
                .any(|w| w == b"SECRET" || w == b"9f8e7d" || w == b"a1b2c3")
        );
    }
}

#[test]
fn w2_objdiff_coff_x86_64_pass_and_fuzzy_fail() {
    let target_src = r#"
#include <stdint.h>
extern uint64_t coff_helper_target(uint64_t v);
uint64_t coff_work(uint64_t x, uint64_t y) {
    uint64_t h = coff_helper_target(x ^ 0x42ULL);
    if ((h & 1ULL) != 0ULL) {
        return (h >> 1) + (y ^ 0x77ULL);
    }
    return (h >> 1) ^ (y + 9ULL);
}
"#;
    let matching_cand_src = r#"
#include <stdint.h>
extern uint64_t coff_helper_cand(uint64_t v);
uint64_t coff_cand_work(uint64_t x, uint64_t y) {
    uint64_t h = coff_helper_cand(x ^ 0x42ULL);
    if ((h & 1ULL) != 0ULL) {
        return (h >> 1) + (y ^ 0x77ULL);
    }
    return (h >> 1) ^ (y + 9ULL);
}
"#;
    let fuzzy_diff_cand_src = r#"
#include <stdint.h>
extern uint64_t coff_helper_cand(uint64_t v);
uint64_t coff_cand_work(uint64_t x, uint64_t y) {
    uint64_t h = coff_helper_cand(x ^ 0x42ULL);
    if ((h & 1ULL) != 0ULL) {
        return (h >> 1) + (y ^ 0x88ULL);
    }
    return (h >> 1) ^ (y + 9ULL);
}
"#;

    let triple = "x86_64-pc-windows-msvc";
    let target_obj = build_reloc_obj(triple, target_src);
    let cand_match_obj = build_reloc_obj(triple, matching_cand_src);
    let cand_diff_obj = build_reloc_obj(triple, fuzzy_diff_cand_src);

    // 1. Direct COFF `.obj` vs `.obj` relocation-aware exact match.
    let s_match = diff_elf_coff_objects(
        &target_obj,
        &cand_match_obj,
        Some("coff_work"),
        Some("coff_cand_work"),
    )
    .expect("COFF objdiff exact match");
    assert!(s_match.used_objdiff);
    assert_eq!(s_match.match_percent, 100.0);
    assert!(s_match.is_exact_match());
    assert_eq!(s_match.first_mismatch_offset, None);

    // 2. Direct COFF `.obj` vs `.obj` fuzzy partial match.
    let s_diff = diff_elf_coff_objects(
        &target_obj,
        &cand_diff_obj,
        Some("coff_work"),
        Some("coff_cand_work"),
    )
    .expect("COFF objdiff fuzzy diff");
    assert!(s_diff.used_objdiff);
    assert!(
        s_diff.match_percent > 0.0 && s_diff.match_percent < 100.0,
        "expected partial COFF match_percent, got {s_diff:?}"
    );
    assert!(s_diff.first_mismatch_offset.is_some());

    // 3. `check_impl_bytes_with_summary` on a PE/COFF target returns `Unsupported` with
    //    `ConstOnly` (S2: `pe-x86_64` `check-bytes` is `degraded(const_only)` per §8.1).
    let cfg = test_config();
    let parsed = parse_target_slice(&target_obj, SliceId::Thin).expect("parse COFF target");
    let va = *parsed.symbols.get("coff_work").expect("coff_work sym");
    let (func, hash) = parsed.analyze_function(va).expect("analyze coff_work");
    let isa = parsed.isa.expect("isa");
    let arch_abi = parsed.arch_abi.expect("arch_abi");
    assert_eq!(arch_abi.triple, TargetTriple::X86_64PcWindowsMsvc);

    let (v_unsup, sum_unsup) = check_impl_bytes_with_summary(
        [0x61; 32],
        &parsed,
        isa,
        arch_abi,
        va,
        func.span(),
        hash,
        &ImplClaimValue {
            source: matching_cand_src.to_string(),
            stub_spec: Vec::new(),
            input_domain: Vec::new(),
        },
        cfg.clang_path.as_deref(),
        cfg.scratch_dir.as_deref(),
    )
    .unwrap();
    assert!(sum_unsup.is_none());
    assert_eq!(v_unsup.verdict, Verdict::Unsupported);
    assert_eq!(v_unsup.assumptions, vec![AssumptionCode::ConstOnly]);
}

#[test]
fn w2_macho_arm64_falls_back_cleanly_from_objdiff() {
    let src = r#"
#include <stdint.h>
uint64_t macho_mix(uint64_t x, uint64_t y) {
    uint64_t v = x ^ y;
    if (v & 1ULL) {
        return (v >> 1) ^ 0xedb88320ULL;
    }
    return (v >> 1) + 5ULL;
}
"#;
    let diff_src = r#"
#include <stdint.h>
uint64_t macho_mix(uint64_t x, uint64_t y) {
    uint64_t v = x ^ y;
    if (v & 1ULL) {
        return (v >> 1) ^ 0x11111111ULL;
    }
    return (v >> 1) + 5ULL;
}
"#;
    let macho = build_macho_obj("arm64-apple-darwin", src);
    let macho_diff = build_macho_obj("arm64-apple-darwin", diff_src);

    // Direct `diff_elf_coff_objects` cleanly reports UnsupportedContainer for Mach-O.
    assert_eq!(
        diff_elf_coff_objects(&macho, &macho_diff, None, None),
        Err(BytesDiffError::UnsupportedContainer)
    );

    // `check_impl_bytes_with_summary` falls back cleanly to `object` relocation masking.
    let cfg = test_config();
    let parsed = parse_target_slice(&macho, SliceId::Thin).expect("parse Mach-O");
    let va = *parsed.symbols.get("macho_mix").expect("macho_mix sym");
    let (func, hash) = parsed.analyze_function(va).expect("analyze macho_mix");
    let isa = parsed.isa.expect("isa");
    let arch_abi = parsed.arch_abi.expect("arch_abi");

    let (v_pass, s_pass) = check_impl_bytes_with_summary(
        [0x71; 32],
        &parsed,
        isa,
        arch_abi,
        va,
        func.span(),
        hash,
        &ImplClaimValue {
            source: src.to_string(),
            stub_spec: Vec::new(),
            input_domain: Vec::new(),
        },
        cfg.clang_path.as_deref(),
        cfg.scratch_dir.as_deref(),
    )
    .unwrap();
    let s_pass = s_pass.expect("Mach-O pass summary");
    assert!(!s_pass.used_objdiff);
    assert_eq!(s_pass.match_percent, 100.0);
    assert_eq!(v_pass.verdict, Verdict::Pass);

    let (v_fail, s_fail) = check_impl_bytes_with_summary(
        [0x72; 32],
        &parsed,
        isa,
        arch_abi,
        va,
        func.span(),
        hash,
        &ImplClaimValue {
            source: diff_src.to_string(),
            stub_spec: Vec::new(),
            input_domain: Vec::new(),
        },
        cfg.clang_path.as_deref(),
        cfg.scratch_dir.as_deref(),
    )
    .unwrap();
    let s_fail = s_fail.expect("Mach-O fail summary");
    assert!(!s_fail.used_objdiff);
    assert!(s_fail.match_percent < 100.0);
    assert!(s_fail.first_mismatch_offset.is_some());
    assert_eq!(v_fail.verdict, Verdict::Fail);
    assert!(v_fail.fail_feedback.is_some());
}
