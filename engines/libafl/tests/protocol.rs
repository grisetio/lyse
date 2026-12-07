//! Closed protocol tests for `w-libafl`: in-process service over framed byte
//! streams, and the built binary without the `libafl-fuzz` feature.

mod common;

use std::io::Cursor;
use std::process::Command;

use common::{ENTRY, failing_service, responses, scratch_dir, service, spec};
use lyse_engine_libafl::corpus::DiskStore;
use lyse_engine_libafl::wire::{CrashKind, FuzzRequest, FuzzResponse, InputId, LoopKind};
use lyse_engine_libafl::{EngineError, detail, serve};
use lyse_proto::claim::SubmittableClaimTier;
use lyse_proto::id::SliceSha256;
use lyse_proto::wire::{ErrorCode, TypedError};

fn run(svc: &mut lyse_engine_libafl::Service, input: Vec<u8>) -> Vec<FuzzResponse> {
    let mut out = Vec::new();
    serve(&mut Cursor::new(input), &mut out, svc).unwrap();
    responses(&out)
}

#[test]
fn campaign_streams_findings_progress_then_done() {
    let dir = scratch_dir("proto");
    let store = DiskStore::open(&dir).unwrap();
    let seed = store.put(b"hello!").unwrap();
    let mut svc = service(Some(store.clone()));
    let req = FuzzRequest::Campaign(spec(vec![seed, InputId::of(b"missing")]));
    let rs = run(&mut svc, req.encode_frame().unwrap());

    let findings: Vec<_> = rs
        .iter()
        .filter_map(|r| match r {
            FuzzResponse::Finding(f) => Some(*f),
            _ => None,
        })
        .collect();
    assert_eq!(findings.len(), 1, "one (kind, pc) signature");
    let f = findings[0];
    assert_eq!(f.entry_va, ENTRY);
    assert_eq!(f.kind, CrashKind::SegvWrite);
    assert_eq!(f.input, InputId::of(b"hello!"));
    assert_eq!(f.minimized, InputId::of(b"!"));
    assert_eq!(f.tier, SubmittableClaimTier::Evidenced);
    // Both inputs are in the store under their content addresses.
    assert_eq!(store.get(&f.input, 64).as_deref(), Some(&b"hello!"[..]));
    assert_eq!(store.get(&f.minimized, 64).as_deref(), Some(&b"!"[..]));

    assert!(rs.iter().any(|r| matches!(r, FuzzResponse::Progress(_))));
    match rs.last().unwrap() {
        FuzzResponse::Done(s) => {
            assert_eq!(s.execs, 5_000);
            assert_eq!(s.unique_findings, 1);
            assert_eq!(s.seeds_rejected, 1);
            assert!(s.budget_exhausted);
        }
        other => panic!("unexpected {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wrong_slice_and_engine_errors_are_typed() {
    let mut svc = service(None);
    let mut s = spec(vec![]);
    s.slice_sha256 = SliceSha256::digest(b"other");
    let rs = run(&mut svc, FuzzRequest::Campaign(s).encode_frame().unwrap());
    assert_eq!(
        rs,
        vec![FuzzResponse::Error(TypedError::new(
            ErrorCode::SampleHashMismatch,
            detail::NONE
        ))]
    );

    for (e, code, d) in [
        (
            EngineError::BackendNotBuilt,
            ErrorCode::TierUnavailable,
            detail::BACKEND_NOT_BUILT,
        ),
        (
            EngineError::EntryUnmapped,
            ErrorCode::NotFound,
            detail::ENTRY_UNMAPPED,
        ),
        (
            EngineError::UnsupportedArch,
            ErrorCode::Unsupported,
            detail::UNSUPPORTED_ARCH,
        ),
        (
            EngineError::LoadFailed,
            ErrorCode::WorkerFailed,
            detail::LOAD_FAILED,
        ),
    ] {
        let mut svc = failing_service(e);
        let rs = run(
            &mut svc,
            FuzzRequest::Campaign(spec(vec![])).encode_frame().unwrap(),
        );
        assert_eq!(rs, vec![FuzzResponse::Error(TypedError::new(code, d))]);
    }
}

#[cfg(not(feature = "libafl-fuzz"))]
#[test]
fn libafl_loop_requires_the_feature() {
    let mut svc = service(None);
    let mut s = spec(vec![]);
    s.loop_kind = LoopKind::LibAfl;
    let rs = run(&mut svc, FuzzRequest::Campaign(s).encode_frame().unwrap());
    assert_eq!(
        rs,
        vec![FuzzResponse::Error(TypedError::new(
            ErrorCode::TierUnavailable,
            detail::LOOP_NOT_BUILT
        ))]
    );
}

#[cfg(feature = "libafl-fuzz")]
#[test]
fn libafl_loop_matches_driver_findings() {
    let mut svc = service(None);
    let mut s = spec(vec![]);
    s.max_execs = 20_000;
    let driver: Vec<_> = run(
        &mut svc,
        FuzzRequest::Campaign(s.clone()).encode_frame().unwrap(),
    )
    .into_iter()
    .filter_map(|r| match r {
        FuzzResponse::Finding(f) => Some((f.kind, f.pc, f.minimized, f.tier)),
        _ => None,
    })
    .collect();
    s.loop_kind = LoopKind::LibAfl;
    let libafl: Vec<_> = run(&mut svc, FuzzRequest::Campaign(s).encode_frame().unwrap())
        .into_iter()
        .filter_map(|r| match r {
            FuzzResponse::Finding(f) => Some((f.kind, f.pc, f.minimized, f.tier)),
            _ => None,
        })
        .collect();
    assert!(!driver.is_empty());
    assert_eq!(driver, libafl);
}

#[test]
fn malformed_frame_keeps_stream_in_sync() {
    let mut svc = service(None);
    let mut input = Vec::new();
    input.extend(&3u32.to_le_bytes());
    input.extend(&[0xee, 0xff, 0x00]);
    input.extend(FuzzRequest::Campaign(spec(vec![])).encode_frame().unwrap());
    let rs = run(&mut svc, input);
    assert_eq!(
        rs[0],
        FuzzResponse::Error(TypedError::new(
            ErrorCode::InvalidRequest,
            detail::MALFORMED_FRAME
        ))
    );
    assert!(matches!(rs.last(), Some(FuzzResponse::Done(_))));
}

#[test]
fn oversized_prefix_stops_the_stream() {
    let mut svc = service(None);
    let mut input = Vec::new();
    input.extend(&u32::MAX.to_le_bytes());
    input.extend(FuzzRequest::Campaign(spec(vec![])).encode_frame().unwrap());
    let mut out = Vec::new();
    assert!(serve(&mut Cursor::new(input), &mut out, &mut svc).is_err());
    assert_eq!(
        responses(&out),
        vec![FuzzResponse::Error(TypedError::new(
            ErrorCode::SizeLimitExceeded,
            detail::FRAME_TOO_LARGE
        ))]
    );
}

#[cfg(not(feature = "libafl-fuzz"))]
#[test]
fn binary_without_feature_reports_tier_unavailable() {
    use std::io::Write;
    use std::process::Stdio;

    let dir = scratch_dir("proto-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let sample = dir.join("sample");
    std::fs::write(&sample, b"sample").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_w-libafl"))
        .arg("--sample")
        .arg(&sample)
        .arg("--corpus")
        .arg(dir.join("corpus"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&FuzzRequest::Campaign(spec(vec![])).encode_frame().unwrap())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success());
    assert!(out.stderr.is_empty());
    assert_eq!(
        responses(&out.stdout),
        vec![FuzzResponse::Error(TypedError::new(
            ErrorCode::TierUnavailable,
            detail::BACKEND_NOT_BUILT
        ))]
    );
}

#[test]
fn binary_usage_errors_are_fixed_text() {
    let out = Command::new(env!("CARGO_BIN_EXE_w-libafl"))
        .arg("--bogus-LYSECANARY7f3a9c")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    common::assert_no_canary("usage stderr", &out.stderr);
}
