//! Closed wire protocol tests for `w-binja`: in-process service over framed
//! byte streams, and the built binary without the `binja-sdk` feature.

mod common;

use std::io::Cursor;
use std::process::Command;

use common::{ENTRY, HELPER, HostileBackend};
use lyse_engine_binja::backend::{Backend, BackendError};
use lyse_engine_binja::warp::WarpIndex;
use lyse_engine_binja::{Service, ServiceConfig, WIRE_ENGINE, detail, serve};
use lyse_proto::id::{SliceId, SliceSha256};
use lyse_proto::token::Token;
use lyse_proto::wire::{
    ErrorCode, MAX_FRAME_LEN, TypedError, WireCodec, WorkerRequest, WorkerResponse, read_frame,
};

fn slice() -> SliceSha256 {
    SliceSha256::digest(b"sample")
}

fn service(backend: HostileBackend) -> Service {
    let mut slot = Some(backend);
    Service::new(
        ServiceConfig::new(slice()),
        Box::new(move || {
            slot.take()
                .map(|b| Box::new(b) as Box<dyn Backend>)
                .ok_or(BackendError::InitFailed)
        }),
        WarpIndex::new(),
    )
}

fn frames(reqs: &[WorkerRequest]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in reqs {
        out.extend(r.encode_frame().unwrap());
    }
    out
}

fn responses(mut bytes: &[u8]) -> Vec<WorkerResponse> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        out.push(read_frame::<_, WorkerResponse>(&mut bytes, MAX_FRAME_LEN).unwrap());
    }
    out
}

fn decompile(entry_va: u64) -> WorkerRequest {
    WorkerRequest::DecompileT3 {
        slice_sha256: slice(),
        entry_va,
    }
}

fn analyze() -> WorkerRequest {
    WorkerRequest::AnalyzeT0T1 {
        slice_sha256: slice(),
        slice_id: SliceId::Thin,
        slice_offset: 0,
        slice_len: 6,
    }
}

#[test]
fn decompile_and_analyze_round_trip() {
    let mut svc = service(HostileBackend::new());
    let input = frames(&[decompile(ENTRY), analyze(), decompile(ENTRY)]);
    let mut out = Vec::new();
    serve(&mut Cursor::new(input), &mut out, &mut svc).unwrap();
    let rs = responses(&out);
    assert_eq!(rs.len(), 3);
    match &rs[0] {
        WorkerResponse::DecompileResult {
            entry_va,
            engine,
            tokens,
        } => {
            assert_eq!(*entry_va, ENTRY);
            assert_eq!(*engine, WIRE_ENGINE);
            assert!(tokens.contains(&Token::FnRef(ENTRY)));
            assert!(tokens.contains(&Token::FnRef(HELPER)));
            for t in tokens {
                t.validate().unwrap();
            }
        }
        other => panic!("unexpected {other:?}"),
    }
    match &rs[1] {
        WorkerResponse::T0T1Result(f) => {
            assert_eq!(f.fns.len(), 2);
            assert_eq!(f.calls.len(), 2);
            assert_eq!(f.strs.len(), 2);
            assert_eq!(f.imps.len(), 2);
        }
        other => panic!("unexpected {other:?}"),
    }
    // Cached second answer is identical.
    assert_eq!(rs[0], rs[2]);
}

#[test]
fn wrong_slice_and_unsupported_requests_are_typed_errors() {
    let mut svc = service(HostileBackend::new());
    let other = WorkerRequest::DecompileT3 {
        slice_sha256: SliceSha256::digest(b"other"),
        entry_va: ENTRY,
    };
    let t2 = WorkerRequest::DecompileT2 {
        slice_sha256: slice(),
        entry_va: ENTRY,
    };
    assert_eq!(
        svc.handle(&other),
        WorkerResponse::Error(TypedError::new(ErrorCode::SampleHashMismatch, detail::NONE))
    );
    assert_eq!(
        svc.handle(&t2),
        WorkerResponse::Error(TypedError::new(ErrorCode::Unsupported, detail::NONE))
    );
    assert_eq!(
        svc.handle(&decompile(0xdead)),
        WorkerResponse::Error(TypedError::new(ErrorCode::NotFound, detail::NOT_FOUND))
    );
}

#[test]
fn engine_failures_map_to_closed_codes() {
    let mut b = HostileBackend::new();
    b.fail_decompile = Some(BackendError::EngineFailed);
    let mut svc = service(b);
    assert_eq!(
        svc.handle(&decompile(ENTRY)),
        WorkerResponse::Error(TypedError::new(
            ErrorCode::WorkerFailed,
            detail::ENGINE_FAILED
        ))
    );

    let mut b = HostileBackend::new();
    b.wrong_entry = true;
    let mut svc = service(b);
    assert_eq!(
        svc.handle(&decompile(ENTRY)),
        WorkerResponse::Error(TypedError::new(
            ErrorCode::WorkerFailed,
            detail::ENGINE_FAILED
        ))
    );
}

#[test]
fn open_failure_is_sticky_and_typed() {
    let mut calls = 0u32;
    let mut svc = Service::new(
        ServiceConfig::new(slice()),
        Box::new(move || {
            calls += 1;
            assert_eq!(calls, 1, "backend open retried");
            Err(BackendError::OpenFailed)
        }),
        WarpIndex::new(),
    );
    let want = WorkerResponse::Error(TypedError::new(
        ErrorCode::WorkerFailed,
        detail::OPEN_FAILED,
    ));
    assert_eq!(svc.handle(&decompile(ENTRY)), want);
    assert_eq!(svc.handle(&analyze()), want);
}

#[test]
fn malformed_frame_keeps_stream_in_sync() {
    let mut svc = service(HostileBackend::new());
    let mut input = Vec::new();
    // A well-framed payload with an unknown message tag.
    input.extend(&3u32.to_le_bytes());
    input.extend(&[0xff, 0xff, 0xff]);
    input.extend(frames(&[decompile(ENTRY)]));
    let mut out = Vec::new();
    serve(&mut Cursor::new(input), &mut out, &mut svc).unwrap();
    let rs = responses(&out);
    assert_eq!(
        rs[0],
        WorkerResponse::Error(TypedError::new(
            ErrorCode::InvalidRequest,
            detail::MALFORMED_FRAME
        ))
    );
    assert!(matches!(rs[1], WorkerResponse::DecompileResult { .. }));
}

#[test]
fn oversized_prefix_stops_the_stream() {
    let mut svc = service(HostileBackend::new());
    let mut input = Vec::new();
    input.extend(&u32::MAX.to_le_bytes());
    input.extend(frames(&[decompile(ENTRY)]));
    let mut out = Vec::new();
    assert!(serve(&mut Cursor::new(input), &mut out, &mut svc).is_err());
    let rs = responses(&out);
    assert_eq!(rs.len(), 1);
    assert_eq!(
        rs[0],
        WorkerResponse::Error(TypedError::new(
            ErrorCode::SizeLimitExceeded,
            detail::FRAME_TOO_LARGE
        ))
    );
}

/// The default build has no live engine: the binary must still speak the
/// closed protocol and say nothing on stderr.
#[cfg(not(feature = "binja-sdk"))]
#[test]
fn binary_without_sdk_reports_tier_unavailable() {
    use std::io::Write;
    use std::process::Stdio;

    let dir = std::env::temp_dir().join(format!("lyse-binja-proto-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sample = dir.join("sample");
    std::fs::write(&sample, b"sample").unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_w-binja"))
        .arg("--sample")
        .arg(&sample)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&frames(&[decompile(ENTRY), analyze()]))
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success());
    assert!(out.stderr.is_empty());
    let want = WorkerResponse::Error(TypedError::new(
        ErrorCode::TierUnavailable,
        detail::SDK_NOT_BUILT,
    ));
    assert_eq!(responses(&out.stdout), vec![want.clone(), want]);
}

#[test]
fn binary_usage_errors_are_fixed_text() {
    let out = Command::new(env!("CARGO_BIN_EXE_w-binja"))
        .arg("--bogus-LYSECANARY7f3a9c")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    common::assert_no_canary("usage stderr", &out.stderr);
}

#[test]
fn warp_matches_mark_library_functions_by_index() {
    use lyse_proto::token::lookup_safe_token;
    let mut slot = Some(HostileBackend::new());
    let warp = WarpIndex::from_entries([(common::HELPER_GUID, "memcpy")]);
    let mut svc = Service::new(
        ServiceConfig::new(slice()),
        Box::new(move || {
            slot.take()
                .map(|b| Box::new(b) as Box<dyn Backend>)
                .ok_or(BackendError::InitFailed)
        }),
        warp,
    );
    let memcpy = lookup_safe_token("memcpy").unwrap();
    match svc.handle(&analyze()) {
        WorkerResponse::T0T1Result(f) => {
            let helper = f.fns.iter().find(|r| r.entry_va == HELPER).unwrap();
            assert!(helper.is_lib);
            assert_eq!(helper.lib_safe_token, Some(memcpy));
            let main = f.fns.iter().find(|r| r.entry_va == ENTRY).unwrap();
            assert!(!main.is_lib);
        }
        other => panic!("unexpected {other:?}"),
    }
    match svc.handle(&decompile(ENTRY)) {
        WorkerResponse::DecompileResult { tokens, .. } => {
            assert!(tokens.contains(&Token::SafeToken(memcpy)));
            assert!(!tokens.contains(&Token::FnRef(HELPER)));
        }
        other => panic!("unexpected {other:?}"),
    }
}
