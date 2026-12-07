//! Closed protocol tests for `w-ebpf`: the in-process service over framed
//! byte streams, and the built binary without the live collector.

mod common;

use std::io::Cursor;
use std::process::Command;

use common::{ENTRY_VA, ScriptedBackend, TGID, hostile_records, plan, responses, slice};
use lyse_engine_ebpf::events::{EventKind, RawRecord};
use lyse_engine_ebpf::layout::KIND_UPROBE;
use lyse_engine_ebpf::probe::{KernelProbe, PlanError};
use lyse_engine_ebpf::wire::{TraceRequest, TraceResponse};
use lyse_engine_ebpf::{
    BackendError, Service, ServiceConfig, TraceBackend, backend_error, detail, serve,
};
use lyse_proto::claim::SubmittableClaimTier;
use lyse_proto::id::SliceSha256;
use lyse_proto::wire::{ErrorCode, TypedError};

fn service(b: ScriptedBackend) -> Service {
    let mut slot = Some(b);
    Service::new(
        ServiceConfig::new(slice()),
        Box::new(move || {
            slot.take()
                .map(|b| Box::new(b) as Box<dyn TraceBackend>)
                .ok_or(BackendError::LoadFailed)
        }),
    )
}

fn start() -> TraceRequest {
    TraceRequest::Start {
        slice_sha256: slice(),
        plan: plan(),
    }
}

fn run(svc: &mut Service, input: Vec<u8>) -> Vec<TraceResponse> {
    let mut out = Vec::new();
    serve(&mut Cursor::new(input), &mut out, svc).unwrap();
    responses(&out)
}

#[test]
fn trace_runs_to_completion() {
    let mut svc = service(ScriptedBackend::new(hostile_records()));
    let rs = run(&mut svc, start().encode_frame().unwrap());
    assert_eq!(rs[0], TraceResponse::Started { probes: 5 });
    let events: Vec<_> = rs
        .iter()
        .filter_map(|r| match r {
            TraceResponse::Event(e) => Some(e),
            _ => None,
        })
        .collect();
    assert_eq!(events.len(), 5);
    assert_eq!(
        events[0].kind,
        EventKind::Uprobe {
            probe_id: 1,
            entry_va: ENTRY_VA
        }
    );
    assert_eq!(
        events[2].kind,
        EventKind::Kprobe {
            probe: KernelProbe::OpenAt
        }
    );
    assert!(
        events
            .iter()
            .all(|e| e.tier == SubmittableClaimTier::Evidenced)
    );
    assert!(events[0].payload.is_some() && events[0].comm.is_some());
    match rs.last().unwrap() {
        TraceResponse::Done(s) => {
            assert_eq!(s.events, 5);
            assert_eq!(s.decode_errors, 5);
            assert!(s.target_exited);
            assert!(!s.timed_out);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn event_limit_drops_the_rest() {
    let mut recs = Vec::new();
    for seq in 0..10 {
        let mut r = RawRecord::new(KIND_UPROBE);
        r.probe_id = 1;
        r.seq = seq;
        recs.push(r.to_bytes());
    }
    let mut svc = service(ScriptedBackend::new(recs));
    let mut p = plan();
    p.max_events = 3;
    let req = TraceRequest::Start {
        slice_sha256: slice(),
        plan: p,
    };
    let rs = run(&mut svc, req.encode_frame().unwrap());
    let n = rs
        .iter()
        .filter(|r| matches!(r, TraceResponse::Event(_)))
        .count();
    assert_eq!(n, 3);
    match rs.last().unwrap() {
        TraceResponse::Done(s) => {
            assert!(s.hit_event_limit);
            assert_eq!(s.dropped, 7);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn trace_times_out_when_target_keeps_running() {
    let mut b = ScriptedBackend::new(Vec::new());
    b.exit = false;
    let mut svc = service(b);
    let mut p = plan();
    p.max_secs = 1;
    let req = TraceRequest::Start {
        slice_sha256: slice(),
        plan: p,
    };
    let rs = run(&mut svc, req.encode_frame().unwrap());
    match rs.last().unwrap() {
        TraceResponse::Done(s) => assert!(s.timed_out),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn rejected_requests_are_typed_errors() {
    let mut svc = service(ScriptedBackend::new(Vec::new()));
    let wrong = TraceRequest::Start {
        slice_sha256: SliceSha256::digest(b"other"),
        plan: plan(),
    };
    let mut bad = plan();
    bad.target_tgid = 0;
    let invalid = TraceRequest::Start {
        slice_sha256: slice(),
        plan: bad,
    };
    let mut input = wrong.encode_frame().unwrap();
    input.extend(invalid.encode_frame().unwrap());
    let rs = run(&mut svc, input);
    assert_eq!(
        rs,
        vec![
            TraceResponse::Error(TypedError::new(ErrorCode::SampleHashMismatch, detail::NONE)),
            TraceResponse::Error(TypedError::new(
                ErrorCode::ValidationFailed,
                detail::PLAN_BASE + PlanError::NeedsTargetPid.detail()
            )),
        ]
    );
}

#[test]
fn backend_failures_map_to_closed_codes_and_stop() {
    let mut b = ScriptedBackend::new(Vec::new());
    b.start_error = Some(BackendError::AttachFailed);
    let stopped = b.stopped.clone();
    let mut svc = service(b);
    let rs = run(&mut svc, start().encode_frame().unwrap());
    assert_eq!(
        rs,
        vec![TraceResponse::Error(TypedError::new(
            ErrorCode::WorkerFailed,
            detail::ATTACH_FAILED
        ))]
    );
    assert_eq!(stopped.get(), 1);

    let mut b = ScriptedBackend::new(Vec::new());
    b.poll_error = Some(BackendError::RingFailed);
    let mut svc = service(b);
    let rs = run(&mut svc, start().encode_frame().unwrap());
    assert_eq!(rs[0], TraceResponse::Started { probes: 5 });
    assert_eq!(
        rs[1],
        TraceResponse::Error(backend_error(BackendError::RingFailed))
    );
}

#[test]
fn open_failure_is_sticky() {
    let mut calls = 0;
    let mut svc = Service::new(
        ServiceConfig::new(slice()),
        Box::new(move || {
            calls += 1;
            assert_eq!(calls, 1, "backend open retried");
            Err(BackendError::NotBuilt)
        }),
    );
    let mut input = start().encode_frame().unwrap();
    input.extend(start().encode_frame().unwrap());
    let want = TraceResponse::Error(TypedError::new(
        ErrorCode::TierUnavailable,
        detail::BACKEND_NOT_BUILT,
    ));
    assert_eq!(run(&mut svc, input), vec![want.clone(), want]);
}

#[test]
fn malformed_frame_keeps_stream_in_sync() {
    let mut svc = service(ScriptedBackend::new(Vec::new()));
    let mut input = Vec::new();
    input.extend(&3u32.to_le_bytes());
    input.extend(&[0xff, 0, 0]);
    input.extend(start().encode_frame().unwrap());
    let rs = run(&mut svc, input);
    assert_eq!(
        rs[0],
        TraceResponse::Error(TypedError::new(
            ErrorCode::InvalidRequest,
            detail::MALFORMED_FRAME
        ))
    );
    assert_eq!(rs[1], TraceResponse::Started { probes: 5 });
}

#[test]
fn oversized_prefix_stops_the_stream() {
    let mut svc = service(ScriptedBackend::new(Vec::new()));
    let mut input = u32::MAX.to_le_bytes().to_vec();
    input.extend(start().encode_frame().unwrap());
    let mut out = Vec::new();
    assert!(serve(&mut Cursor::new(input), &mut out, &mut svc).is_err());
    assert_eq!(
        responses(&out),
        vec![TraceResponse::Error(TypedError::new(
            ErrorCode::SizeLimitExceeded,
            detail::FRAME_TOO_LARGE
        ))]
    );
}

#[test]
fn blob_store_is_content_addressed() {
    let dir = std::env::temp_dir().join(format!("lyse-ebpf-blob-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = ServiceConfig::new(slice());
    cfg.blob_dir = Some(dir.clone());
    let mut slot = Some(ScriptedBackend::new(hostile_records()));
    let mut svc = Service::new(
        cfg,
        Box::new(move || {
            slot.take()
                .map(|b| Box::new(b) as Box<dyn TraceBackend>)
                .ok_or(BackendError::LoadFailed)
        }),
    );
    let rs = run(&mut svc, start().encode_frame().unwrap());
    for r in &rs {
        if let TraceResponse::Event(e) = r
            && let Some(p) = &e.payload
        {
            let stored = std::fs::read(dir.join(p.blob.to_hex())).unwrap();
            assert_eq!(lyse_proto::id::Sha256::digest(&stored), p.blob);
            assert_eq!(stored.len() as u32, p.captured_len);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    let _ = TGID;
}

#[cfg(not(all(feature = "aya-ebpf", target_os = "linux")))]
#[test]
fn binary_without_backend_reports_tier_unavailable() {
    use std::io::Write;
    use std::process::Stdio;

    let dir = std::env::temp_dir().join(format!("lyse-ebpf-proto-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sample = dir.join("sample");
    std::fs::write(&sample, b"sample").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_w-ebpf"))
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
        .write_all(&start().encode_frame().unwrap())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success());
    assert!(out.stderr.is_empty());
    assert_eq!(
        responses(&out.stdout),
        vec![TraceResponse::Error(TypedError::new(
            ErrorCode::TierUnavailable,
            detail::BACKEND_NOT_BUILT
        ))]
    );
}

#[test]
fn binary_usage_errors_are_fixed_text() {
    let out = Command::new(env!("CARGO_BIN_EXE_w-ebpf"))
        .arg("--bogus-LYSECANARY7f3a9c")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    common::assert_no_canary("usage stderr", &out.stderr);
}
