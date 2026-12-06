//! Persistent session, recovery, and shutdown against the mock child.

use std::time::{Duration, Instant};

use lyse_proto::id::SliceSha256;
use lyse_proto::manifest::RenderEngine;
use lyse_proto::token::{Keyword, Token, lookup_safe_token};
use lyse_proto::wire::{ErrorCode, TypedError, WorkerRequest, WorkerResponse};

use super::mock::{
    self, VA_CRASH, VA_ENGINE_TIMEOUT, VA_GARBAGE, VA_HANG, VA_HUGE, VA_REMOTE_ERR, VA_WRONG_ENTRY,
};
use crate::launch::new_nonce;
use crate::rpc::{RemoteError, RpcError, RpcSession};
use crate::service::detail;

fn t3(va: u64) -> WorkerRequest {
    WorkerRequest::DecompileT3 {
        slice_sha256: mock::slice(),
        entry_va: va,
    }
}

fn tokens(resp: &WorkerResponse) -> &[Token] {
    match resp {
        WorkerResponse::DecompileResult { tokens, engine, .. } => {
            assert_eq!(*engine, RenderEngine::Ghidra);
            tokens
        }
        other => panic!("expected DecompileResult, got {other:?}"),
    }
}

fn error(resp: &WorkerResponse) -> TypedError {
    match resp {
        WorkerResponse::Error(e) => *e,
        other => panic!("expected Error, got {other:?}"),
    }
}

/// The call counter the mock appends as the last token.
fn call_no(resp: &WorkerResponse) -> u64 {
    match tokens(resp).last() {
        Some(Token::Number { value, .. }) => *value,
        other => panic!("no counter: {other:?}"),
    }
}

#[test]
fn persistent_session_serves_many_functions() {
    let mut svc = mock::service("normal", "", 0x400000, Some(0x400000));
    for (i, va) in [0x401000u64, 0x402000, 0x403000, 0x404000]
        .into_iter()
        .enumerate()
    {
        let resp = svc.handle(&t3(va));
        let t = tokens(&resp);
        assert_eq!(call_no(&resp), i as u64 + 1);
        assert_eq!(t[0], Token::Keyword(Keyword::Int));
        assert!(t.contains(&Token::FnRef(va)));
        assert!(t.contains(&Token::SafeToken(lookup_safe_token("memcpy").unwrap())));
        assert!(t.contains(&Token::DataRef(va + 0x3000)));
        assert!(t.contains(&Token::Local(0)));
        assert!(t.contains(&Token::Keyword(Keyword::Return)));
        match resp {
            WorkerResponse::DecompileResult { entry_va, .. } => assert_eq!(entry_va, va),
            _ => unreachable!(),
        }
    }
    assert_eq!(svc.spawn_count(), 1, "one child serves every function");

    // A repeated request is answered from the cache, not the engine.
    let again = svc.handle(&t3(0x402000));
    assert_eq!(call_no(&again), 2);
    let next = svc.handle(&t3(0x405000));
    assert_eq!(call_no(&next), 5);
    svc.shutdown();
    assert!(!svc.has_session());
}

#[test]
fn image_base_delta_is_applied_both_ways() {
    // Ghidra loaded the image 0x100000 higher than lyse's link base.
    let mut svc = mock::service("normal", "", 0x500000, Some(0x400000));
    let resp = svc.handle(&t3(0x401000));
    match &resp {
        WorkerResponse::DecompileResult {
            entry_va, tokens, ..
        } => {
            assert_eq!(*entry_va, 0x401000);
            assert!(tokens.contains(&Token::FnRef(0x401000)));
            assert!(tokens.contains(&Token::DataRef(0x404000)));
        }
        other => panic!("{other:?}"),
    }
    svc.shutdown();
}

#[test]
fn forged_and_untagged_ready_lines_are_ignored() {
    let nonce = new_nonce();
    let spec = mock::spec("normal", &nonce, "", 0x400000);
    let s = RpcSession::spawn(&spec, &nonce, mock::fast_limits(), None).unwrap();
    // The mock prints 0xdead0000 untagged and 0xbad00000 with a wrong nonce first.
    assert_eq!(s.ready().image_base, 0x400000);
    s.shutdown();
}

#[test]
fn hung_child_is_killed_and_respawned() {
    let mut svc = mock::service("normal", "", 0x400000, None);
    assert_eq!(call_no(&svc.handle(&t3(0x401000))), 1);

    let start = Instant::now();
    let resp = svc.handle(&t3(VA_HANG));
    assert_eq!(
        error(&resp),
        TypedError::new(ErrorCode::Timeout, detail::HARD_TIMEOUT)
    );
    // timeout_s (1) + call_grace (1), plus slack.
    assert!(start.elapsed() < Duration::from_secs(10));
    assert!(!svc.has_session(), "a hung session is torn down");

    let resp = svc.handle(&t3(0x402000));
    assert_eq!(call_no(&resp), 1, "fresh child after the kill");
    assert_eq!(svc.spawn_count(), 2);
    svc.shutdown();
}

#[test]
fn crashed_child_is_respawned() {
    let mut svc = mock::service("normal", "", 0x400000, None);
    let resp = svc.handle(&t3(VA_CRASH));
    assert_eq!(
        error(&resp),
        TypedError::new(ErrorCode::WorkerFailed, detail::CHILD_EXITED)
    );
    assert!(!svc.has_session());
    let resp = svc.handle(&t3(0x401000));
    assert_eq!(call_no(&resp), 1);
    assert_eq!(svc.spawn_count(), 2);
    svc.shutdown();
}

#[test]
fn engine_errors_keep_the_session() {
    let mut svc = mock::service("normal", "", 0x400000, None);
    let cases = [
        (
            VA_REMOTE_ERR,
            ErrorCode::WorkerFailed,
            detail::ENGINE_FAILED,
        ),
        (
            VA_ENGINE_TIMEOUT,
            ErrorCode::Timeout,
            detail::ENGINE_TIMEOUT,
        ),
        (VA_GARBAGE, ErrorCode::WorkerFailed, detail::PROTOCOL),
        (VA_HUGE, ErrorCode::WorkerFailed, detail::PROTOCOL),
        (
            VA_WRONG_ENTRY,
            ErrorCode::WorkerFailed,
            detail::RESULT_MALFORMED,
        ),
    ];
    for (va, code, d) in cases {
        assert_eq!(
            error(&svc.handle(&t3(va))),
            TypedError::new(code, d),
            "va {va:#x}"
        );
    }
    let resp = svc.handle(&t3(0x401000));
    assert!(matches!(resp, WorkerResponse::DecompileResult { .. }));
    assert_eq!(svc.spawn_count(), 1);
    svc.shutdown();
}

#[test]
fn startup_timeout_then_tier_unavailable() {
    let mut cfg = crate::service::ServiceConfig::new(mock::slice());
    cfg.limits = mock::fast_limits();
    cfg.limits.startup_timeout = Duration::from_millis(500);
    cfg.max_spawn_failures = 2;
    let spawn = mock::spawner("no-ready", String::new(), 0x400000);
    let mut svc = crate::service::Service::new(cfg, spawn);
    for _ in 0..2 {
        let e = error(&svc.handle(&t3(0x401000)));
        assert_eq!(
            e,
            TypedError::new(ErrorCode::Timeout, detail::STARTUP_TIMEOUT)
        );
    }
    let e = error(&svc.handle(&t3(0x401000)));
    assert_eq!(e, TypedError::new(ErrorCode::TierUnavailable, 2));
    assert_eq!(svc.spawn_count(), 2);
}

#[test]
fn wrong_slice_and_other_requests_are_rejected() {
    let mut svc = mock::service("normal", "", 0x400000, None);
    let other = WorkerRequest::DecompileT3 {
        slice_sha256: SliceSha256::from_bytes([1; 32]),
        entry_va: 0x401000,
    };
    assert_eq!(
        error(&svc.handle(&other)).code,
        ErrorCode::SampleHashMismatch
    );
    let t2 = WorkerRequest::DecompileT2 {
        slice_sha256: mock::slice(),
        entry_va: 0x401000,
    };
    assert_eq!(error(&svc.handle(&t2)).code, ErrorCode::Unsupported);
    assert_eq!(svc.spawn_count(), 0, "no child for rejected requests");
}

#[test]
fn rpc_session_calls_and_clean_shutdown() {
    let nonce = new_nonce();
    let spec = mock::spec("normal", &nonce, "", 0x400000);
    let mut s = RpcSession::spawn(&spec, &nonce, mock::fast_limits(), None).unwrap();
    for va in [0x401000u64, 0x402000] {
        let r = s.decompile(va, 5).unwrap();
        assert!(
            r.get("tokens")
                .and_then(crate::json::Value::as_array)
                .is_some()
        );
    }
    assert_eq!(
        s.call("bogus", "{}", Duration::from_secs(5)),
        Err(RpcError::Remote(RemoteError::BadRequest))
    );
    assert!(s.is_alive());
    let start = Instant::now();
    s.shutdown();
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "clean exit, not a kill"
    );
}

#[test]
fn spawn_failure_is_typed() {
    let spec = crate::rpc::ChildSpec {
        program: "/nonexistent/w-ghidra/analyzeHeadless".into(),
        ..Default::default()
    };
    let r = RpcSession::spawn(&spec, "n", mock::fast_limits(), None);
    assert!(matches!(r, Err(RpcError::Spawn)));
}

#[test]
fn pipelined_requests_are_answered_in_order() {
    use lyse_proto::wire::{MAX_FRAME_LEN, WireCodec};
    let order = [0x403000u64, 0x401000, 0x402000, 0x401000];
    let mut input = Vec::new();
    for va in order {
        input.extend(t3(va).encode_frame().unwrap());
    }
    // A frame with a valid length and an unknown tag.
    input.extend([1, 0, 0, 0, 0xee]);
    let mut out = Vec::new();
    let mut svc = mock::service("normal", "", 0x400000, None);
    crate::service::serve(std::io::Cursor::new(input), &mut out, &mut svc).unwrap();

    let mut rest = &out[..];
    let mut got = Vec::new();
    while !rest.is_empty() {
        let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
        let resp = WorkerResponse::decode_frame(&rest[..4 + len], MAX_FRAME_LEN).unwrap();
        rest = &rest[4 + len..];
        got.push(resp);
    }
    assert_eq!(got.len(), 5);
    for (resp, va) in got.iter().zip(order) {
        match resp {
            WorkerResponse::DecompileResult { entry_va, .. } => assert_eq!(*entry_va, va),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(
        call_no(&got[1]),
        call_no(&got[3]),
        "duplicate served from cache"
    );
    assert_eq!(error(&got[4]).code, ErrorCode::InvalidRequest);
    assert!(!svc.has_session(), "serve() shuts the child down at EOF");
}
