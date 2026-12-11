//! Round trips, frozen tags and codes, and cap and invariant enforcement for the
//! `w-sleigh` protocol on both the encode and the decode side.

use super::*;
use crate::wire::{
    DaemonRequest, DaemonResponse, ErrorCode, MAX_FRAME_LEN, RunTraceResponse,
    TransferClaimsDaemonResponse, TypedError, WorkerRequest, WorkerResponse,
};

fn roundtrip<T: WireCodec + PartialEq + fmt::Debug>(msg: &T) -> Vec<u8> {
    let bytes = msg.encode_frame().unwrap();
    assert_eq!(&T::decode_frame(&bytes, MAX_FRAME_LEN).unwrap(), msg);
    bytes
}

fn frame(body: &[u8]) -> Vec<u8> {
    let mut f = (body.len() as u32).to_le_bytes().to_vec();
    f.extend_from_slice(body);
    f
}

fn slice() -> SliceSha256 {
    SliceSha256::digest(b"sleigh-slice")
}

fn solve_req() -> SolveTransformRequest {
    SolveTransformRequest {
        slice_sha256: slice(),
        entry_va: 0x401000,
        mode: SolveMode::Invert,
        inputs: vec![
            SolveInputSpec::SymBuf {
                arg_idx: 0,
                len: 16,
            },
            SolveInputSpec::ConstU64 {
                arg_idx: 1,
                val: 16,
            },
            SolveInputSpec::ConstBuf {
                arg_idx: 2,
                bytes: vec![0xaa; 32],
            },
        ],
        goal: SolveGoal::OutBufEq {
            arg_idx: 3,
            bytes: vec![0x5a; 16],
        },
        max_steps: 1_000_000,
        timeout_ms: 5_000,
    }
}

fn stage(kind: StageKind) -> TransformStage {
    TransformStage {
        callee_va: 0x401100,
        kind,
        in_bits: 128,
        out_bits: 128,
        rank: Some(128),
        invertible: true,
        table_va: Some(0x404000),
        table_len: Some(256),
        table_bijective: Some(true),
        target_va: None,
        target_bytes: Vec::new(),
        rounds: 10,
        detail_code: 3,
    }
}

fn sat_result() -> SolveTransformResult {
    SolveTransformResult {
        status: SolveStatus::Sat,
        unknown_reason: SolveUnknownReason::None,
        stages: vec![
            stage(StageKind::SubBytes),
            stage(StageKind::Gf2Linear),
            TransformStage {
                kind: StageKind::FinalCompare,
                rank: None,
                table_va: None,
                table_len: None,
                table_bijective: None,
                target_va: Some(0x405000),
                target_bytes: vec![0x5a; 16],
                rounds: 0,
                ..stage(StageKind::FinalCompare)
            },
        ],
        solutions: vec![SolvedArg {
            arg_idx: 0,
            bytes: (0u8..16).collect(),
        }],
        verified_forward: true,
        insns_lifted: 4321,
        stages_inverted: 2,
        elapsed_ms: 17,
    }
}

fn eval_req() -> EvalFnRequest {
    EvalFnRequest {
        slice_sha256: slice(),
        entry_va: 0x402000,
        mode: EvalMode::Probe,
        args: vec![EvalArg::Buf(vec![0; 64]), EvalArg::U64(64)],
        taps: vec![EvalTap {
            va: 0x402040,
            arg_idx: 0,
            len: 64,
        }],
        captures: vec![EvalCaptureRange {
            va: 0x60_0000,
            len: 256,
        }],
        max_insns: 1_000_000,
    }
}

fn eval_result() -> EvalFnResult {
    EvalFnResult {
        status: EvalStatus::Ok,
        detail_va: 0,
        ret: 64,
        insns: 9000,
        out_bufs: vec![(0, vec![0x11; 64])],
        mem_diffs: vec![EvalMemDiff {
            va: 0x60_0010,
            bytes: vec![1, 2, 3, 4],
        }],
        tap_hits: vec![EvalTapHit {
            va: 0x402040,
            arg_idx: 0,
            bytes: vec![0x22; 64],
        }],
        probe: Some(EvalProbeSummary {
            is_affine_xor: true,
            keystream: vec![0x33; 64],
            byte_influence_counts: vec![1; 64],
        }),
    }
}

#[test]
fn closed_enum_codes_and_names_are_frozen() {
    fn check<T: Copy + PartialEq + fmt::Debug + core::str::FromStr>(
        all: &[T],
        code: fn(T) -> u8,
        from: fn(u8) -> Option<T>,
        name: fn(T) -> &'static str,
        want: &[(u8, &str)],
    ) {
        assert_eq!(all.len(), want.len());
        for (&v, &(c, n)) in all.iter().zip(want) {
            assert_eq!(code(v), c);
            assert_eq!(name(v), n);
            assert_eq!(from(c), Some(v));
            assert!(n.parse::<T>().is_ok_and(|p| p == v));
        }
        let max = want.iter().map(|w| w.0).max().unwrap();
        assert!(from(max + 1).is_none());
        assert!(from(u8::MAX).is_none());
        assert!("bogus".parse::<T>().is_err());
    }
    check(
        &SolveMode::ALL,
        SolveMode::as_u8,
        SolveMode::from_u8,
        SolveMode::as_str,
        &[(1, "summary"), (2, "invert")],
    );
    assert_eq!(SolveMode::from_u8(0), None);
    check(
        &StageKind::ALL,
        StageKind::as_u8,
        StageKind::from_u8,
        StageKind::as_str,
        &[
            (1, "sub-bytes"),
            (2, "gf2-linear"),
            (3, "affine-mod"),
            (4, "arx"),
            (5, "feistel"),
            (6, "const-xor"),
            (7, "lane-nonlinear"),
            (8, "final-compare"),
            (9, "non-invertible"),
        ],
    );
    check(
        &SolveUnknownReason::ALL,
        SolveUnknownReason::as_u8,
        SolveUnknownReason::from_u8,
        SolveUnknownReason::as_str,
        &[
            (0, "none"),
            (1, "timeout"),
            (2, "conflict-limit"),
            (3, "insn-limit"),
            (4, "unstubbed-call"),
            (5, "symbolic-branch"),
            (6, "non-invertible-stage"),
            (7, "unsupported-arch"),
            (8, "no-goal-found"),
            (9, "nonlinear-depth"),
        ],
    );
    check(
        &SolveStatus::ALL,
        SolveStatus::as_u8,
        SolveStatus::from_u8,
        SolveStatus::as_str,
        &[
            (1, "summary-only"),
            (2, "sat"),
            (3, "unsat"),
            (4, "unknown"),
            (5, "unsupported"),
        ],
    );
    check(
        &EvalMode::ALL,
        EvalMode::as_u8,
        EvalMode::from_u8,
        EvalMode::as_str,
        &[(1, "call"), (2, "probe")],
    );
    check(
        &EvalStatus::ALL,
        EvalStatus::as_u8,
        EvalStatus::from_u8,
        EvalStatus::as_str,
        &[
            (1, "ok"),
            (2, "budget-exceeded"),
            (3, "fault"),
            (4, "unstubbed-call"),
            (5, "unsupported"),
        ],
    );
    assert_eq!(StageKind::Arx.to_string(), "arx");
}

#[test]
fn solve_transform_roundtrips_on_every_channel_with_fresh_tags() {
    let req = solve_req();
    let res = sat_result();
    let body = roundtrip(&req)[4..].to_vec();
    let res_body = roundtrip(&res)[4..].to_vec();

    let d = roundtrip(&DaemonRequest::SolveTransform(req.clone()));
    assert_eq!(d[4], 13);
    assert_eq!(&d[5..], &body[..]);
    let w = roundtrip(&WorkerRequest::SolveTransform(req.clone()));
    assert_eq!(w[4], 11);
    assert_eq!(&w[5..], &body[..]);
    let dr = roundtrip(&DaemonResponse::SolveTransform(Box::new(res.clone())));
    assert_eq!(dr[4], 7);
    assert_eq!(&dr[5..], &res_body[..]);
    let wr = roundtrip(&WorkerResponse::SolveTransform(Box::new(res.clone())));
    assert_eq!(wr[4], 11);
    assert_eq!(&wr[5..], &res_body[..]);

    // Fixed layout of the request head: slice, entry, mode, input count.
    assert_eq!(&body[..32], slice().as_bytes());
    assert_eq!(&body[32..40], &0x401000u64.to_le_bytes());
    assert_eq!(body[40], SolveMode::Invert.as_u8());
    assert_eq!(&body[41..45], &3u32.to_le_bytes());

    // Every mode, input, goal, status, and stage kind round trips.
    for goal in [
        SolveGoal::Auto,
        SolveGoal::RetEq(0),
        SolveGoal::RetNe(u64::MAX),
    ] {
        roundtrip(&SolveTransformRequest {
            goal,
            ..solve_req()
        });
    }
    roundtrip(&SolveTransformRequest {
        mode: SolveMode::Summary,
        inputs: Vec::new(),
        goal: SolveGoal::Auto,
        ..solve_req()
    });
    let stages: Vec<_> = StageKind::ALL
        .into_iter()
        .map(|k| TransformStage {
            invertible: k != StageKind::NonInvertible,
            ..stage(k)
        })
        .collect();
    for (status, reason) in [
        (SolveStatus::SummaryOnly, SolveUnknownReason::None),
        (SolveStatus::Unsat, SolveUnknownReason::None),
        (SolveStatus::Unknown, SolveUnknownReason::Timeout),
        (SolveStatus::Unknown, SolveUnknownReason::NonlinearDepth),
        (
            SolveStatus::Unsupported,
            SolveUnknownReason::UnsupportedArch,
        ),
    ] {
        roundtrip(&WorkerResponse::SolveTransform(Box::new(
            SolveTransformResult {
                status,
                unknown_reason: reason,
                stages: stages.clone(),
                solutions: Vec::new(),
                verified_forward: false,
                insns_lifted: 1,
                stages_inverted: 0,
                elapsed_ms: 2,
            },
        )));
    }
}

#[test]
fn eval_fn_roundtrips_on_every_channel_with_fresh_tags() {
    let req = eval_req();
    let res = eval_result();
    let body = roundtrip(&req)[4..].to_vec();
    let res_body = roundtrip(&res)[4..].to_vec();

    let d = roundtrip(&DaemonRequest::EvalFn(req.clone()));
    assert_eq!(d[4], 14);
    assert_eq!(&d[5..], &body[..]);
    let w = roundtrip(&WorkerRequest::EvalFn(req.clone()));
    assert_eq!(w[4], 12);
    assert_eq!(&w[5..], &body[..]);
    let dr = roundtrip(&DaemonResponse::EvalFn(Box::new(res.clone())));
    assert_eq!(dr[4], 8);
    assert_eq!(&dr[5..], &res_body[..]);
    let wr = roundtrip(&WorkerResponse::EvalFn(Box::new(res.clone())));
    assert_eq!(wr[4], 12);
    assert_eq!(&wr[5..], &res_body[..]);

    roundtrip(&EvalFnRequest {
        mode: EvalMode::Call,
        args: Vec::new(),
        taps: Vec::new(),
        captures: Vec::new(),
        max_insns: MAX_EVAL_INSNS,
        ..eval_req()
    });
    for status in EvalStatus::ALL {
        let r = if status == EvalStatus::Unsupported {
            EvalFnResult {
                status,
                detail_va: 0,
                ret: 0,
                insns: 0,
                out_bufs: Vec::new(),
                mem_diffs: Vec::new(),
                tap_hits: Vec::new(),
                probe: None,
            }
        } else {
            EvalFnResult {
                status,
                detail_va: 0x402010,
                probe: None,
                ..eval_result()
            }
        };
        roundtrip(&DaemonResponse::EvalFn(Box::new(r)));
    }
}

#[test]
fn existing_tags_are_unchanged_and_other_reply_types_reject_the_new_ones() {
    let err = TypedError::new(ErrorCode::Unsupported, 1);
    assert_eq!(roundtrip(&DaemonResponse::Error(err))[4], 4);
    assert_eq!(
        roundtrip(&DaemonResponse::Unsupported {
            reasons: Vec::new()
        })[4],
        3
    );
    let solve = DaemonResponse::SolveTransform(Box::new(sat_result()))
        .encode_frame()
        .unwrap();
    let eval = DaemonResponse::EvalFn(Box::new(eval_result()))
        .encode_frame()
        .unwrap();
    for (bytes, tag) in [(&solve, 7), (&eval, 8)] {
        assert_eq!(
            RunTraceResponse::decode_frame(bytes, MAX_FRAME_LEN).unwrap_err(),
            WireError::UnknownTag(tag)
        );
        assert_eq!(
            TransferClaimsDaemonResponse::decode_frame(bytes, MAX_FRAME_LEN).unwrap_err(),
            WireError::UnknownTag(tag)
        );
    }
    // A solver reply never masquerades as a trace or transfer reply.
    let internal = TypedError::new(ErrorCode::Internal, 0);
    assert_eq!(
        RunTraceResponse::from(DaemonResponse::SolveTransform(Box::new(sat_result()))),
        RunTraceResponse::Error(internal)
    );
    assert_eq!(
        TransferClaimsDaemonResponse::from(DaemonResponse::EvalFn(Box::new(eval_result()))),
        TransferClaimsDaemonResponse::Error(internal)
    );
    // Unknown variant tags inside the new messages.
    let mut body = vec![13u8];
    body.extend_from_slice(slice().as_bytes());
    body.extend_from_slice(&1u64.to_le_bytes());
    body.push(SolveMode::Summary.as_u8());
    body.extend_from_slice(&1u32.to_le_bytes());
    body.push(9); // input tag
    assert_eq!(
        DaemonRequest::decode_frame(&frame(&body), MAX_FRAME_LEN).unwrap_err(),
        WireError::UnknownTag(9)
    );
}

/// Encode `msg`'s body with `Encoder`, then let `patch` forge it, and decode.
fn decode_forged<T: WireCodec + fmt::Debug>(
    msg: &T,
    patch: impl FnOnce(&mut Vec<u8>),
) -> Result<T, WireError> {
    let mut enc = Encoder::new();
    msg.encode_body(&mut enc).unwrap();
    let mut body = enc.into_bytes();
    patch(&mut body);
    T::decode_frame(&frame(&body), MAX_FRAME_LEN)
}

#[test]
fn solve_request_caps_and_invariants_hold_on_both_sides() {
    let bad = |f: &dyn Fn(&mut SolveTransformRequest), want: WireError| {
        let mut r = solve_req();
        f(&mut r);
        assert_eq!(r.validate(), Err(want), "{r:?}");
        assert_eq!(
            WorkerRequest::SolveTransform(r.clone()).encode_frame(),
            Err(want)
        );
        assert_eq!(DaemonRequest::SolveTransform(r).encode_frame(), Err(want));
    };
    bad(
        &|r| r.inputs = vec![SolveInputSpec::ConstU64 { arg_idx: 0, val: 0 }; 9],
        WireError::SizeLimitExceeded,
    );
    bad(
        &|r| {
            r.inputs[0] = SolveInputSpec::SymBuf {
                arg_idx: 0,
                len: 513,
            }
        },
        WireError::SizeLimitExceeded,
    );
    bad(
        &|r| r.inputs[0] = SolveInputSpec::SymBuf { arg_idx: 0, len: 0 },
        WireError::InvalidField,
    );
    bad(
        &|r| {
            r.inputs[2] = SolveInputSpec::ConstBuf {
                arg_idx: 2,
                bytes: vec![0; 513],
            }
        },
        WireError::SizeLimitExceeded,
    );
    bad(
        &|r| r.inputs[1] = SolveInputSpec::ConstU64 { arg_idx: 0, val: 1 },
        WireError::InvalidField,
    );
    bad(
        &|r| r.inputs[1] = SolveInputSpec::ConstU64 { arg_idx: 8, val: 1 },
        WireError::InvalidField,
    );
    bad(
        &|r| {
            r.goal = SolveGoal::OutBufEq {
                arg_idx: 3,
                bytes: vec![0; 513],
            }
        },
        WireError::SizeLimitExceeded,
    );
    bad(
        &|r| {
            r.goal = SolveGoal::OutBufEq {
                arg_idx: 3,
                bytes: Vec::new(),
            }
        },
        WireError::InvalidField,
    );
    bad(
        &|r| {
            r.goal = SolveGoal::OutBufEq {
                arg_idx: 200,
                bytes: vec![1],
            }
        },
        WireError::InvalidField,
    );
    bad(
        &|r| {
            r.inputs.remove(0);
        },
        WireError::InvalidField,
    );
    bad(&|r| r.timeout_ms = 0, WireError::InvalidField);
    bad(
        &|r| r.timeout_ms = MAX_SOLVE_TIMEOUT_MS + 1,
        WireError::InvalidField,
    );
    // The caps hold at their limits.
    let mut at_cap = solve_req();
    at_cap.inputs = (0..8)
        .map(|i| SolveInputSpec::SymBuf {
            arg_idx: i,
            len: 512,
        })
        .collect();
    at_cap.timeout_ms = MAX_SOLVE_TIMEOUT_MS;
    roundtrip(&WorkerRequest::SolveTransform(at_cap));

    // Forged bytes are rejected on decode, before and after allocation.
    let req = solve_req();
    // Input count above the cap.
    let e = decode_forged(&req, |b| b[41..45].copy_from_slice(&9u32.to_le_bytes()));
    assert_eq!(e.unwrap_err(), WireError::SizeLimitExceeded);
    // SymBuf length 600 (`len` follows tag and arg_idx of the first input).
    let e = decode_forged(&req, |b| b[47..49].copy_from_slice(&600u16.to_le_bytes()));
    assert_eq!(e.unwrap_err(), WireError::SizeLimitExceeded);
    // Unknown mode.
    let e = decode_forged(&req, |b| b[40] = 3);
    assert_eq!(e.unwrap_err(), WireError::InvalidEnum);
    // Timeout 0 (last four bytes).
    let e = decode_forged(&req, |b| {
        let n = b.len();
        b[n - 4..].copy_from_slice(&0u32.to_le_bytes());
    });
    assert_eq!(e.unwrap_err(), WireError::InvalidField);
    // Trailing byte.
    let e = decode_forged(&req, |b| b.push(0));
    assert_eq!(e.unwrap_err(), WireError::TrailingBytes);
}

#[test]
fn solve_result_caps_and_invariants_hold_on_both_sides() {
    let bad = |f: &dyn Fn(&mut SolveTransformResult), want: WireError| {
        let mut r = sat_result();
        f(&mut r);
        assert_eq!(r.validate(), Err(want), "{r:?}");
        assert_eq!(
            WorkerResponse::SolveTransform(Box::new(r.clone())).encode_frame(),
            Err(want)
        );
        assert_eq!(
            DaemonResponse::SolveTransform(Box::new(r)).encode_frame(),
            Err(want)
        );
    };
    bad(
        &|r| r.stages = vec![stage(StageKind::Arx); 65],
        WireError::SizeLimitExceeded,
    );
    bad(
        &|r| {
            r.solutions = (0..9)
                .map(|i| SolvedArg {
                    arg_idx: i % 8,
                    bytes: vec![1],
                })
                .collect()
        },
        WireError::SizeLimitExceeded,
    );
    bad(
        &|r| r.stages[0].target_bytes = vec![0; 513],
        WireError::SizeLimitExceeded,
    );
    bad(
        &|r| r.solutions[0].bytes = vec![0; 513],
        WireError::SizeLimitExceeded,
    );
    bad(&|r| r.stages[0].rank = Some(129), WireError::InvalidField);
    bad(
        &|r| r.stages[0].kind = StageKind::NonInvertible,
        WireError::InvalidField,
    );
    bad(
        &|r| {
            r.stages[0].table_va = None;
            r.stages[0].table_bijective = None;
        },
        WireError::InvalidField,
    );
    bad(
        &|r| r.unknown_reason = SolveUnknownReason::Timeout,
        WireError::InvalidField,
    );
    bad(&|r| r.solutions.clear(), WireError::InvalidField);
    bad(
        &|r| {
            let dup = r.solutions[0].clone();
            r.solutions.push(dup);
        },
        WireError::InvalidField,
    );
    bad(&|r| r.stages_inverted = 4, WireError::InvalidField);
    bad(
        &|r| {
            r.status = SolveStatus::Unsat;
            r.solutions.clear();
        },
        WireError::InvalidField,
    );
    bad(
        &|r| {
            r.status = SolveStatus::Unknown;
            r.solutions.clear();
            r.verified_forward = false;
        },
        WireError::InvalidField,
    );
    bad(
        &|r| {
            r.status = SolveStatus::Unsupported;
            r.solutions.clear();
            r.verified_forward = false;
        },
        WireError::InvalidField,
    );

    let res = sat_result();
    // Unknown status byte, unknown reason byte, and a stage count above the cap.
    assert_eq!(
        decode_forged(&res, |b| b[0] = 6).unwrap_err(),
        WireError::InvalidEnum
    );
    assert_eq!(
        decode_forged(&res, |b| b[1] = 10).unwrap_err(),
        WireError::InvalidEnum
    );
    assert_eq!(
        decode_forged(&res, |b| b[2..6].copy_from_slice(&65u32.to_le_bytes())).unwrap_err(),
        WireError::SizeLimitExceeded
    );
    // A forged reason on a `Sat` result is a field error, not accepted.
    assert_eq!(
        decode_forged(&res, |b| b[1] = SolveUnknownReason::Timeout.as_u8()).unwrap_err(),
        WireError::InvalidField
    );
    // An unknown stage kind (first stage's kind follows its callee_va).
    assert_eq!(
        decode_forged(&res, |b| b[14] = 10).unwrap_err(),
        WireError::InvalidEnum
    );
}

#[test]
fn eval_caps_and_invariants_hold_on_both_sides() {
    let bad_req = |f: &dyn Fn(&mut EvalFnRequest), want: WireError| {
        let mut r = eval_req();
        f(&mut r);
        assert_eq!(r.validate(), Err(want), "{r:?}");
        assert_eq!(WorkerRequest::EvalFn(r.clone()).encode_frame(), Err(want));
        assert_eq!(DaemonRequest::EvalFn(r).encode_frame(), Err(want));
    };
    bad_req(
        &|r| r.args = vec![EvalArg::U64(0); 9],
        WireError::SizeLimitExceeded,
    );
    bad_req(
        &|r| r.args[0] = EvalArg::Buf(vec![0; 4097]),
        WireError::SizeLimitExceeded,
    );
    bad_req(
        &|r| {
            r.taps = vec![
                EvalTap {
                    va: 1,
                    arg_idx: 0,
                    len: 1
                };
                9
            ]
        },
        WireError::SizeLimitExceeded,
    );
    bad_req(&|r| r.taps[0].len = 513, WireError::SizeLimitExceeded);
    bad_req(&|r| r.taps[0].len = 0, WireError::InvalidField);
    bad_req(&|r| r.taps[0].arg_idx = 8, WireError::InvalidField);
    bad_req(
        &|r| r.captures = vec![EvalCaptureRange { va: 0, len: 1 }; 9],
        WireError::SizeLimitExceeded,
    );
    bad_req(&|r| r.captures[0].len = 4097, WireError::SizeLimitExceeded);
    bad_req(&|r| r.captures[0].len = 0, WireError::InvalidField);
    bad_req(
        &|r| r.captures[0].va = u64::MAX - 1,
        WireError::InvalidField,
    );
    bad_req(
        &|r| {
            r.args.remove(0);
        },
        WireError::InvalidField,
    );
    // `Probe` needs a non-empty buffer: an empty one has no input bytes to perturb.
    bad_req(
        &|r| r.args[0] = EvalArg::Buf(Vec::new()),
        WireError::InvalidField,
    );
    let mut ok = eval_req();
    ok.args = vec![EvalArg::Buf(Vec::new()), EvalArg::Buf(vec![0; 4])];
    assert_eq!(ok.validate(), Ok(()));
    ok.mode = EvalMode::Call;
    ok.args = vec![EvalArg::Buf(Vec::new())];
    assert_eq!(ok.validate(), Ok(()));
    bad_req(&|r| r.max_insns = 0, WireError::InvalidField);
    bad_req(
        &|r| r.max_insns = MAX_EVAL_INSNS + 1,
        WireError::InvalidField,
    );

    let bad_res = |f: &dyn Fn(&mut EvalFnResult), want: WireError| {
        let mut r = eval_result();
        f(&mut r);
        assert_eq!(r.validate(), Err(want), "{r:?}");
        assert_eq!(
            WorkerResponse::EvalFn(Box::new(r.clone())).encode_frame(),
            Err(want)
        );
        assert_eq!(
            DaemonResponse::EvalFn(Box::new(r)).encode_frame(),
            Err(want)
        );
    };
    bad_res(
        &|r| r.out_bufs = (0..9).map(|i| (i % 8, vec![0])).collect(),
        WireError::SizeLimitExceeded,
    );
    bad_res(
        &|r| r.out_bufs[0].1 = vec![0; 4097],
        WireError::SizeLimitExceeded,
    );
    bad_res(&|r| r.out_bufs.push((0, vec![1])), WireError::InvalidField);
    bad_res(
        &|r| {
            r.mem_diffs = vec![
                EvalMemDiff {
                    va: 0,
                    bytes: vec![1]
                };
                17
            ]
        },
        WireError::SizeLimitExceeded,
    );
    bad_res(
        &|r| r.mem_diffs[0].bytes = vec![0; 4097],
        WireError::SizeLimitExceeded,
    );
    bad_res(&|r| r.mem_diffs[0].bytes.clear(), WireError::InvalidField);
    bad_res(
        &|r| r.tap_hits = vec![r.tap_hits[0].clone(); 33],
        WireError::SizeLimitExceeded,
    );
    bad_res(
        &|r| r.tap_hits[0].bytes = vec![0; 513],
        WireError::SizeLimitExceeded,
    );
    bad_res(&|r| r.tap_hits[0].arg_idx = 8, WireError::InvalidField);
    bad_res(
        &|r| r.probe.as_mut().unwrap().keystream = vec![0; 513],
        WireError::SizeLimitExceeded,
    );
    bad_res(
        &|r| r.probe.as_mut().unwrap().byte_influence_counts = vec![0; 513],
        WireError::SizeLimitExceeded,
    );
    bad_res(
        &|r| r.probe.as_mut().unwrap().is_affine_xor = false,
        WireError::InvalidField,
    );
    bad_res(
        &|r| r.status = EvalStatus::Unsupported,
        WireError::InvalidField,
    );

    let req = eval_req();
    // Unknown mode, an argument count above the cap, and an unknown argument tag.
    assert_eq!(
        decode_forged(&req, |b| b[40] = 3).unwrap_err(),
        WireError::InvalidEnum
    );
    assert_eq!(
        decode_forged(&req, |b| b[41..45].copy_from_slice(&9u32.to_le_bytes())).unwrap_err(),
        WireError::SizeLimitExceeded
    );
    assert_eq!(
        decode_forged(&req, |b| b[45] = 3).unwrap_err(),
        WireError::UnknownTag(3)
    );
    // A buffer length above the cap is refused before it is read.
    assert_eq!(
        decode_forged(&req, |b| b[46..50].copy_from_slice(&4097u32.to_le_bytes())).unwrap_err(),
        WireError::SizeLimitExceeded
    );
    let res = eval_result();
    assert_eq!(
        decode_forged(&res, |b| b[0] = 0).unwrap_err(),
        WireError::InvalidEnum
    );
    // The probe presence flag is a strict bool.
    assert_eq!(
        decode_forged(&res, |b| {
            let probe_at = b.len() - (1 + 1 + 4 + 64 + 4 + 64);
            b[probe_at] = 2;
        })
        .unwrap_err(),
        WireError::InvalidEnum
    );
}

#[test]
fn results_must_answer_their_request() {
    let req = solve_req();
    assert!(sat_result().answers(&req));
    // A solution for an argument that is not a requested SymBuf, or of the wrong length.
    let mut r = sat_result();
    r.solutions[0].arg_idx = 1;
    assert!(!r.answers(&req));
    let mut r = sat_result();
    r.solutions[0].bytes.pop();
    assert!(!r.answers(&req));
    // `Summary` never solves; `Invert` never stops at a summary.
    let summary = SolveTransformRequest {
        mode: SolveMode::Summary,
        ..solve_req()
    };
    assert!(!sat_result().answers(&summary));
    let only_summary = SolveTransformResult {
        status: SolveStatus::SummaryOnly,
        solutions: Vec::new(),
        verified_forward: false,
        ..sat_result()
    };
    assert!(only_summary.answers(&summary));
    assert!(!only_summary.answers(&req));
    let unknown = SolveTransformResult {
        status: SolveStatus::Unknown,
        unknown_reason: SolveUnknownReason::SymbolicBranch,
        ..only_summary.clone()
    };
    assert!(unknown.answers(&req) && unknown.answers(&summary));

    let req = eval_req();
    assert!(eval_result().answers(&req));
    let call = EvalFnRequest {
        mode: EvalMode::Call,
        ..eval_req()
    };
    assert!(!eval_result().answers(&call));
    let no_probe = EvalFnResult {
        probe: None,
        ..eval_result()
    };
    assert!(no_probe.answers(&call));
    // Output buffers only for `Buf` arguments, at their length.
    let mut r = no_probe.clone();
    r.out_bufs[0].0 = 1;
    assert!(!r.answers(&call));
    let mut r = no_probe.clone();
    r.out_bufs[0].1.push(0);
    assert!(!r.answers(&call));
    let mut r = no_probe.clone();
    r.out_bufs[0].0 = 5;
    assert!(!r.answers(&call));
    // Tap hits only at requested taps and within their length.
    let mut r = no_probe.clone();
    r.tap_hits[0].va += 1;
    assert!(!r.answers(&call));
    let mut r = no_probe.clone();
    r.tap_hits[0].bytes.push(0);
    assert!(!r.answers(&call));
    let mut r = no_probe.clone();
    r.tap_hits[0].bytes.truncate(8);
    assert!(r.answers(&call));
    // Memory diffs only inside a requested capture range.
    let mut r = no_probe.clone();
    r.mem_diffs[0].va = 0x60_0000 + 254;
    assert!(!r.answers(&call));
    r.mem_diffs[0].va = 0x60_0000 + 252;
    assert!(r.answers(&call));
    r.mem_diffs[0].va = 0x5f_ffff;
    assert!(!r.answers(&call));
    r.mem_diffs[0].va = u64::MAX - 1;
    assert!(!r.answers(&call));
}
