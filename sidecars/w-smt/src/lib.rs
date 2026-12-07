#![forbid(unsafe_code)]

//! Optional out-of-process SMT-LIB2 sidecar (`w-smt`) for `lyse`.
//!
//! Strictly conforms to `INV-LIC-6`, `INV-RED-1..5`, and `INV-3-1`:
//! - Talks to nixpkgs `z3` strictly over SMT-LIB2 stdin/stdout (zero FFI crates).
//! - Accepts closed `QF_BV` bitvector equivalence and path-feasibility queries.
//! - Returns closed numeric counterexamples and verdicts capped at `Evidenced`.

pub mod expr;
pub mod proto;
pub mod smtlib;
pub mod solver;

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use lyse_proto::claim::{ClaimTier, SubmittableClaimTier};
    use lyse_proto::wire::{ErrorCode, WireError};

    use crate::expr::{
        BoolExpr, BvBinaryOp, BvCmpOp, BvExpr, BvUnaryOp, BvVarDecl, MAX_EXPR_DEPTH, MAX_VARS,
        QueryError, SmtQuery,
    };
    use crate::proto::{MAX_WSMT_FRAME_LEN, SmtRequest, SmtResponse};
    use crate::smtlib::{
        BvAssignment, ParseError, SmtStatus, UnknownReason, emit_check_sat_script,
        emit_get_value_cmd, parse_get_value_response, parse_status_line,
    };
    use crate::solver::{SolverConfig, solve};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn write_mock_script(body: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lyse-w-smt-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("mock-z3.sh");
        fs::write(&path, body).expect("write mock script");
        let mut perms = fs::metadata(&path).expect("stat mock").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).expect("chmod mock");
        path
    }

    fn simple_equiv_query() -> SmtQuery {
        // (x + x) == (x << 1) for 32-bit x
        let x = BvExpr::Var { id: 0, width: 32 };
        let lhs = BvExpr::Binary {
            op: BvBinaryOp::Add,
            lhs: Box::new(x.clone()),
            rhs: Box::new(x.clone()),
        };
        let rhs = BvExpr::Binary {
            op: BvBinaryOp::Shl,
            lhs: Box::new(x),
            rhs: Box::new(BvExpr::Const {
                value: 1,
                width: 32,
            }),
        };
        SmtQuery::BvEquivalence {
            vars: vec![BvVarDecl { id: 0, width: 32 }],
            preconditions: vec![],
            lhs,
            rhs,
        }
    }

    fn non_equiv_query() -> SmtQuery {
        // Claim: (x + 1) == (x ^ 1) for 8-bit x (false when x = 1, 3, ...)
        let x = BvExpr::Var { id: 0, width: 8 };
        let one = BvExpr::Const { value: 1, width: 8 };
        let lhs = BvExpr::Binary {
            op: BvBinaryOp::Add,
            lhs: Box::new(x.clone()),
            rhs: Box::new(one.clone()),
        };
        let rhs = BvExpr::Binary {
            op: BvBinaryOp::Xor,
            lhs: Box::new(x),
            rhs: Box::new(one),
        };
        SmtQuery::BvEquivalence {
            vars: vec![BvVarDecl { id: 0, width: 8 }],
            preconditions: vec![],
            lhs,
            rhs,
        }
    }

    fn path_feasibility_query() -> SmtQuery {
        // v0 + v1 == 42 AND v0 > 10 AND v1 > 10 (8-bit unsigned)
        let v0 = BvExpr::Var { id: 0, width: 8 };
        let v1 = BvExpr::Var { id: 1, width: 8 };
        let sum = BvExpr::Binary {
            op: BvBinaryOp::Add,
            lhs: Box::new(v0.clone()),
            rhs: Box::new(v1.clone()),
        };
        SmtQuery::PathFeasibility {
            vars: vec![
                BvVarDecl { id: 0, width: 8 },
                BvVarDecl { id: 1, width: 8 },
            ],
            constraints: vec![
                BoolExpr::Cmp {
                    op: BvCmpOp::Eq,
                    lhs: Box::new(sum),
                    rhs: Box::new(BvExpr::Const {
                        value: 42,
                        width: 8,
                    }),
                },
                BoolExpr::Cmp {
                    op: BvCmpOp::Ugt,
                    lhs: Box::new(v0),
                    rhs: Box::new(BvExpr::Const {
                        value: 10,
                        width: 8,
                    }),
                },
                BoolExpr::Cmp {
                    op: BvCmpOp::Ugt,
                    lhs: Box::new(v1),
                    rhs: Box::new(BvExpr::Const {
                        value: 10,
                        width: 8,
                    }),
                },
            ],
        }
    }

    #[test]
    fn smtlib_generator_emits_valid_qfbv_for_equiv() {
        let q = simple_equiv_query();
        let script = emit_check_sat_script(&q, true, 2500).expect("emit");
        assert!(script.contains("(set-logic QF_BV)\n"));
        assert!(script.contains("(set-option :produce-models true)\n"));
        assert!(script.contains("(set-option :timeout 2500)\n"));
        assert!(script.contains("(declare-const v0 (_ BitVec 32))\n"));
        assert!(script.contains("(assert (not (= (bvadd v0 v0) (bvshl v0 (_ bv1 32)))))\n"));
        assert!(script.ends_with("(check-sat)\n"));
    }

    #[test]
    fn smtlib_generator_covers_extract_concat_extend_ite_and_unary() {
        let v0 = BvExpr::Var { id: 0, width: 16 };
        let lo = BvExpr::Extract {
            high: 7,
            low: 0,
            arg: Box::new(v0.clone()),
        };
        let hi = BvExpr::Extract {
            high: 15,
            low: 8,
            arg: Box::new(v0),
        };
        let rejoined = BvExpr::Concat {
            high: Box::new(hi),
            low: Box::new(BvExpr::Unary {
                op: BvUnaryOp::Not,
                arg: Box::new(lo),
            }),
        };
        let ext = BvExpr::ZeroExtend {
            extra_bits: 16,
            arg: Box::new(rejoined),
        };
        let cond = BoolExpr::Cmp {
            op: BvCmpOp::Ne,
            lhs: Box::new(ext.clone()),
            rhs: Box::new(BvExpr::Const {
                value: 0,
                width: 32,
            }),
        };
        let ite = BvExpr::Ite {
            cond: Box::new(cond),
            then_br: Box::new(ext),
            else_br: Box::new(BvExpr::SignExtend {
                extra_bits: 16,
                arg: Box::new(BvExpr::Var { id: 0, width: 16 }),
            }),
        };
        let q = SmtQuery::PathFeasibility {
            vars: vec![BvVarDecl { id: 0, width: 16 }],
            constraints: vec![BoolExpr::Cmp {
                op: BvCmpOp::Sge,
                lhs: Box::new(ite),
                rhs: Box::new(BvExpr::Const {
                    value: 0,
                    width: 32,
                }),
            }],
        };
        let script = emit_check_sat_script(&q, false, 0).expect("emit");
        assert!(script.contains("((_ extract 7 0) v0)"));
        assert!(script.contains("((_ zero_extend 16)"));
        assert!(script.contains("((_ sign_extend 16) v0)"));
        assert!(script.contains("(ite (not (= "));
        assert!(script.contains("(bvsge "));
        assert_eq!(emit_get_value_cmd(q.vars()), "(get-value (v0))\n");
    }

    #[test]
    fn query_validation_rejects_invalid_shapes() {
        // Undeclared variable
        let bad_undecl = SmtQuery::PathFeasibility {
            vars: vec![],
            constraints: vec![BoolExpr::Cmp {
                op: BvCmpOp::Eq,
                lhs: Box::new(BvExpr::Var { id: 7, width: 8 }),
                rhs: Box::new(BvExpr::Const { value: 0, width: 8 }),
            }],
        };
        assert_eq!(bad_undecl.validate(), Err(QueryError::UndeclaredVar(7)));

        // Width mismatch
        let bad_width = SmtQuery::BvEquivalence {
            vars: vec![BvVarDecl { id: 0, width: 8 }],
            preconditions: vec![],
            lhs: BvExpr::Var { id: 0, width: 8 },
            rhs: BvExpr::Const {
                value: 0,
                width: 16,
            },
        };
        assert_eq!(
            bad_width.validate(),
            Err(QueryError::WidthMismatch { lhs: 8, rhs: 16 })
        );

        // Duplicate variable
        let bad_dup = SmtQuery::PathFeasibility {
            vars: vec![
                BvVarDecl { id: 0, width: 8 },
                BvVarDecl { id: 0, width: 8 },
            ],
            constraints: vec![],
        };
        assert_eq!(bad_dup.validate(), Err(QueryError::DuplicateVar(0)));

        // Too many variables
        let too_many = SmtQuery::PathFeasibility {
            vars: (0..=MAX_VARS as u16)
                .map(|id| BvVarDecl { id, width: 8 })
                .collect(),
            constraints: vec![],
        };
        assert_eq!(too_many.validate(), Err(QueryError::TooManyVars));

        // Excessive nesting depth
        let mut deep = BvExpr::Const { value: 1, width: 8 };
        for _ in 0..MAX_EXPR_DEPTH {
            deep = BvExpr::Unary {
                op: BvUnaryOp::Not,
                arg: Box::new(deep),
            };
        }
        let bad_depth = SmtQuery::PathFeasibility {
            vars: vec![],
            constraints: vec![BoolExpr::Cmp {
                op: BvCmpOp::Eq,
                lhs: Box::new(deep),
                rhs: Box::new(BvExpr::Const { value: 0, width: 8 }),
            }],
        };
        assert_eq!(bad_depth.validate(), Err(QueryError::DepthLimitExceeded));
    }

    #[test]
    fn parser_handles_hex_binary_and_indexed_bv_literals() {
        assert_eq!(parse_status_line("sat\n"), Ok(SmtStatus::Sat));
        assert_eq!(parse_status_line("  unsat\r\n"), Ok(SmtStatus::Unsat));
        assert_eq!(parse_status_line("unknown"), Ok(SmtStatus::Unknown));
        assert_eq!(
            parse_status_line("(error \"boom\")"),
            Err(ParseError::UnexpectedStatus)
        );

        let vars = vec![
            BvVarDecl { id: 0, width: 32 },
            BvVarDecl { id: 1, width: 5 },
            BvVarDecl { id: 2, width: 8 },
        ];
        let raw = "((v0 #x0000002a)\n (v1 #b10101)\n (v2 (_ bv255 8)))";
        let parsed = parse_get_value_response(raw, &vars).expect("parse model");
        assert_eq!(
            parsed,
            vec![
                BvAssignment {
                    var_id: 0,
                    width: 32,
                    value: 0x2a,
                },
                BvAssignment {
                    var_id: 1,
                    width: 5,
                    value: 0b10101,
                },
                BvAssignment {
                    var_id: 2,
                    width: 8,
                    value: 255,
                },
            ]
        );
    }

    #[test]
    fn parser_rejects_unknown_var_and_width_mismatch() {
        let vars = vec![BvVarDecl { id: 0, width: 8 }];
        assert_eq!(
            parse_get_value_response("((v9 #x01))", &vars),
            Err(ParseError::UnknownVariable)
        );
        assert_eq!(
            parse_get_value_response("((v0 #x0001))", &vars),
            Err(ParseError::WidthMismatch)
        );
        assert_eq!(
            parse_get_value_response("((v0 \"LYSE_MK_INJECTED\"))", &vars),
            Err(ParseError::InvalidBitVecLiteral)
        );
    }

    #[test]
    fn wire_codec_roundtrip_and_tier_cap_enforcement() {
        let req = SmtRequest::new(path_feasibility_query());
        let frame = req.encode_frame().expect("encode req");
        let decoded = SmtRequest::decode_frame(&frame, MAX_WSMT_FRAME_LEN).expect("decode req");
        assert_eq!(decoded, req);

        // Trailing byte rejected
        let mut trailing = frame.clone();
        trailing.push(0x99);
        assert_eq!(
            SmtRequest::decode_frame(&trailing, MAX_WSMT_FRAME_LEN),
            Err(WireError::TrailingBytes)
        );

        // Verdict roundtrip + tier cap check (INV-3-1)
        let resp = SmtResponse::Solved(crate::proto::SmtVerdict {
            status: SmtStatus::Sat,
            unknown_reason: None,
            model: vec![BvAssignment {
                var_id: 0,
                width: 8,
                value: 20,
            }],
            elapsed_ms: 12,
            max_claim_tier: SubmittableClaimTier::Evidenced,
        });
        let rframe = resp.encode_frame().expect("encode resp");
        let rdec = SmtResponse::decode_frame(&rframe, MAX_WSMT_FRAME_LEN).expect("decode resp");
        assert_eq!(rdec, resp);
        if let SmtResponse::Solved(v) = &rdec {
            assert_eq!(v.claim_tier_ceiling(), ClaimTier::Evidenced);
        }

        // Forged Verified (3) or Human (4) tier byte on wire must be rejected!
        for forged in [ClaimTier::Verified.as_u8(), ClaimTier::Human.as_u8()] {
            let mut tampered = rframe.clone();
            let last = tampered.len() - 1;
            tampered[last] = forged;
            assert_eq!(
                SmtResponse::decode_frame(&tampered, MAX_WSMT_FRAME_LEN),
                Err(WireError::InvalidEnum)
            );
        }
    }

    #[test]
    fn mock_solver_handles_sat_unsat_unknown_and_drops_canary_stderr() {
        let canary = "LYSE_MK_SMT_CANARY_9f8e7d6c5b4a";
        let mock_sat = write_mock_script(&format!(
            "#!/bin/sh\necho '{canary}' >&2\necho 'sat'\necho '((v0 #x01))'\n"
        ));
        let cfg = SolverConfig {
            z3_bin: mock_sat,
            pass_z3_flags: false,
            ..SolverConfig::default()
        };
        let req = SmtRequest::new(non_equiv_query());
        let resp = solve(&cfg, &req);
        match &resp {
            SmtResponse::Solved(v) => {
                assert_eq!(v.status, SmtStatus::Sat);
                assert_eq!(v.claim_tier_ceiling(), ClaimTier::Evidenced);
                assert_eq!(
                    v.model,
                    vec![BvAssignment {
                        var_id: 0,
                        width: 8,
                        value: 1,
                    }]
                );
            }
            other => panic!("expected Solved(Sat), got {other:?}"),
        }
        // Wire bytes contain zero canary text.
        let wire = resp.encode_frame().expect("encode");
        assert!(
            !wire.windows(canary.len()).any(|w| w == canary.as_bytes()),
            "canary leaked into wire frame"
        );

        // Unknown reason with embedded canary must classify to closed enum and drop canary
        let mock_unk = write_mock_script(&format!(
            "#!/bin/sh\necho 'unknown'\necho '(:reason-unknown \"timeout {canary}\")'\n"
        ));
        let cfg_unk = SolverConfig {
            z3_bin: mock_unk,
            pass_z3_flags: false,
            ..SolverConfig::default()
        };
        let resp_unk = solve(&cfg_unk, &req);
        match &resp_unk {
            SmtResponse::Solved(v) => {
                assert_eq!(v.status, SmtStatus::Unknown);
                assert_eq!(v.unknown_reason, Some(UnknownReason::Timeout));
                assert!(v.model.is_empty());
            }
            other => panic!("expected Solved(Unknown), got {other:?}"),
        }
        let wire_unk = resp_unk.encode_frame().expect("encode unk");
        assert!(!wire_unk.windows(canary.len()).any(|w| w == canary.as_bytes()));
    }

    #[test]
    fn mock_solver_enforces_timeout_output_cap_and_missing_binary() {
        // 1. Missing binary -> E_UNSUPPORTED
        let cfg_missing = SolverConfig {
            z3_bin: PathBuf::from("/nonexistent/lyse-definitely-missing-z3"),
            ..SolverConfig::default()
        };
        let resp_missing = solve(&cfg_missing, &SmtRequest::new(simple_equiv_query()));
        match resp_missing {
            SmtResponse::Error(err) => assert_eq!(err.code, ErrorCode::Unsupported),
            other => panic!("expected E_UNSUPPORTED, got {other:?}"),
        }

        // 2. Wall-clock timeout enforcement
        let mock_hang = write_mock_script("#!/bin/sh\nexec sleep 10\n");
        let cfg_hang = SolverConfig {
            z3_bin: mock_hang,
            pass_z3_flags: false,
            ..SolverConfig::default()
        };
        let mut req_fast = SmtRequest::new(simple_equiv_query());
        req_fast.timeout_ms = 150;
        let t0 = std::time::Instant::now();
        let resp_timeout = solve(&cfg_hang, &req_fast);
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(3),
            "timeout must abort promptly"
        );
        match resp_timeout {
            SmtResponse::Error(err) => assert_eq!(err.code, ErrorCode::Timeout),
            other => panic!("expected E_TIMEOUT, got {other:?}"),
        }

        // 3. Output byte cap enforcement
        let mock_flood = write_mock_script(
            "#!/bin/sh\necho 'sat'\nawk 'BEGIN { for (i=0; i<500; i++) printf \"0123456789\"; print \"\" }'\n",
        );
        let cfg_cap = SolverConfig {
            z3_bin: mock_flood,
            pass_z3_flags: false,
            max_output_bytes: 128,
            ..SolverConfig::default()
        };
        let resp_cap = solve(&cfg_cap, &SmtRequest::new(non_equiv_query()));
        match resp_cap {
            SmtResponse::Error(err) => assert_eq!(err.code, ErrorCode::SizeLimitExceeded),
            other => panic!("expected E_SIZE_LIMIT_EXCEEDED, got {other:?}"),
        }
    }

    #[test]
    fn live_z3_solves_equiv_counterexample_and_path_feasibility() {
        let z3_available = Command::new("z3")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !z3_available {
            // Live z3 test is skipped cleanly when z3 is absent from PATH;
            // run inside `nix shell nixpkgs#z3` to exercise it.
            return;
        }

        let cfg = SolverConfig::default();

        // 1. Equivalent: (x + x) == (x << 1) -> unsat
        let r1 = solve(&cfg, &SmtRequest::new(simple_equiv_query()));
        match r1 {
            SmtResponse::Solved(v) => {
                assert_eq!(v.status, SmtStatus::Unsat);
                assert!(v.model.is_empty());
                assert_eq!(v.claim_tier_ceiling(), ClaimTier::Evidenced);
            }
            other => panic!("expected Unsat from live z3, got {other:?}"),
        }

        // 2. Non-equivalent: (x + 1) == (x ^ 1) -> sat with concrete counterexample
        let r2 = solve(&cfg, &SmtRequest::new(non_equiv_query()));
        match r2 {
            SmtResponse::Solved(v) => {
                assert_eq!(v.status, SmtStatus::Sat);
                assert_eq!(v.model.len(), 1);
                let x = v.model[0].value as u8;
                assert_ne!(x.wrapping_add(1), x ^ 1, "z3 counterexample must witness divergence");
            }
            other => panic!("expected Sat counterexample from live z3, got {other:?}"),
        }

        // 3. Path feasibility: v0 + v1 == 42 && v0 > 10 && v1 > 10
        let r3 = solve(&cfg, &SmtRequest::new(path_feasibility_query()));
        match r3 {
            SmtResponse::Solved(v) => {
                assert_eq!(v.status, SmtStatus::Sat);
                assert_eq!(v.model.len(), 2);
                let a = v.model[0].value as u8;
                let b = v.model[1].value as u8;
                assert_eq!(a.wrapping_add(b), 42);
                assert!(a > 10 && b > 10);
            }
            other => panic!("expected Sat path witness from live z3, got {other:?}"),
        }
    }
}
