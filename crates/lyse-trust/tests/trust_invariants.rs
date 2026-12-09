use std::fs;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, SigningKey, Verifier};
use lyse_proto::attest::{
    AssumptionCode, AttestationPayload, BlockCoverage, CheckMode, DataModel, EquivPolicy,
    FailFeedback, InconclusiveReason, IsolationTier, ObservableKind, TargetArchAbi, TargetTriple,
    Verdict, compute_check_spec_hash, compute_seed_commitment, derive_check_seed,
};
use lyse_proto::claim::{
    ClaimTier, ClaimValue, ConstClaimValue, DomainParamType, ImplClaimValue, InputParamDomain,
    NoteClaimValue, NoteTag, StubBehavior, StubEntry, StubTarget, SubmittableClaimTier,
    claim_idempotency_key,
};
use lyse_proto::hash::hex_encode;
use lyse_proto::id::{BinarySha256, FnContentHash, FnHashAlg, FnId, Sha256, SliceId, SliceSha256};
use lyse_proto::wire::{
    ErrorCode, HumanRequest, HumanResponse, MechCheckResult, SubmitClaimRequest,
    TransferClaimsRequest, TransferFnEntry, TrustRequest, TrustResponse, TypedError, TypedVerdict,
    WireCodec, WorkerRequest, WorkerResponse, read_frame, write_frame,
};
use rusqlite::{Connection, OpenFlags};

use lyse_trust::closure::ClosureUnknown;
use lyse_trust::crypto::{
    CheckpointRecord, CryptoError, HostSecrets, compute_key_id, is_uid_in_group, load_human_key,
    lookup_user_primary_gid, random_bytes, read_trust_pub, save_human_key, sign_human_confirm,
    sign_human_retract, verify_attestation,
};
use lyse_trust::engine::{
    LOCAL_VERIFY_TEST_ENABLED, LocalVerifyFlagError, LocalVerifyFlags, TrustConfig, TrustEngine,
    check_trust_uid, validate_local_verify_flags,
};
use lyse_trust::format_human_proposal;
use lyse_trust::server::{TrustServer, send_trust_request};
#[cfg(any(debug_assertions, feature = "local-verify-test"))]
use lyse_trust::spawner::LocalProcessZone2BRunner;
use lyse_trust::spawner::{
    DEFAULT_VSOCK_PORT, SpawnVmmRequest, SpawnerRequest, SpawnerResponse, SpawnerZone2BRunner,
    Zone2BCheckInput, Zone2BRunner, build_vmm_run_args, parse_prove_output,
};
use lyse_trust::store::{
    DEFAULT_PUBLISH_INTERVAL, NewClaimParams, StoreError, TrustStore, verify_database_chain,
};
use lyse_trust::transfer::{
    ClosureEvidence, ImplClosureStatus, TransferOutcome, TransferSide, execute_transfer,
};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lyse-trust-test-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

type MockCheckHandler =
    Box<dyn Fn(&Zone2BCheckInput) -> Result<TypedVerdict, TypedError> + Send + Sync>;

/// Configurable mock Zone 2B verifier runner for unit & integration testing.
struct MockZone2BRunner {
    tier: IsolationTier,
    handler: MockCheckHandler,
}

impl MockZone2BRunner {
    fn new<F>(tier: IsolationTier, handler: F) -> Arc<Self>
    where
        F: Fn(&Zone2BCheckInput) -> Result<TypedVerdict, TypedError> + Send + Sync + 'static,
    {
        Arc::new(Self {
            tier,
            handler: Box::new(handler),
        })
    }
}

impl Zone2BRunner for MockZone2BRunner {
    fn isolation_tier(&self) -> IsolationTier {
        self.tier
    }

    fn run_check(&self, input: &Zone2BCheckInput) -> Result<TypedVerdict, TypedError> {
        (self.handler)(input)
    }
}

fn sample_fn_id(sample_bytes: &[u8], entry_va: u64) -> (FnId, SliceSha256) {
    let bin = BinarySha256::digest(sample_bytes);
    let slice = SliceSha256::digest(sample_bytes);
    (
        FnId {
            binary_sha256: bin,
            slice_id: SliceId::Thin,
            entry_va,
        },
        slice,
    )
}

fn sample_impl_value() -> ClaimValue {
    ClaimValue::Impl(ImplClaimValue {
        source: "int add(int a, int b) { return a + b; }".to_string(),
        stub_spec: vec![StubEntry {
            target: StubTarget::TargetVa(0x402000),
            candidate_name: "helper_fn".to_string(),
            arity: 1,
            behavior: StubBehavior::ReturnArg(0),
        }],
        input_domain: vec![InputParamDomain {
            param_index: 0,
            param_type: DomainParamType::I32,
            min_val: -100,
            max_val: 100,
            allow_null: false,
            boundary_values: vec![-100, 0, 100],
        }],
    })
}

fn setup_trust_env(
    root: &Path,
    sample_bytes: &[u8],
    trust_uid: u32,
    daemon_uid: u32,
    operator_uid: u32,
    agent_uid: u32,
) -> (HostSecrets, TrustConfig) {
    let secrets = HostSecrets::generate().unwrap();
    let trust_dir = root.join("trust");
    let trust_pub = root.join("trust.pub");
    secrets.save(&trust_dir, &trust_pub, true).unwrap();

    // Provision sample in Zone 1B samples store and trusted kernel + verifier image in trust/.
    let samples_dir = root.join("samples");
    fs::create_dir_all(&samples_dir).unwrap();
    let bin_hex = BinarySha256::digest(sample_bytes).as_sha256().to_hex();
    fs::write(samples_dir.join(&bin_hex), sample_bytes).unwrap();
    fs::write(trust_dir.join("vmlinux"), b"fake-linux-kernel-bytes").unwrap();
    fs::write(
        trust_dir.join("verifier.img"),
        b"fake-verifier-rootfs-bytes",
    )
    .unwrap();

    let mut cfg = TrustConfig::with_uids(
        root.to_path_buf(),
        trust_uid,
        daemon_uid,
        operator_uid,
        agent_uid,
    );
    cfg.publish_min_interval = Duration::ZERO;
    (secrets, cfg)
}

fn make_passing_verdict(input: &Zone2BCheckInput, slice_sha256: SliceSha256) -> TypedVerdict {
    // Like `w-verify`, answer in the algorithm trustd asked for (`RangeV1` for `const`
    // claims, `LyseFnHashV1` otherwise); S28 rejects any other algorithm.
    let alg = match &input.request {
        WorkerRequest::VerifyCheck {
            expected_fn_hash, ..
        } => expected_fn_hash.alg,
        _ => FnHashAlg::LyseFnHashV1,
    };
    TypedVerdict {
        nonce: input.expected_nonce,
        slice_sha256,
        fn_content_hash: FnContentHash {
            alg,
            hash: Sha256::digest(b"recomputed-fn-hash"),
        },
        target_arch_abi: TargetArchAbi {
            triple: TargetTriple::Arm64AppleDarwin,
            data_model: DataModel::Lp64,
        },
        coverage: BlockCoverage {
            hit_blocks: 19,
            total_blocks: 20,
        },
        cases_run: 1024,
        unsupported_insns: 0,
        fp_simd_insns: 0,
        unstubbed_calls: 0,
        budget_exhausted: false,
        assumptions: vec![
            AssumptionCode::BoundedCorpus,
            AssumptionCode::NoFloatingPoint,
            AssumptionCode::NoSimd,
        ],
        verdict: Verdict::Pass,
        fail_feedback: None,
    }
}

fn submit_name_req(fn_id: FnId, slice: SliceSha256, name: &str, base_rev: u64) -> TrustRequest {
    let val = ClaimValue::Name(name.to_string());
    let key = claim_idempotency_key(&fn_id, &slice, &val, base_rev);
    TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
        fn_id,
        slice_sha256: slice,
        base_rev,
        idempotency_key: key,
        value: val,
        claimed_fn_hash: None,
        tier: SubmittableClaimTier::Guess,
        mech_check: None,
        propose_human: false,
    }))
}

// ===========================================================================
// 1. INV-DB-4: Hash chain + CHECKPOINT rollback detection + crash-ahead recovery
// ===========================================================================

#[test]
fn inv_db_4_rollback_detected_refuses_writes_and_crash_ahead_recovers() {
    let tmp = TempDir::new("inv-db-4");
    let sample = b"ELF-dummy-sample-for-rollback";
    let (fn_id, slice) = sample_fn_id(sample, 0x401000);
    let (secrets, cfg) = setup_trust_env(tmp.path(), sample, 1001, 1002, 1003, 1004);
    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        Ok(make_passing_verdict(inp, slice))
    });

    // Commit 1, save a backup copy of claims.db (+ WAL checkpointed into main db).
    let mut store = TrustStore::open(tmp.path(), secrets.clone(), Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(
        store,
        cfg.clone(),
        Arc::clone(&runner) as Arc<dyn Zone2BRunner>,
    );

    let r1 = engine.handle_trust_request(1002, submit_name_req(fn_id, slice, "fn_one", 0));
    assert!(matches!(
        r1,
        TrustResponse::ClaimCommitted { claims_seq: 1, .. }
    ));

    // Snapshot the older DB state at seq=1 (via published rollback-journal snapshot).
    let backup_db = tmp.path().join("backup-seq1.db");
    fs::copy(engine.store().published_db_path(), &backup_db).unwrap();
    let cp_seq1 = CheckpointRecord::read_file(engine.store().checkpoint_path()).unwrap();
    assert_eq!(cp_seq1.seq, 1);

    // Commit 2 and 3 so CHECKPOINT advances to seq=3.
    let r2 = engine.handle_trust_request(1002, submit_name_req(fn_id, slice, "fn_two", 1));
    assert!(matches!(
        r2,
        TrustResponse::ClaimCommitted { claims_seq: 2, .. }
    ));
    let r3 = engine.handle_trust_request(1002, submit_name_req(fn_id, slice, "fn_three", 2));
    assert!(matches!(
        r3,
        TrustResponse::ClaimCommitted { claims_seq: 3, .. }
    ));

    let cp_seq3 = CheckpointRecord::read_file(engine.store().checkpoint_path()).unwrap();
    assert_eq!(cp_seq3.seq, 3);
    assert!(cp_seq3.verify(&secrets.verifying_key()));

    // Keep a full copy of DB at seq=3 for crash-ahead recovery test below.
    let db_seq3_backup = tmp.path().join("backup-seq3.db");
    fs::copy(engine.store().published_db_path(), &db_seq3_backup).unwrap();
    drop(engine);

    // --- Test A: Restore older claims.db (seq=1) behind CHECKPOINT (seq=3) -> E_ROLLBACK! ---
    let priv_db = tmp.path().join("trust/claims.db");
    let _ = fs::remove_file(tmp.path().join("trust/claims.db-wal"));
    let _ = fs::remove_file(tmp.path().join("trust/claims.db-shm"));
    fs::copy(&backup_db, &priv_db).unwrap();
    fs::set_permissions(&priv_db, fs::Permissions::from_mode(0o600)).unwrap();

    // Strict open fails with StoreError::RollbackDetected.
    let err = TrustStore::open(tmp.path(), secrets.clone(), Duration::ZERO)
        .err()
        .expect("must detect rollback");
    assert!(
        matches!(err, StoreError::RollbackDetected),
        "expected RollbackDetected, got {err:?}"
    );

    // Locked open refuses EVERY write with ErrorCode::RollbackDetected (`E_ROLLBACK`).
    let locked_store =
        TrustStore::open_allow_locked(tmp.path(), secrets.clone(), Duration::ZERO).unwrap();
    assert!(locked_store.is_rollback_locked());
    let mut locked_engine = TrustEngine::new(
        locked_store,
        cfg.clone(),
        Arc::clone(&runner) as Arc<dyn Zone2BRunner>,
    );
    let resp =
        locked_engine.handle_trust_request(1002, submit_name_req(fn_id, slice, "fn_blocked", 1));
    match resp {
        TrustResponse::Error(te) => assert_eq!(te.code, ErrorCode::RollbackDetected),
        other => panic!("expected E_ROLLBACK, got {other:?}"),
    }
    drop(locked_engine);

    // --- Test B: Crash-ahead recovery: claims.db (seq=3) ahead of CHECKPOINT (seq=1) -> succeeds and advances CHECKPOINT! ---
    let _ = fs::remove_file(tmp.path().join("trust/claims.db-wal"));
    let _ = fs::remove_file(tmp.path().join("trust/claims.db-shm"));
    fs::copy(&db_seq3_backup, &priv_db).unwrap();
    fs::set_permissions(&priv_db, fs::Permissions::from_mode(0o600)).unwrap();
    cp_seq1
        .write_atomic(&tmp.path().join("trust/CHECKPOINT"))
        .unwrap();

    store = TrustStore::open(tmp.path(), secrets.clone(), Duration::ZERO).unwrap();
    assert!(!store.is_rollback_locked());
    assert_eq!(store.head_seq(), 3);
    let cp_after = CheckpointRecord::read_file(store.checkpoint_path()).unwrap();
    assert_eq!(cp_after.seq, 3);
    assert_eq!(cp_after.head_hash, cp_seq3.head_hash);

    // Standalone verifier confirms chain + checkpoint integrity.
    let ver =
        verify_database_chain(&priv_db, store.checkpoint_path(), &secrets.verifying_key()).unwrap();
    assert_eq!(ver.db_head_seq, 3);
    assert_eq!(ver.checkpoint_seq, 3);
    assert!(!ver.recovered_ahead);

    // --- Test C: Forked chain (same seq=3, different head_hash in signed CHECKPOINT) -> E_ROLLBACK! ---
    drop(store);
    let forked_cp = secrets.sign_checkpoint(3, &Sha256::digest(b"forked-head-hash"));
    forked_cp
        .write_atomic(&tmp.path().join("trust/CHECKPOINT"))
        .unwrap();
    let fork_err = TrustStore::open(tmp.path(), secrets, Duration::ZERO)
        .err()
        .expect("must detect forked history");
    assert!(
        matches!(fork_err, StoreError::RollbackDetected),
        "expected RollbackDetected for forked chain, got {fork_err:?}"
    );
}

// ===========================================================================
// 2. INV-DB-1 & INV-DB-2: Concurrent reader + 200 publications + quick_check + zero -wal/-shm
// ===========================================================================

#[test]
fn inv_db_1_and_2_concurrent_immutable_reader_during_200_publications() {
    let tmp = TempDir::new("inv-db-1-2");
    let sample = b"sample-for-concurrent-reader";
    let (fn_id, slice) = sample_fn_id(sample, 0x10002A800);
    let (secrets, cfg) = setup_trust_env(tmp.path(), sample, 1001, 1002, 1003, 1004);
    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        Ok(make_passing_verdict(inp, slice))
    });

    let store = TrustStore::open(tmp.path(), secrets, Duration::ZERO).unwrap();
    let pub_path = store.published_db_path();
    let pub_dir = store.pub_dir().to_path_buf();
    let mut engine = TrustEngine::new(store, cfg, runner);

    // Commit 1 initial claim so reader sees a valid snapshot immediately.
    let r0 = engine.handle_trust_request(1002, submit_name_req(fn_id, slice, "init_fn", 0));
    assert!(matches!(r0, TrustResponse::ClaimCommitted { .. }));

    // Open long-lived immutable=1 reader holding the initial inode open throughout all 200 writes.
    let uri = format!("file:{}?mode=ro&immutable=1", pub_path.display());
    let held_reader = Connection::open_with_flags(
        &uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .unwrap();
    let initial_count: i64 = held_reader
        .query_row("SELECT COUNT(*) FROM claim", [], |r| r.get(0))
        .unwrap();
    assert_eq!(initial_count, 1);

    // Also run a background thread repeatedly opening & querying the published snapshot.
    let pub_path_bg = pub_path.clone();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let bg_reader = thread::spawn(move || {
        let mut opens = 0u32;
        while !stop_bg.load(Ordering::Relaxed) {
            let u = format!("file:{}?mode=ro&immutable=1", pub_path_bg.display());
            let c = Connection::open_with_flags(
                &u,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
            )
            .unwrap();
            let qc: String = c.query_row("PRAGMA quick_check", [], |r| r.get(0)).unwrap();
            assert_eq!(qc, "ok");
            let _: i64 = c
                .query_row("SELECT COUNT(*) FROM claim", [], |r| r.get(0))
                .unwrap();
            opens += 1;
        }
        opens
    });

    // Perform 200 commits & atomic publications while the long-lived reader stays open!
    let start = Instant::now();
    for i in 1..=200u64 {
        let name = format!("fn_{i}");
        let resp = engine.handle_trust_request(1002, submit_name_req(fn_id, slice, &name, i));
        assert!(matches!(resp, TrustResponse::ClaimCommitted { .. }));
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(30),
        "200 publications took too long ({elapsed:?}), possible lock contention"
    );

    stop.store(true, Ordering::SeqCst);
    let bg_opens = bg_reader.join().unwrap();
    assert!(bg_opens > 0);

    // Held reader STILL sees its immutable initial snapshot without error!
    let still_initial: i64 = held_reader
        .query_row("SELECT COUNT(*) FROM claim", [], |r| r.get(0))
        .unwrap();
    assert_eq!(still_initial, 1);
    drop(held_reader);

    // Fresh reader sees all 201 claims, passes PRAGMA quick_check, and has mode 0444.
    let fresh = Connection::open_with_flags(
        &uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .unwrap();
    let final_count: i64 = fresh
        .query_row("SELECT COUNT(*) FROM claim", [], |r| r.get(0))
        .unwrap();
    assert_eq!(final_count, 201);
    let qc: String = fresh
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(qc, "ok");

    // Verify queries.sql queries use our indexes (no full table scan!).
    let plan: String = fresh
        .query_row(
            "EXPLAIN QUERY PLAN
             SELECT id, kind, value, tier, rev, retracted, contradicted
             FROM claim
             WHERE slice_sha256 = ?1 AND entry_va = ?2
             ORDER BY kind, rev DESC",
            rusqlite::params![slice.as_sha256().to_hex(), 0x10002A800i64],
            |r| r.get(3),
        )
        .unwrap();
    assert!(
        plan.contains("USING INDEX"),
        "expected indexed lookup for queries.sql, got: {plan}"
    );

    // INV-DB-1: Verify mode 0444, rollback-journal header bytes, and ZERO -wal/-shm beside snapshot.
    let meta = fs::metadata(&pub_path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o444);

    let header = fs::read(&pub_path).unwrap();
    assert_eq!(header[18], 1, "expected rollback-journal write version 1");
    assert_eq!(header[19], 1, "expected rollback-journal read version 1");

    let entries: Vec<String> = fs::read_dir(&pub_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        entries,
        vec!["claims.db".to_string()],
        "no -wal, -shm, or temp files may exist beside published snapshot: {entries:?}"
    );
}

// ===========================================================================
// 3. INV-ID-1 (slice mapping conflict) & INV-ID-4 (50 retries -> 1 revision)
// ===========================================================================

#[test]
fn inv_id_1_slice_conflict_rejected_and_inv_id_4_idempotency_50_retries() {
    let tmp = TempDir::new("inv-id-1-4");
    let sample = b"sample-id-checks";
    let (fn_id, slice_a) = sample_fn_id(sample, 0x401000);
    let slice_b = SliceSha256::digest(b"different-slice-bytes");
    let (secrets, cfg) = setup_trust_env(tmp.path(), sample, 1001, 1002, 1003, 1004);
    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        Ok(make_passing_verdict(inp, slice_a))
    });
    let store = TrustStore::open(tmp.path(), secrets, Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner);

    // INV-ID-4: Send identical idempotency key 50 times -> exactly 1 revision!
    let req = submit_name_req(fn_id, slice_a, "decrypt_block", 0);
    let first = engine.handle_trust_request(1002, req.clone());
    let (first_id, first_rev, first_seq) = match first {
        TrustResponse::ClaimCommitted {
            claim_id,
            rev,
            claims_seq,
            deduplicated,
            ..
        } => {
            assert!(!deduplicated);
            assert_eq!(rev, 1);
            (claim_id, rev, claims_seq)
        }
        other => panic!("unexpected: {other:?}"),
    };

    for _ in 0..49 {
        let retry = engine.handle_trust_request(1002, req.clone());
        match retry {
            TrustResponse::ClaimCommitted {
                claim_id,
                rev,
                claims_seq,
                deduplicated,
                ..
            } => {
                assert!(deduplicated);
                assert_eq!(claim_id, first_id);
                assert_eq!(rev, first_rev);
                assert_eq!(claims_seq, first_seq);
            }
            other => panic!("expected deduplicated commit, got {other:?}"),
        }
    }
    assert_eq!(engine.store().head_seq(), 1);

    // INV-ID-1: Submitting same (binary_sha256, slice_id) with a DIFFERENT slice_sha256 is rejected!
    let conflict_req = submit_name_req(fn_id, slice_b, "other_name", 0);
    match engine.handle_trust_request(1002, conflict_req) {
        TrustResponse::Error(te) => assert_eq!(te.code, ErrorCode::SliceMappingConflict),
        other => panic!("expected E_SLICE_MAPPING_CONFLICT, got {other:?}"),
    }
}

// ===========================================================================
// 4. INV-AUTH-1, INV-AUTH-2, INV-AUTH-3, INV-TIER-3 over real Unix sockets
// ===========================================================================

#[test]
fn inv_auth_and_inv_tier_3_socket_enforcement_and_forgery_rejection() {
    let tmp = TempDir::new("inv-auth-tier3");
    let sample = b"sample-auth-and-tier3";
    let (fn_id, slice) = sample_fn_id(sample, 0x401200);
    let cur_uid = unsafe { libc::geteuid() };

    // --- Part A: Wrong peer UID on trustd.sock is rejected immediately ---
    {
        let dir = tmp.path().join("wrong-uid");
        let (secrets, cfg) = setup_trust_env(
            &dir,
            sample,
            cur_uid.wrapping_add(10),
            cur_uid.wrapping_add(20), // daemon_uid != cur_uid
            cur_uid.wrapping_add(30),
            cur_uid.wrapping_add(40),
        );
        let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
            Ok(make_passing_verdict(inp, slice))
        });
        let store = TrustStore::open(&dir, secrets, Duration::ZERO).unwrap();
        let engine = Arc::new(Mutex::new(TrustEngine::new(store, cfg, runner)));
        let server = TrustServer::start(
            engine,
            dir.join("run/trustd.sock"),
            dir.join("run/human.sock"),
        )
        .unwrap();

        let resp = send_trust_request(
            server.trust_sock_path(),
            &submit_name_req(fn_id, slice, "spoofed_uid", 0),
        )
        .unwrap();
        match resp {
            TrustResponse::Error(te) => assert_eq!(te.code, ErrorCode::Unauthorized),
            other => panic!("expected E_UNAUTHORIZED for wrong UID, got {other:?}"),
        }
        server.stop();
    }

    // --- Part B: Forged raw Verified (3) and Human (4) tiers on trustd.sock are rejected ---
    {
        let dir = tmp.path().join("forged-tier");
        let (secrets, cfg) = setup_trust_env(
            &dir,
            sample,
            cur_uid.wrapping_add(10), // trust_uid != agent_uid (separated)
            cur_uid,                  // allow current process as daemon_uid
            cur_uid.wrapping_add(30), // dedicated operator
            cur_uid.wrapping_add(40), // agent_uid
        );
        let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
            Ok(make_passing_verdict(inp, slice))
        });
        let store = TrustStore::open(&dir, secrets, Duration::ZERO).unwrap();
        let engine = Arc::new(Mutex::new(TrustEngine::new(store, cfg, runner)));
        let server = TrustServer::start(
            engine,
            dir.join("run/trustd.sock"),
            dir.join("run/human.sock"),
        )
        .unwrap();

        // Build a valid wire frame and patch the `tier` byte from 1 (Guess) to 3 (Verified) and 4 (Human).
        let base_req = submit_name_req(fn_id, slice, "forged_claim", 0);
        let base_frame = base_req.encode_frame().unwrap();
        // In TrustRequest::SubmitClaim wire layout, the last 3 bytes are: [tier, has_mech_check=0, propose_human=0].
        let tier_offset = base_frame.len() - 3;
        assert_eq!(base_frame[tier_offset], 1);

        for forged_tier in [3u8, 4u8] {
            let mut tampered = base_frame.clone();
            tampered[tier_offset] = forged_tier;
            let mut stream = UnixStream::connect(server.trust_sock_path()).unwrap();
            stream.write_all(&tampered).unwrap();
            stream.flush().unwrap();
            let resp: TrustResponse = read_frame(&mut stream, 65536).unwrap();
            assert!(
                matches!(resp, TrustResponse::Error(_)),
                "forged tier {forged_tier} must be rejected, got {resp:?}"
            );
        }

        // Note claim with Evidenced tier is also rejected (§4.4).
        let note_val = ClaimValue::Note(NoteClaimValue {
            tag: NoteTag::Crypto,
            text: "AES key schedule".to_string(),
        });
        let bad_note = TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &slice, &note_val, 0),
            value: note_val,
            claimed_fn_hash: None,
            tier: SubmittableClaimTier::Evidenced,
            mech_check: None,
            propose_human: false,
        }));
        match send_trust_request(server.trust_sock_path(), &bad_note).unwrap() {
            TrustResponse::Error(te) => assert_eq!(te.code, ErrorCode::ValidationFailed),
            other => panic!("note cannot be Evidenced: {other:?}"),
        }

        server.stop();
    }

    // --- Part C: INV-TIER-3 single-UID mode returns Unsupported with ZERO attestation signed ---
    {
        let dir = tmp.path().join("single-uid");
        // agent_uid == trust_uid == cur_uid (no UID separation!)
        let (secrets, cfg) = setup_trust_env(&dir, sample, cur_uid, cur_uid, cur_uid, cur_uid);
        let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
            Ok(make_passing_verdict(inp, slice))
        });
        let store = TrustStore::open(&dir, secrets, Duration::ZERO).unwrap();
        let mut engine = TrustEngine::new(store, cfg, runner);

        let val = sample_impl_value();
        let sub = TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &slice, &val, 0),
            value: val,
            claimed_fn_hash: None,
            tier: SubmittableClaimTier::Evidenced,
            mech_check: None,
            propose_human: false,
        }));
        let claim_id = match engine.handle_trust_request(cur_uid, sub) {
            TrustResponse::ClaimCommitted {
                claim_id,
                effective_tier,
                ..
            } => {
                assert_eq!(effective_tier, ClaimTier::Evidenced);
                claim_id
            }
            other => panic!("unexpected: {other:?}"),
        };

        let check_resp = engine.handle_trust_request(
            cur_uid,
            TrustRequest::RequestCheck {
                claim_id,
                mode: CheckMode::Equiv,
            },
        );
        match check_resp {
            TrustResponse::CheckCompleted {
                attestation_id,
                verdict,
                fail_feedback,
                ..
            } => {
                assert_eq!(
                    attestation_id, 0,
                    "must sign zero attestations in single-UID mode"
                );
                assert_eq!(verdict, Verdict::Unsupported);
                assert!(fail_feedback.is_none());
            }
            other => panic!("expected Unsupported in single-UID mode, got {other:?}"),
        }
        // Claim must remain at Evidenced and zero attestation rows exist.
        assert_eq!(
            engine.store().get_claim(claim_id).unwrap().unwrap().tier,
            ClaimTier::Evidenced
        );
        assert!(engine.store().get_attestation(1).unwrap().is_none());
    }

    // --- Part D: INV-AUTH-3 Human confirmation (both human-held key in same-UID mode & dedicated UID) ---
    {
        let dir = tmp.path().join("human-key-mode");
        // Same OS account mode: operator_uid == agent_uid == cur_uid (so human-held key is REQUIRED!)
        let (secrets, cfg) = setup_trust_env(
            &dir,
            sample,
            cur_uid.wrapping_add(1),
            cur_uid,
            cur_uid, // operator_uid == agent_uid
            cur_uid,
        );
        let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
            Ok(make_passing_verdict(inp, slice))
        });
        let store = TrustStore::open(&dir, secrets, Duration::ZERO).unwrap();
        let mut engine = TrustEngine::new(store, cfg, runner);

        // Submit proposal over trustd.sock (`propose_human = true`).
        let val = ClaimValue::Name("human_verified_name".to_string());
        let sub = TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &slice, &val, 0),
            value: val,
            claimed_fn_hash: None,
            tier: SubmittableClaimTier::Guess,
            mech_check: None,
            propose_human: true,
        }));
        let proposal_id = match engine.handle_trust_request(cur_uid, sub) {
            TrustResponse::ClaimCommitted {
                claim_id,
                effective_tier,
                ..
            } => {
                assert_eq!(effective_tier, ClaimTier::Guess);
                claim_id
            }
            other => panic!("unexpected: {other:?}"),
        };

        // In same-UID mode, agent CANNOT confirm without a valid human-key signature!
        match engine.handle_human_request(
            cur_uid,
            HumanRequest::ConfirmProposal {
                proposal_id,
                signature: None,
            },
        ) {
            HumanResponse::Error(te) => assert_eq!(te.code, ErrorCode::Unauthorized),
            other => panic!("same-UID unsigned confirmation must fail: {other:?}"),
        }

        // In same-UID mode, agent CANNOT enroll an arbitrary key over human.sock!
        let attacker_sk = SigningKey::from_bytes(&random_bytes::<32>().unwrap());
        let attacker_vk = attacker_sk.verifying_key();
        match engine.handle_human_request(
            cur_uid,
            HumanRequest::EnrollHuman {
                public_key: attacker_vk.to_bytes(),
                key_id: compute_key_id(&attacker_vk),
            },
        ) {
            HumanResponse::Error(te) => assert_eq!(te.code, ErrorCode::Unauthorized),
            other => panic!("agent must not enroll key in same-UID mode: {other:?}"),
        }

        // Enroll legitimate human key as trust_uid (or root / offline).
        let human_sk = SigningKey::from_bytes(&random_bytes::<32>().unwrap());
        let human_vk = human_sk.verifying_key();
        let human_kid = compute_key_id(&human_vk);
        // Also test passphrase-protected key save/load roundtrip.
        let key_path = dir.join("human.key");
        save_human_key(&key_path, &human_sk, Some(b"correct-horse-battery")).unwrap();
        assert!(load_human_key(&key_path, Some(b"wrong-pass")).is_err());
        let loaded_sk = load_human_key(&key_path, Some(b"correct-horse-battery")).unwrap();
        assert_eq!(loaded_sk.to_bytes(), human_sk.to_bytes());

        let enroll_resp = engine.handle_human_request(
            cur_uid.wrapping_add(1), // trust_uid
            HumanRequest::EnrollHuman {
                public_key: human_vk.to_bytes(),
                key_id: human_kid,
            },
        );
        assert!(matches!(enroll_resp, HumanResponse::HumanEnrolled { .. }));

        // Verify framed display of proposal contains untrusted delimiters (INV-AUTH-3).
        let stored_prop = engine.store().get_proposal(proposal_id).unwrap().unwrap();
        let framed = format_human_proposal(&stored_prop);
        assert!(framed.starts_with("<<lyse:untrusted kind=human-proposal "));
        assert!(framed.contains("<<lyse:end "));

        // Confirm with valid human-held Ed25519 signature succeeds!
        let sig = sign_human_confirm(&loaded_sk, proposal_id, &stored_prop.claim.claim_hash);
        match engine.handle_human_request(
            cur_uid,
            HumanRequest::ConfirmProposal {
                proposal_id,
                signature: Some(sig),
            },
        ) {
            HumanResponse::ProposalConfirmed { claim_id, rev, .. } => {
                assert_eq!(rev, 2);
                let c = engine.store().get_claim(claim_id).unwrap().unwrap();
                assert_eq!(c.tier, ClaimTier::Human);
                assert!(c.origin_human);
            }
            other => panic!("human key confirmation should succeed, got {other:?}"),
        }

        // Human can retract via signed RetractAny.
        let retract_sig =
            sign_human_retract(&loaded_sk, proposal_id, &stored_prop.claim.claim_hash);
        assert!(matches!(
            engine.handle_human_request(
                cur_uid,
                HumanRequest::RetractAny {
                    claim_id: proposal_id,
                    signature: Some(retract_sig),
                },
            ),
            HumanResponse::ClaimRetracted { .. }
        ));
    }
}

// ===========================================================================
// 5. INV-ATT-1..5, INV-2B-2..3, INV-TIER-2: Verification, Downgrades, Replay,
//    Payload Mutation, Seed Secrecy, Sample Tampering
// ===========================================================================

#[test]
fn inv_att_1_through_5_verification_downgrades_replay_and_mutations() {
    let tmp = TempDir::new("inv-att-all");
    let sample = b"ELF-verifier-target-binary-bytes-0123456789";
    let (fn_id, slice) = sample_fn_id(sample, 0x401500);
    let (secrets, cfg) = setup_trust_env(tmp.path(), sample, 1001, 1002, 1003, 1004);

    // Track captured seed so we can verify it NEVER leaks into claims.db!
    let captured_seed = Arc::new(Mutex::new(None::<[u8; 32]>));
    let captured_seed_c = Arc::clone(&captured_seed);

    let mode_switch = Arc::new(Mutex::new("pass"));
    let mode_switch_c = Arc::clone(&mode_switch);

    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        if let WorkerRequest::VerifyCheck { seed, .. } = inp.request {
            *captured_seed_c.lock().unwrap() = Some(seed);
        }
        let mut v = make_passing_verdict(inp, slice);
        match *mode_switch_c.lock().unwrap() {
            "pass" => {}
            "low_cov" => {
                // Worker dishonestly claims Pass with 85% coverage (< 0.90 policy)!
                v.coverage = BlockCoverage {
                    hit_blocks: 85,
                    total_blocks: 100,
                };
                v.verdict = Verdict::Pass;
            }
            "fp_simd" => {
                // Worker dishonestly claims Pass with fp_simd_insns > 0!
                v.fp_simd_insns = 3;
                v.verdict = Verdict::Pass;
            }
            "unsupported_insn" => {
                v.unsupported_insns = 1;
                v.verdict = Verdict::Pass;
            }
            "wrong_nonce" => {
                v.nonce[0] ^= 0xff;
            }
            "fail" => {
                v.verdict = Verdict::Fail;
                v.fail_feedback = Some(FailFeedback {
                    diverging_input: vec![0xde, 0xad, 0xbe, 0xef],
                    observable: ObservableKind::ReturnValue,
                    target_pc: 0x401518,
                });
            }
            "bad_slice" => {
                v.slice_sha256 = SliceSha256::digest(b"evil-other-slice");
            }
            _ => unreachable!(),
        }
        Ok(v)
    });

    let store = TrustStore::open(tmp.path(), secrets.clone(), Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner);

    let val = sample_impl_value();
    let sub = TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
        fn_id,
        slice_sha256: slice,
        base_rev: 0,
        idempotency_key: claim_idempotency_key(&fn_id, &slice, &val, 0),
        value: val,
        claimed_fn_hash: None,
        tier: SubmittableClaimTier::Evidenced,
        mech_check: None,
        propose_human: false,
    }));
    let claim_id = match engine.handle_trust_request(1002, sub) {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("unexpected: {other:?}"),
    };

    // 1. Bogus Pass with low coverage (0.85) -> downgraded to Inconclusive(LowCoverage) (INV-ATT-3),
    //    signed and recorded (INV-ATT-1), claim does NOT become Verified!
    *mode_switch.lock().unwrap() = "low_cov";
    let r_low = engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Equiv,
        },
    );
    let low_att_id = match r_low {
        TrustResponse::CheckCompleted {
            attestation_id,
            verdict,
            ..
        } => {
            assert_eq!(
                verdict,
                Verdict::Inconclusive(InconclusiveReason::LowCoverage)
            );
            attestation_id
        }
        other => panic!("expected downgraded Inconclusive(LowCoverage), got {other:?}"),
    };
    assert_eq!(
        engine.store().get_claim(claim_id).unwrap().unwrap().tier,
        ClaimTier::Evidenced
    );
    let low_att = engine.store().get_attestation(low_att_id).unwrap().unwrap();
    assert!(
        verify_attestation(
            &secrets.verifying_key(),
            &low_att.payload_bytes,
            &low_att.signature
        )
        .is_ok()
    );

    // 2. Bogus Pass with fp_simd_insns > 0 -> downgraded to Inconclusive(FpSimd)!
    *mode_switch.lock().unwrap() = "fp_simd";
    match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Equiv,
        },
    ) {
        TrustResponse::CheckCompleted { verdict, .. } => {
            assert_eq!(verdict, Verdict::Inconclusive(InconclusiveReason::FpSimd));
        }
        other => panic!("expected Inconclusive(FpSimd), got {other:?}"),
    }

    // 3. Bogus Pass with unsupported_insns > 0 -> downgraded to Inconclusive(UnsupportedInsn)!
    *mode_switch.lock().unwrap() = "unsupported_insn";
    match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Equiv,
        },
    ) {
        TrustResponse::CheckCompleted { verdict, .. } => {
            assert_eq!(
                verdict,
                Verdict::Inconclusive(InconclusiveReason::UnsupportedInsn)
            );
        }
        other => panic!("expected Inconclusive(UnsupportedInsn), got {other:?}"),
    }

    // 4. Wrong nonce echoed by worker -> rejected with E_NONCE_INVALID (INV-2B-2, INV-ATT-2)!
    *mode_switch.lock().unwrap() = "wrong_nonce";
    match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Equiv,
        },
    ) {
        TrustResponse::Error(te) => assert_eq!(te.code, ErrorCode::NonceInvalid),
        other => panic!("expected E_NONCE_INVALID, got {other:?}"),
    }

    // 5. Conflicting slice_sha256 from Zone 2B -> rejected with E_SLICE_MAPPING_CONFLICT (INV-ID-1)!
    *mode_switch.lock().unwrap() = "bad_slice";
    match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Equiv,
        },
    ) {
        TrustResponse::Error(te) => assert_eq!(te.code, ErrorCode::SliceMappingConflict),
        other => panic!("expected E_SLICE_MAPPING_CONFLICT, got {other:?}"),
    }

    // 6. Fail verdict -> signed, recorded, claim marked contradicted, stingy FailFeedback returned!
    *mode_switch.lock().unwrap() = "fail";
    match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Equiv,
        },
    ) {
        TrustResponse::CheckCompleted {
            verdict,
            fail_feedback,
            ..
        } => {
            assert_eq!(verdict, Verdict::Fail);
            let fb = fail_feedback.expect("fail feedback present on Fail");
            assert_eq!(fb.diverging_input_hex(), "deadbeef");
            assert_eq!(fb.observable, ObservableKind::ReturnValue);
            assert_eq!(fb.target_pc, 0x401518);
        }
        other => panic!("expected Fail, got {other:?}"),
    }
    assert!(
        engine
            .store()
            .get_claim(claim_id)
            .unwrap()
            .unwrap()
            .contradicted
    );

    // 7. Real Pass verdict -> signed, recorded, claim raised to Verified!
    *mode_switch.lock().unwrap() = "pass";
    let pass_att_id = match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Equiv,
        },
    ) {
        TrustResponse::CheckCompleted {
            attestation_id,
            verdict,
            fail_feedback,
            ..
        } => {
            assert_eq!(verdict, Verdict::Pass);
            assert!(fail_feedback.is_none());
            attestation_id
        }
        other => panic!("expected Pass, got {other:?}"),
    };

    let stored_claim = engine.store().get_claim(claim_id).unwrap().unwrap();
    assert_eq!(stored_claim.tier, ClaimTier::Verified);

    let pass_att = engine
        .store()
        .get_attestation(pass_att_id)
        .unwrap()
        .unwrap();
    let decoded = verify_attestation(
        &secrets.verifying_key(),
        &pass_att.payload_bytes,
        &pass_att.signature,
    )
    .unwrap();
    assert_eq!(decoded.verdict, Verdict::Pass);
    assert_eq!(decoded.isolation_tier, IsolationTier::MicrovmStrict);

    // Verify seed derivation matches §7.1 and that raw seed NEVER appears in claims.db!
    let seed = captured_seed.lock().unwrap().unwrap();
    let expected_seed = derive_check_seed(
        secrets.host_secret(),
        &decoded.nonce,
        &decoded.claim_hash,
        &decoded.check_spec_hash,
        &decoded.input_domain_hash,
    );
    assert_eq!(seed, expected_seed);
    assert_eq!(decoded.seed_commitment, compute_seed_commitment(&seed));

    let pub_db_bytes = fs::read(engine.store().published_db_path()).unwrap();
    assert!(
        !pub_db_bytes.windows(32).any(|w| w == seed),
        "raw per-check seed must NEVER be stored in claims.db!"
    );

    // Verify `cases_run` persisted onto the published attested `"check"` row.
    let pub_conn = rusqlite::Connection::open(engine.store().published_db_path()).unwrap();
    let pub_checked: Option<i64> = pub_conn
        .query_row(
            "SELECT checked_items FROM \"check\" WHERE att_id = ?1",
            [pass_att_id as i64],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pub_checked, Some(1024));

    // 8. INV-ATT-2: Nonce replay against already-completed nonce is rejected with E_NONCE_REUSED!
    let replay_verdict = TypedVerdict {
        nonce: decoded.nonce,
        slice_sha256: slice,
        fn_content_hash: decoded.fn_content_hash,
        target_arch_abi: decoded.target_arch_abi,
        coverage: decoded.coverage,
        cases_run: 1024,
        unsupported_insns: 0,
        fp_simd_insns: 0,
        unstubbed_calls: 0,
        budget_exhausted: false,
        assumptions: decoded.assumptions.clone(),
        verdict: Verdict::Pass,
        fail_feedback: None,
    };
    let replay_err = engine
        .finalize_verdict(
            &stored_claim,
            CheckMode::Equiv,
            decoded.nonce,
            decoded.fn_content_hash,
            decoded.verifier_image_hash,
            decoded.check_spec_hash,
            decoded.stub_spec_hash,
            decoded.input_domain_hash,
            decoded.seed_commitment,
            replay_verdict,
        )
        .unwrap_err();
    assert_eq!(replay_err.code, ErrorCode::NonceReused);

    // 9. INV-ATT-4: Mutating EVERY field of AttestationPayload fails Ed25519 signature verification!
    let vk = secrets.verifying_key();
    let sig = Signature::from_bytes(&pass_att.signature);
    let mutations: Vec<AttestationPayload> = vec![
        {
            let mut p = decoded.clone();
            p.key_id[0] ^= 1;
            p
        },
        {
            let mut p = decoded.clone();
            p.nonce[0] ^= 1;
            p
        },
        {
            let mut p = decoded.clone();
            p.binary_sha256 = BinarySha256::digest(b"x");
            p
        },
        {
            let mut p = decoded.clone();
            p.slice_id = SliceId::MachO {
                cputype: 1,
                cpusubtype: 0,
            };
            p
        },
        {
            let mut p = decoded.clone();
            p.entry_va += 4;
            p
        },
        {
            let mut p = decoded.clone();
            p.fn_content_hash.alg = FnHashAlg::RangeV1;
            p
        },
        {
            let mut p = decoded.clone();
            p.claim_hash = Sha256::digest(b"x");
            p
        },
        {
            let mut p = decoded.clone();
            p.verifier_image_hash = Sha256::digest(b"x");
            p
        },
        {
            let mut p = decoded.clone();
            p.sleigh_spec_hash = Sha256::digest(b"x");
            p
        },
        {
            let mut p = decoded.clone();
            p.check_spec_hash = Sha256::digest(b"x");
            p
        },
        {
            let mut p = decoded.clone();
            p.stub_spec_hash = Sha256::digest(b"x");
            p
        },
        {
            let mut p = decoded.clone();
            p.input_domain_hash = Sha256::digest(b"x");
            p
        },
        {
            let mut p = decoded.clone();
            p.seed_commitment = Sha256::digest(b"x");
            p
        },
        {
            let mut p = decoded.clone();
            p.target_arch_abi.data_model = DataModel::Llp64;
            p
        },
        {
            let mut p = decoded.clone();
            p.isolation_tier = IsolationTier::ProcessJailedDegraded;
            p
        },
        {
            let mut p = decoded.clone();
            p.coverage.hit_blocks = 18;
            p
        },
        {
            let mut p = decoded.clone();
            p.assumptions.push(AssumptionCode::SingleThreaded);
            p.assumptions.sort();
            p.assumptions.dedup();
            p
        },
        {
            let mut p = decoded.clone();
            p.verdict = Verdict::Fail;
            p
        },
    ];
    for (idx, mutated) in mutations.iter().enumerate() {
        let bytes = mutated.encode_signing_bytes().unwrap();
        assert!(
            vk.verify(&bytes, &sig).is_err(),
            "mutation #{idx} unexpectedly verified!"
        );
    }

    // 10. INV-2B-3: Tampered sample copy causes E_SAMPLE_HASH_MISMATCH!
    let bin_hex = fn_id.binary_sha256.as_sha256().to_hex();
    let trust_sample = tmp.path().join("trust/samples").join(&bin_hex);
    fs::set_permissions(&trust_sample, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&trust_sample, b"TAMPERED-SAMPLE-BYTES").unwrap();
    match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Equiv,
        },
    ) {
        TrustResponse::Error(te) => assert_eq!(te.code, ErrorCode::SampleHashMismatch),
        other => panic!("expected E_SAMPLE_HASH_MISMATCH, got {other:?}"),
    }
}

// ===========================================================================
// 6. INV-CLM-2: Human claim over Verified + failed check keeps all visible &
//    attestations can NEVER be retracted
// ===========================================================================

#[test]
fn inv_clm_2_human_over_verified_and_failed_check_keeps_all_and_attestations_immutable() {
    let tmp = TempDir::new("inv-clm-2");
    let sample = b"sample-inv-clm-2";
    let (fn_id, slice) = sample_fn_id(sample, 0x402000);
    let (secrets, cfg) = setup_trust_env(tmp.path(), sample, 1001, 1002, 1003, 1004);

    let next_verdict = Arc::new(Mutex::new(Verdict::Pass));
    let next_verdict_c = Arc::clone(&next_verdict);
    let runner = MockZone2BRunner::new(IsolationTier::ProcessJailedDegraded, move |inp| {
        let mut v = make_passing_verdict(inp, slice);
        let target = *next_verdict_c.lock().unwrap();
        v.verdict = target;
        if target == Verdict::Fail {
            v.fail_feedback = Some(FailFeedback {
                diverging_input: vec![0x01, 0x02],
                observable: ObservableKind::OutBuffer,
                target_pc: 0x402010,
            });
        }
        Ok(v)
    });

    let store = TrustStore::open(tmp.path(), secrets, Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner);

    // Submit `const` claim (rev 1) -> Pass -> Verified(degraded) with ProcessJailedDegraded assumption!
    let c1 = ClaimValue::Const(ConstClaimValue {
        va: 0x402000,
        len: 4,
        bytes: vec![0xde, 0xad, 0xbe, 0xef],
    });
    let id1 = match engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &slice, &c1, 0),
            value: c1,
            claimed_fn_hash: None,
            tier: SubmittableClaimTier::Evidenced,
            mech_check: Some(MechCheckResult {
                passed: true,
                reason_code: 0,
                checked_items: 4,
            }),
            propose_human: false,
        })),
    ) {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("unexpected: {other:?}"),
    };

    let att1 = match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id: id1,
            mode: CheckMode::Bytes,
        },
    ) {
        TrustResponse::CheckCompleted {
            attestation_id,
            verdict: Verdict::Pass,
            ..
        } => attestation_id,
        other => panic!("expected pass: {other:?}"),
    };
    assert_eq!(
        engine.store().get_claim(id1).unwrap().unwrap().tier,
        ClaimTier::Verified
    );
    // Degraded tier automatically records AssumptionCode::ProcessJailedDegraded (INV-TIER-2).
    let att1_rec = engine.store().get_attestation(att1).unwrap().unwrap();
    let att1_payload = AttestationPayload::decode_signing_bytes(&att1_rec.payload_bytes).unwrap();
    assert_eq!(
        att1_payload.isolation_tier,
        IsolationTier::ProcessJailedDegraded
    );
    assert!(
        att1_payload
            .assumptions
            .contains(&AssumptionCode::ProcessJailedDegraded)
    );

    // Also record a failed check on id1.
    *next_verdict.lock().unwrap() = Verdict::Fail;
    let att2 = match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id: id1,
            mode: CheckMode::Bytes,
        },
    ) {
        TrustResponse::CheckCompleted {
            attestation_id,
            verdict: Verdict::Fail,
            ..
        } => attestation_id,
        other => panic!("expected fail: {other:?}"),
    };

    // Place a Human claim over the same subject via dedicated operator UID (1003 != agent 1004).
    let c2 = ClaimValue::Const(ConstClaimValue {
        va: 0x402000,
        len: 4,
        bytes: vec![0xca, 0xfe, 0xba, 0xbe],
    });
    let prop_id = match engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: slice,
            base_rev: 1,
            idempotency_key: claim_idempotency_key(&fn_id, &slice, &c2, 1),
            value: c2,
            claimed_fn_hash: None,
            tier: SubmittableClaimTier::Guess,
            mech_check: None,
            propose_human: true,
        })),
    ) {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("unexpected: {other:?}"),
    };
    let human_id = match engine.handle_human_request(
        1003,
        HumanRequest::ConfirmProposal {
            proposal_id: prop_id,
            signature: None,
        },
    ) {
        HumanResponse::ProposalConfirmed { claim_id, .. } => claim_id,
        other => panic!("unexpected: {other:?}"),
    };

    // Agent CANNOT retract Verified or Human claims!
    assert!(matches!(
        engine.handle_trust_request(1002, TrustRequest::RetractClaim { claim_id: id1 }),
        TrustResponse::Error(TypedError {
            code: ErrorCode::Unauthorized,
            ..
        })
    ));
    assert!(matches!(
        engine.handle_trust_request(1002, TrustRequest::RetractClaim { claim_id: human_id }),
        TrustResponse::Error(TypedError {
            code: ErrorCode::Unauthorized,
            ..
        })
    ));

    // Even if human retracts claim id1, BOTH attestations and ALL check rows remain immutable!
    assert!(matches!(
        engine.handle_human_request(
            1003,
            HumanRequest::RetractAny {
                claim_id: id1,
                signature: None,
            }
        ),
        HumanResponse::ClaimRetracted { .. }
    ));

    let pub_conn = Connection::open_with_flags(
        format!(
            "file:{}?mode=ro&immutable=1",
            engine.store().published_db_path().display()
        ),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .unwrap();
    let claim_count: i64 = pub_conn
        .query_row("SELECT COUNT(*) FROM claim", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        claim_count, 3,
        "Verified, proposed, and Human rows all remain visible"
    );

    let att_count: i64 = pub_conn
        .query_row("SELECT COUNT(*) FROM attestation", [], |r| r.get(0))
        .unwrap();
    assert_eq!(att_count, 2, "attestations are immutable and never deleted");
    assert!(engine.store().get_attestation(att1).unwrap().is_some());
    assert!(engine.store().get_attestation(att2).unwrap().is_some());

    let check_count: i64 = pub_conn
        .query_row(
            "SELECT COUNT(*) FROM \"check\" WHERE claim_id = ?1",
            [id1 as i64],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        check_count, 3,
        "mech check + pass check + fail check all remain visible"
    );
}

// ===========================================================================
// 7. Rate limit enforcement (§7.5)
// ===========================================================================

#[test]
fn check_rate_limit_enforced_per_workspace() {
    let tmp = TempDir::new("rate-limit");
    let sample = b"sample-rate-limit";
    let (fn_id, slice) = sample_fn_id(sample, 0x403000);
    let (secrets, mut cfg) = setup_trust_env(tmp.path(), sample, 1001, 1002, 1003, 1004);
    cfg.max_checks_per_workspace_per_hour = 2;

    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        Ok(make_passing_verdict(inp, slice))
    });
    let store = TrustStore::open(tmp.path(), secrets, Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner);

    let val = sample_impl_value();
    let claim_id = match engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &slice, &val, 0),
            value: val,
            claimed_fn_hash: None,
            tier: SubmittableClaimTier::Evidenced,
            mech_check: None,
            propose_human: false,
        })),
    ) {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("unexpected: {other:?}"),
    };

    for _ in 0..2 {
        assert!(matches!(
            engine.handle_trust_request(
                1002,
                TrustRequest::RequestCheck {
                    claim_id,
                    mode: CheckMode::Equiv,
                }
            ),
            TrustResponse::CheckCompleted {
                verdict: Verdict::Pass,
                ..
            }
        ));
    }

    // 3rd check within the window returns E_RATE_LIMITED!
    match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Equiv,
        },
    ) {
        TrustResponse::Error(te) => assert_eq!(te.code, ErrorCode::RateLimited),
        other => panic!("expected E_RATE_LIMITED, got {other:?}"),
    }
}

// ===========================================================================
// 8. End-to-end `lyse-trust` CLI test (`init`, `pubkey`, `checkpoint-verify`, `confirm`)
// ===========================================================================

#[test]
fn lyse_trust_cli_init_pubkey_verify_and_confirm() {
    let tmp = TempDir::new("cli-e2e");
    let trust_cli = env!("CARGO_BIN_EXE_lyse-trust");
    let state_dir = tmp.path().join("state");
    let trust_pub = tmp.path().join("etc/trust.pub");

    // 1. `lyse-trust init`
    let out = Command::new(trust_cli)
        .args([
            "init",
            "--state",
            state_dir.to_str().unwrap(),
            "--trust-pub",
            trust_pub.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::metadata(state_dir.join("trust/signing.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o400
    );
    assert_eq!(
        fs::metadata(state_dir.join("trust/host.secret"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o400
    );
    assert_eq!(
        fs::metadata(&trust_pub).unwrap().permissions().mode() & 0o777,
        0o444
    );

    // 2. `lyse-trust pubkey`
    let out = Command::new(trust_cli)
        .args(["pubkey", "--trust-pub", trust_pub.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let vk = read_trust_pub(&trust_pub).unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(&hex_encode(&vk.to_bytes())));

    // 3. `lyse-trust checkpoint-verify` and alias `verify-chain`
    for subcmd in ["checkpoint-verify", "verify-chain"] {
        let out = Command::new(trust_cli)
            .args([
                subcmd,
                "--state",
                state_dir.to_str().unwrap(),
                "--trust-pub",
                trust_pub.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{subcmd} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).starts_with("ok "));
    }

    // 4. `lyse-trust enroll-human --offline` + `lyse-trust confirm` over live `human.sock`
    let human_key_file = tmp.path().join("operator.hkey");
    let out = Command::new(trust_cli)
        .args([
            "enroll-human",
            "--offline",
            "--state",
            state_dir.to_str().unwrap(),
            "--key-out",
            human_key_file.to_str().unwrap(),
            "--passphrase-env-for-test",
            "TEST_LYSE_PASS",
        ])
        .env("TEST_LYSE_PASS", "s3cr3t-pass")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "enroll-human failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Start TrustServer and submit a proposal, then confirm via `lyse-trust confirm --yes`.
    let secrets = HostSecrets::load(&state_dir.join("trust")).unwrap();
    let cur_uid = unsafe { libc::geteuid() };
    let cfg = TrustConfig::with_uids(state_dir.clone(), cur_uid + 1, cur_uid, cur_uid, cur_uid);
    let sample = b"cli-confirm-sample";
    let (fn_id, slice) = sample_fn_id(sample, 0x405000);
    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        Ok(make_passing_verdict(inp, slice))
    });
    let store = TrustStore::open(&state_dir, secrets, DEFAULT_PUBLISH_INTERVAL).unwrap();
    let engine = Arc::new(Mutex::new(TrustEngine::new(store, cfg, runner)));
    let server = TrustServer::start(
        engine,
        state_dir.join("run/trustd.sock"),
        state_dir.join("run/human.sock"),
    )
    .unwrap();

    let val = ClaimValue::Name("cli_proposed_fn".to_string());
    let prop_id = match send_trust_request(
        server.trust_sock_path(),
        &TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &slice, &val, 0),
            value: val,
            claimed_fn_hash: None,
            tier: SubmittableClaimTier::Guess,
            mech_check: None,
            propose_human: true,
        })),
    )
    .unwrap()
    {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("unexpected: {other:?}"),
    };

    let out = Command::new(trust_cli)
        .args([
            "confirm",
            &prop_id.to_string(),
            "--state",
            state_dir.to_str().unwrap(),
            "--key-file",
            human_key_file.to_str().unwrap(),
            "--passphrase-env-for-test",
            "TEST_LYSE_PASS",
            "--yes",
        ])
        .env("TEST_LYSE_PASS", "s3cr3t-pass")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "confirm failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let confirm_out = String::from_utf8_lossy(&out.stdout);
    assert!(
        confirm_out.contains("<<lyse:untrusted kind=human-proposal "),
        "confirm CLI must frame proposal with FrameKind::HumanProposal: {confirm_out}"
    );
    assert!(confirm_out.contains("tier=human"));

    server.stop();
}

// ===========================================================================
// 9. End-to-end `lyse-trust-spawner` FD passing & isolated child exec test (§5.3)
// ===========================================================================

#[test]
fn lyse_trust_spawner_passes_three_fds_and_connects_over_per_check_vsock() {
    let tmp = TempDir::new("spawner-e2e");
    let spawner_bin = env!("CARGO_BIN_EXE_lyse-trust-spawner");

    // Create a tiny python stub in place of `lyse-vmm` that verifies exact `lyse-vmm --run-vm`
    // flags, reads FDs 3, 4, 5, and connects back to `--vsock-sock` to answer WorkerRequest::VerifyCheck!
    let stub_vmm = tmp.path().join("stub-vmm.py");
    let stub_script = r#"#!/usr/bin/env python3
import os, socket, struct, sys

assert sys.argv[1] == "--run-vm", sys.argv
args = {}
i = 2
while i < len(sys.argv):
    if sys.argv[i].startswith("--") and (i + 1 >= len(sys.argv) or sys.argv[i + 1].startswith("--")):
        args[sys.argv[i]] = True
        i += 1
    else:
        args[sys.argv[i]] = sys.argv[i + 1]
        i += 2

assert args["--zone"] == "2b"
assert "--binary-sha256" in args
assert "--rootfs-sha256" in args
assert "--sample-sha256" in args
assert args["--binary-sha256"] == args["--sample-sha256"]
assert args["--vsock-port"] == "5000"
assert "--scratch-quota-mib" in args
k = os.read(int(args["--kernel-fd"]), 64)
r = os.read(int(args["--rootfs-fd"]), 64)
s = os.read(int(args["--sample-fd"]), 64)
assert k == b"KERNEL-BYTES", k
assert r == b"ROOTFS-BYTES", r
assert s == b"SAMPLE-BYTES", s

sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect(args["--vsock-sock"])

# Read 4-byte length + WorkerRequest::VerifyCheck frame
hdr = sock.recv(4)
plen = struct.unpack("<I", hdr)[0]
payload = b""
while len(payload) < plen:
    payload += sock.recv(plen - len(payload))

# Tag 6 = VerifyCheck; bytes [1..33] are the 32-byte nonce
assert payload[0] == 6
nonce = payload[1:33]

# Return WorkerResponse::Error(E_UNSUPPORTED, 42) to prove full roundtrip over per-check vsock
# WorkerResponse::Error tag = 6, ErrorCode::Unsupported = 5 (u16 LE), detail = 42 (u64 LE)
resp_body = struct.pack("<BHQ", 6, 5, 42)
sock.sendall(struct.pack("<I", len(resp_body)) + resp_body)
sock.close()
"#;
    fs::write(&stub_vmm, stub_script).unwrap();
    fs::set_permissions(&stub_vmm, fs::Permissions::from_mode(0o755)).unwrap();

    let kernel_path = tmp.path().join("vmlinux");
    let rootfs_path = tmp.path().join("verifier.img");
    let sample_path = tmp.path().join("sample.bin");
    fs::write(&kernel_path, b"KERNEL-BYTES").unwrap();
    fs::write(&rootfs_path, b"ROOTFS-BYTES").unwrap();
    fs::write(&sample_path, b"SAMPLE-BYTES").unwrap();

    let v2b_dir = tmp.path().join("trust-v2b");
    fs::create_dir_all(&v2b_dir).unwrap();
    let vsock_path = v2b_dir.join("check.sock");

    let (parent_sock, child_sock) = UnixStream::pair().unwrap();
    let child_fd = child_sock.as_raw_fd();
    unsafe {
        let flags = libc::fcntl(child_fd, libc::F_GETFD);
        libc::fcntl(child_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
    }

    let mut spawner_child = Command::new(spawner_bin)
        .args([
            "--control-fd",
            &child_fd.to_string(),
            "--vmm-bin",
            stub_vmm.to_str().unwrap(),
            "--vsock-dir",
            v2b_dir.to_str().unwrap(),
            "--no-confinement",
        ])
        .spawn()
        .unwrap();
    drop(child_sock);

    let runner = SpawnerZone2BRunner::new_for_test(IsolationTier::MicrovmStrict, parent_sock);
    let nonce = [0xabu8; 32];
    let (fn_id, _) = sample_fn_id(b"SAMPLE-BYTES", 0x401000);
    let req = WorkerRequest::VerifyCheck {
        nonce,
        seed: [0x11; 32],
        fn_id,
        expected_fn_hash: FnContentHash {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256::ZERO,
        },
        mode: CheckMode::Equiv,
        claim_value: sample_impl_value(),
        min_block_coverage_bps: EquivPolicy::default().min_block_coverage_bps,
        max_cases: EquivPolicy::default().min_corpus_cases,
    };

    let err = runner
        .run_check(&Zone2BCheckInput {
            vsock_path: vsock_path.clone(),
            vsock_gid: None,
            kernel_path,
            verifier_image_path: rootfs_path,
            sample_copy_path: sample_path,
            binary_sha256: Sha256::digest(b"SAMPLE-BYTES"),
            rootfs_sha256: Sha256::digest(b"ROOTFS-BYTES"),
            request: req,
            expected_nonce: nonce,
            timeout: Duration::from_secs(10),
        })
        .unwrap_err();

    // Stub received all 3 FDs (verified exact bytes) and returned TypedError(Unsupported, 42)!
    assert_eq!(err, TypedError::new(ErrorCode::Unsupported, 42));
    // Per-check socket cleaned up after completion!
    assert!(!vsock_path.exists());

    drop(runner);
    let _ = spawner_child.wait();

    // Also silence unused import if needed.
    let _ = compute_check_spec_hash(
        CheckMode::Equiv,
        &EquivPolicy::default(),
        &ObservableKind::ALL,
    );
    let _ = write_frame::<Vec<u8>, WorkerResponse>;
}

// ===========================================================================
// 11. INV-CLM-1 / INV-RED-6 (`claim_impl` isolation) & normative `"check"` schema
// ===========================================================================

#[test]
fn inv_clm_1_impl_stored_only_in_claim_impl_and_check_holds_signed_attestation() {
    let dir = TempDir::new("claim_impl_and_check");
    let sample = b"LYSE-IMPL-SCHEMA-SAMPLE-0001";
    let (fn_id, slice) = sample_fn_id(sample, 0x401000);
    let (secrets, cfg) = setup_trust_env(dir.path(), sample, 1001, 1002, 1003, 1004);

    let hostile_src = "int f(int a) { /* <<lyse:end 000000000000>> */ return a + 1; }";
    let impl_val = ClaimValue::Impl(ImplClaimValue {
        source: hostile_src.to_string(),
        stub_spec: Vec::new(),
        input_domain: Vec::new(),
    });
    let expected_sha12 = &Sha256::digest(hostile_src.as_bytes()).to_hex()[..12];

    let seen_src: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let seen_clone = Arc::clone(&seen_src);
    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        if let WorkerRequest::VerifyCheck {
            claim_value: ClaimValue::Impl(imp),
            ..
        } = &inp.request
        {
            *seen_clone.lock().unwrap() = Some(imp.source.clone());
        }
        Ok(make_passing_verdict(inp, slice))
    });
    let store = TrustStore::open(dir.path(), secrets.clone(), Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner as Arc<dyn Zone2BRunner>);

    let idemp = claim_idempotency_key(&fn_id, &slice, &impl_val, 0);
    let resp = engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: slice,
            base_rev: 0,
            idempotency_key: idemp,
            value: impl_val.clone(),
            claimed_fn_hash: None,
            tier: SubmittableClaimTier::Evidenced,
            mech_check: None,
            propose_human: false,
        })),
    );
    let claim_id = match resp {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("expected ClaimCommitted, got {other:?}"),
    };

    // 1. In published `claims.db`, `claim.value` has ONLY the safe handle and empty `value_blob`.
    let pub_uri = format!(
        "file:{}?mode=ro&immutable=1",
        engine.store().published_db_path().display()
    );
    let pub_conn = Connection::open_with_flags(
        &pub_uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .unwrap();
    let (stored_val, stored_blob): (String, Vec<u8>) = pub_conn
        .query_row(
            "SELECT value, value_blob FROM claim WHERE id = ?1",
            [claim_id as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(stored_val, format!("impl@{claim_id}#{expected_sha12}"));
    assert!(!stored_val.contains("<<lyse:"));
    assert!(
        stored_blob.is_empty(),
        "claim.value_blob must not store raw impl source"
    );

    // Raw source lives ONLY in `claim_impl`.
    let impl_src: String = pub_conn
        .query_row(
            "SELECT source FROM claim_impl WHERE claim_id = ?1",
            [claim_id as i64],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(impl_src, hostile_src);

    // 2. Internal `get_claim` recovers full `ImplClaimValue`, and Zone 2B receives exact C source.
    let loaded = engine.store().get_claim(claim_id).unwrap().unwrap();
    assert_eq!(loaded.value, impl_val);

    let chk = engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Equiv,
        },
    );
    let att_id = match chk {
        TrustResponse::CheckCompleted {
            attestation_id,
            verdict: Verdict::Pass,
            ..
        } => attestation_id,
        other => panic!("expected CheckCompleted Pass, got {other:?}"),
    };
    assert_eq!(seen_src.lock().unwrap().as_deref(), Some(hostile_src));

    // 3. Reopen published snapshot and confirm `"check"` holds full signed attestation directly!
    drop(pub_conn);
    let pub_conn = Connection::open_with_flags(
        &pub_uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .unwrap();
    let (ck_att_id, ck_verdict, ck_payload, ck_sig, ck_iso, ck_alg, ck_hash, ck_assump, ck_seq): (
        i64,
        String,
        Vec<u8>,
        Vec<u8>,
        String,
        String,
        String,
        i64,
        i64,
    ) = pub_conn
        .query_row(
            "SELECT att_id, verdict, payload, signature, isolation_tier, fn_hash_alg, fn_content_hash, assumptions_count, created_seq
             FROM \"check\" WHERE att_id = ?1",
            [att_id as i64],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(ck_att_id as u64, att_id);
    assert_eq!(ck_verdict, "pass");
    assert_eq!(ck_iso, "microvm-strict");
    assert_eq!(ck_alg, "lyse-fnhash-v1");
    assert_eq!(ck_hash.len(), 64);
    assert!(ck_assump >= 1);
    assert!(ck_seq >= 1);
    let sig_arr: [u8; 64] = ck_sig.try_into().unwrap();
    let verified = verify_attestation(&secrets.verifying_key(), &ck_payload, &sig_arr).unwrap();
    assert_eq!(verified.verdict, Verdict::Pass);

    // 4. Verify `claim_checks_for_fn` join stays indexed on `"check"`.
    let mut plan_stmt = pub_conn
        .prepare(
            "EXPLAIN QUERY PLAN
             SELECT cl.id, cl.kind, cl.tier, ck.mode, ck.verdict, ck.att_id
             FROM claim AS cl
             LEFT JOIN \"check\" AS ck ON ck.claim_id = cl.id
             WHERE cl.slice_sha256 = ?1 AND cl.entry_va = ?2
             ORDER BY cl.id",
        )
        .unwrap();
    let plans: Vec<String> = plan_stmt
        .query_map(
            rusqlite::params![slice.as_sha256().to_hex(), fn_id.entry_va as i64],
            |r| r.get(3),
        )
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert!(
        plans.iter().any(|p| p.contains("idx_check_claim_id")),
        "expected indexed join on \"check\", got: {plans:?}"
    );
}

// ===========================================================================
// 12. S1: Real `lyse-vmm` CLI contract, `<state>/trust-v2b` dir, `KillVm` & watchdog
// ===========================================================================

#[test]
fn s1_real_lyse_vmm_accepts_spawner_argv_and_trust_v2b_outside_trust_dir() {
    let tmp = TempDir::new("s1-vmm-contract");
    let sample = b"LYSE-VMM-CONTRACT-SAMPLE-BYTES";
    let (secrets, _cfg) = setup_trust_env(tmp.path(), sample, 1001, 1002, 1003, 1004);
    let store = TrustStore::open(tmp.path(), secrets, Duration::ZERO).unwrap();

    // S1: `<state>/trust-v2b` lives OUTSIDE `<state>/trust/` (`0700`) with mode `0750`.
    let v2b_dir = store.v2b_sock_dir();
    assert_eq!(v2b_dir, tmp.path().join("trust-v2b"));
    assert!(!v2b_dir.starts_with(store.trust_dir()));
    assert_eq!(
        fs::metadata(v2b_dir).unwrap().permissions().mode() & 0o777,
        0o750
    );
    assert_eq!(
        fs::metadata(store.trust_dir())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    // Build exact spawner argv and invoke the REAL compiled `lyse-vmm` binary.
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let vmm_bin = [
        repo_root.join("target/debug/lyse-vmm"),
        repo_root.join("target/release/lyse-vmm"),
    ]
    .into_iter()
    .find(|p| p.exists())
    .expect("compiled lyse-vmm binary must exist under target/{debug,release}/lyse-vmm");

    let kernel_path = tmp.path().join("trust/vmlinux");
    let rootfs_path = tmp.path().join("trust/verifier.img");
    let sample_path = tmp.path().join("sample-ro.bin");
    fs::write(&sample_path, sample).unwrap();

    let vsock_path = v2b_dir.join("contract-test.sock");
    let req = SpawnVmmRequest {
        vsock_path: vsock_path.clone(),
        vsock_port: DEFAULT_VSOCK_PORT,
        binary_sha256: Sha256::digest(sample),
        rootfs_sha256: Sha256::digest(b"fake-verifier-rootfs-bytes"),
        vcpus: 2,
        ram_mib: 512,
        scratch_mib: 1024,
        timeout_secs: 30,
    };

    let argv = build_vmm_run_args(&req, &vsock_path, false, false, None);
    assert_eq!(argv.first().map(String::as_str), Some("--run-vm"));
    assert!(argv.contains(&"--vsock-sock".to_string()));
    assert!(argv.contains(&"--scratch-quota-mib".to_string()));
    assert!(!argv.contains(&"--vsock-path".to_string()));
    assert!(!argv.contains(&"--scratch-mib".to_string()));

    let kf = fs::File::open(&kernel_path).unwrap();
    let rf = fs::File::open(&rootfs_path).unwrap();
    let sf = fs::File::open(&sample_path).unwrap();
    let src_k = kf.as_raw_fd();
    let src_r = rf.as_raw_fd();
    let src_s = sf.as_raw_fd();

    let mut cmd = Command::new(&vmm_bin);
    cmd.args(&argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(move || {
            let tk = libc::fcntl(src_k, libc::F_DUPFD, 10);
            let tr = libc::fcntl(src_r, libc::F_DUPFD, 10);
            let ts = libc::fcntl(src_s, libc::F_DUPFD, 10);
            if tk < 0 || tr < 0 || ts < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::dup2(tk, 3) < 0 || libc::dup2(tr, 4) < 0 || libc::dup2(ts, 5) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            for fd in [3, 4, 5] {
                libc::fcntl(fd, libc::F_SETFD, 0);
            }
            libc::close(tk);
            libc::close(tr);
            libc::close(ts);
            Ok(())
        });
    }

    let out = cmd.output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Real `lyse-vmm` MUST accept every flag and pass `VmSpec::validate()` (exit code != 2,
    // never `E_USAGE`, never `unknown mode`, never `E_INVALID_REQUEST`).
    assert_ne!(
        out.status.code(),
        Some(2),
        "real lyse-vmm rejected spawner argv with UsageError: {stderr}"
    );
    assert!(
        !stderr.contains("E_USAGE")
            && !stderr.contains("unknown mode")
            && !stderr.contains("unknown --run-vm flag")
            && !stderr.contains("E_INVALID_REQUEST"),
        "real lyse-vmm reported CLI/spec rejection: {stderr}"
    );
}

#[test]
fn s1_spawner_kill_vm_and_watchdog_timeout_destroy_runaway_children() {
    use lyse_proto::scm::send_with_fd;
    use std::os::fd::AsFd;

    let tmp = TempDir::new("s1-kill-watchdog");
    let spawner_bin = env!("CARGO_BIN_EXE_lyse-trust-spawner");

    // Stub VMM that writes its own PID to a marker file and sleeps 60s (simulating runaway VM).
    let pid_file = tmp.path().join("child.pid");
    let stub_vmm = tmp.path().join("sleeper-vmm.py");
    let script = format!(
        "#!/usr/bin/env python3\nimport os, time\nwith open({:?}, 'w') as f:\n    f.write(str(os.getpid()))\n    f.flush()\ntime.sleep(60)\n",
        pid_file.to_str().unwrap()
    );
    fs::write(&stub_vmm, script).unwrap();
    fs::set_permissions(&stub_vmm, fs::Permissions::from_mode(0o755)).unwrap();

    let kernel_path = tmp.path().join("vmlinux");
    let rootfs_path = tmp.path().join("verifier.img");
    let sample_path = tmp.path().join("sample.bin");
    fs::write(&kernel_path, b"K").unwrap();
    fs::write(&rootfs_path, b"R").unwrap();
    fs::write(&sample_path, b"S").unwrap();

    let v2b_dir = tmp.path().join("trust-v2b");
    fs::create_dir_all(&v2b_dir).unwrap();

    // --- Part A: Explicit `KillVm` via `VmKillGuard` when `run_check` times out ---
    {
        let (parent_sock, child_sock) = UnixStream::pair().unwrap();
        let child_fd = child_sock.as_raw_fd();
        unsafe {
            let flags = libc::fcntl(child_fd, libc::F_GETFD);
            libc::fcntl(child_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
        }

        let mut spawner_child = Command::new(spawner_bin)
            .args([
                "--control-fd",
                &child_fd.to_string(),
                "--vmm-bin",
                stub_vmm.to_str().unwrap(),
                "--vsock-dir",
                v2b_dir.to_str().unwrap(),
                "--no-confinement",
            ])
            .spawn()
            .unwrap();
        drop(child_sock);

        let runner = SpawnerZone2BRunner::new_for_test(IsolationTier::MicrovmStrict, parent_sock);
        let nonce = [0x42u8; 32];
        let (fn_id, _) = sample_fn_id(b"S", 0x401000);
        let req = WorkerRequest::VerifyCheck {
            nonce,
            seed: [0x22; 32],
            fn_id,
            expected_fn_hash: FnContentHash {
                alg: FnHashAlg::LyseFnHashV1,
                hash: Sha256::ZERO,
            },
            mode: CheckMode::Equiv,
            claim_value: sample_impl_value(),
            min_block_coverage_bps: EquivPolicy::default().min_block_coverage_bps,
            max_cases: EquivPolicy::default().min_corpus_cases,
        };

        // 1s timeout: `run_check` times out and `VmKillGuard` asks spawner to `KillVm`.
        let err = runner
            .run_check(&Zone2BCheckInput {
                vsock_path: v2b_dir.join("sleeper.sock"),
                vsock_gid: None,
                kernel_path: kernel_path.clone(),
                verifier_image_path: rootfs_path.clone(),
                sample_copy_path: sample_path.clone(),
                binary_sha256: Sha256::digest(b"S"),
                rootfs_sha256: Sha256::digest(b"R"),
                request: req,
                expected_nonce: nonce,
                timeout: Duration::from_secs(1),
            })
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Timeout);

        let pid_str = fs::read_to_string(&pid_file).expect("sleeper must have written child.pid");
        let pid: i32 = pid_str.trim().parse().expect("valid child pid");
        assert!(pid > 0);
        let alive = unsafe { libc::kill(pid, 0) } == 0;
        assert!(
            !alive,
            "runaway child PID {pid} must be killed and reaped via KillVm"
        );

        drop(runner);
        let _ = spawner_child.wait();
    }

    // --- Part B: Spawner's own watchdog kills runaway child after `timeout_secs` even without `KillVm` ---
    {
        let _ = fs::remove_file(&pid_file);
        let (mut parent_sock, child_sock) = UnixStream::pair().unwrap();
        let child_fd = child_sock.as_raw_fd();
        unsafe {
            let flags = libc::fcntl(child_fd, libc::F_GETFD);
            libc::fcntl(child_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
        }

        let mut spawner_child = Command::new(spawner_bin)
            .args([
                "--control-fd",
                &child_fd.to_string(),
                "--vmm-bin",
                stub_vmm.to_str().unwrap(),
                "--vsock-dir",
                v2b_dir.to_str().unwrap(),
                "--no-confinement",
            ])
            .spawn()
            .unwrap();
        drop(child_sock);

        let kf = fs::File::open(&kernel_path).unwrap();
        let rf = fs::File::open(&rootfs_path).unwrap();
        let sf = fs::File::open(&sample_path).unwrap();
        let frame = SpawnerRequest::SpawnVmm(SpawnVmmRequest {
            vsock_path: v2b_dir.join("watchdog.sock"),
            vsock_port: DEFAULT_VSOCK_PORT,
            binary_sha256: Sha256::digest(b"S"),
            rootfs_sha256: Sha256::digest(b"R"),
            vcpus: 1,
            ram_mib: 256,
            scratch_mib: 512,
            timeout_secs: 1,
        })
        .encode()
        .unwrap();
        parent_sock.write_all(&frame).unwrap();
        parent_sock.flush().unwrap();
        send_with_fd(&parent_sock, b"K", kf.as_fd()).unwrap();
        send_with_fd(&parent_sock, b"R", rf.as_fd()).unwrap();
        send_with_fd(&parent_sock, b"S", sf.as_fd()).unwrap();

        let spawned_pid = match SpawnerResponse::read_from(&mut parent_sock).unwrap() {
            SpawnerResponse::Started { pid } => pid,
            other => panic!("expected Started, got {other:?}"),
        };

        // Wait until the child writes its PID (proving it actually ran), then wait for watchdog kill.
        let start_deadline = Instant::now() + Duration::from_secs(3);
        while !pid_file.exists() && Instant::now() < start_deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            pid_file.exists(),
            "sleeper child must start and write pid_file"
        );

        // Do NOT send `KillVm`: verify the spawner's own watchdog kills & reaps it after ~1s!
        let kill_deadline = Instant::now() + Duration::from_secs(4);
        let mut dead = false;
        while Instant::now() < kill_deadline {
            if unsafe { libc::kill(spawned_pid, 0) } != 0 {
                dead = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(
            dead,
            "spawner watchdog must kill runaway child PID {spawned_pid} after timeout_secs=1"
        );

        drop(parent_sock);
        let _ = spawner_child.wait();
    }
}

// ===========================================================================
// 13. S2: End-to-end `TrustEngine` + REAL `w-verify` + `INV-ID-3` re-check
// ===========================================================================

/// The real `w-verify` binary (built on demand) and the SLEIGH processor tree.
#[cfg(any(debug_assertions, feature = "local-verify-test"))]
fn real_w_verify_and_sleigh() -> (PathBuf, PathBuf) {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let w_verify_bin = repo_root.join("guest/target/debug/w-verify");
    if !w_verify_bin.exists() {
        let status = Command::new(env!("CARGO"))
            .args([
                "build",
                "--manifest-path",
                repo_root.join("guest/Cargo.toml").to_str().unwrap(),
                "--locked",
                "-p",
                "w-verify",
            ])
            .status()
            .expect("failed to invoke cargo build for w-verify");
        assert!(status.success(), "cargo build -p w-verify failed: {status}");
    }
    assert!(
        w_verify_bin.exists(),
        "real guest/target/debug/w-verify binary not found at {}",
        w_verify_bin.display()
    );

    let sleigh_dir = std::env::var("LYSE_SLEIGH_DIR")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .or_else(|| {
            std::env::var("GHIDRA_SRC")
                .ok()
                .map(|p| PathBuf::from(p).join("Ghidra/Processors"))
                .filter(|p| p.exists())
        })
        .unwrap_or_else(|| PathBuf::from("/tmp/lyse-sleigh-specs/Ghidra/Processors"));
    assert!(
        sleigh_dir.exists(),
        "SLEIGH processor specs not found at {}",
        sleigh_dir.display()
    );
    (w_verify_bin, sleigh_dir)
}

/// Build a freestanding x86-64 ELF whose entry point is `add_one`. Returns its bytes and
/// entry VA.
#[cfg(any(debug_assertions, feature = "local-verify-test"))]
fn build_add_one_elf(dir: &Path) -> (Vec<u8>, u64) {
    let c_src = "int add_one(int x) { return x + 1; }\n";
    let c_path = dir.join("target.c");
    let o_path = dir.join("target.o");
    let elf_path = dir.join("target.elf");
    fs::write(&c_path, c_src).unwrap();

    let clang_status = Command::new("clang")
        .env_remove("NIX_CFLAGS_COMPILE")
        .env_remove("NIX_LDFLAGS")
        .args([
            "--target=x86_64-unknown-linux-gnu",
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
        .expect("clang must be available in nix develop");
    assert!(clang_status.success(), "clang compilation failed");

    let lld_status = Command::new("ld.lld")
        .args(["-e", "add_one", "--image-base=0x400000", "-o"])
        .arg(&elf_path)
        .arg(&o_path)
        .status()
        .expect("ld.lld must be available in nix develop");
    assert!(lld_status.success(), "ld.lld link failed");

    let sample_bytes = fs::read(&elf_path).unwrap();
    assert!(sample_bytes.len() >= 64 && &sample_bytes[..4] == b"\x7fELF");
    let entry_va = u64::from_le_bytes(sample_bytes[24..32].try_into().unwrap());
    assert!(entry_va >= 0x400000);
    (sample_bytes, entry_va)
}

/// The `len` file bytes that an ELF64 `PT_LOAD` segment maps at `va`.
#[cfg(any(debug_assertions, feature = "local-verify-test"))]
fn elf64_bytes_at(elf: &[u8], va: u64, len: usize) -> Vec<u8> {
    let u16_at = |o: usize| u16::from_le_bytes(elf[o..o + 2].try_into().unwrap()) as usize;
    let u64_at = |o: usize| u64::from_le_bytes(elf[o..o + 8].try_into().unwrap());
    let (phoff, phentsize, phnum) = (u64_at(32) as usize, u16_at(54), u16_at(56));
    for i in 0..phnum {
        let ph = phoff + i * phentsize;
        let p_type = u32::from_le_bytes(elf[ph..ph + 4].try_into().unwrap());
        let (offset, vaddr, filesz) = (u64_at(ph + 8), u64_at(ph + 16), u64_at(ph + 32));
        if p_type == 1 && va >= vaddr && va + len as u64 <= vaddr + filesz {
            let start = (offset + (va - vaddr)) as usize;
            return elf[start..start + len].to_vec();
        }
    }
    panic!("VA 0x{va:x} is not mapped from the file");
}

/// `add_one`'s `impl` claim for the real `w-verify` equiv check.
#[cfg(any(debug_assertions, feature = "local-verify-test"))]
fn add_one_impl_claim() -> ClaimValue {
    ClaimValue::Impl(ImplClaimValue {
        source: "int add_one(int x) { return x + 1; }".to_string(),
        stub_spec: Vec::new(),
        input_domain: vec![InputParamDomain {
            param_index: 0,
            param_type: DomainParamType::I32,
            min_val: -1000,
            max_val: 1000,
            allow_null: false,
            boundary_values: vec![-1000, -1, 0, 1, 1000],
        }],
    })
}

#[test]
#[cfg(any(debug_assertions, feature = "local-verify-test"))]
fn s2_real_w_verify_end_to_end_reaches_verified_with_signed_attestation() {
    let (w_verify_bin, sleigh_dir) = real_w_verify_and_sleigh();
    let tmp = TempDir::new("s2-real-w-verify");
    let (sample_bytes, entry_va) = build_add_one_elf(tmp.path());

    let (fn_id, slice) = sample_fn_id(&sample_bytes, entry_va);
    let state_dir = tmp.path().join("state");
    let (secrets, cfg) = setup_trust_env(&state_dir, &sample_bytes, 1001, 1002, 1003, 1004);

    // The shared test-only runner (one implementation, in `spawner.rs`).
    let runner = Arc::new(LocalProcessZone2BRunner::new(
        w_verify_bin,
        sleigh_dir,
        tmp.path().join("w-verify-scratch"),
        None,
    ));
    let store = TrustStore::open(&state_dir, secrets.clone(), Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner as Arc<dyn Zone2BRunner>);

    let impl_val = ClaimValue::Impl(ImplClaimValue {
        source: "int add_one(int x) { return x + 1; }".to_string(),
        stub_spec: Vec::new(),
        input_domain: vec![InputParamDomain {
            param_index: 0,
            param_type: DomainParamType::I32,
            min_val: -1000,
            max_val: 1000,
            allow_null: false,
            boundary_values: vec![-1000, -1, 0, 1, 1000],
        }],
    });
    let sub = TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
        fn_id,
        slice_sha256: slice,
        base_rev: 0,
        idempotency_key: claim_idempotency_key(&fn_id, &slice, &impl_val, 0),
        value: impl_val,
        claimed_fn_hash: None,
        tier: SubmittableClaimTier::Evidenced,
        mech_check: None,
        propose_human: false,
    }));

    let claim_id = match engine.handle_trust_request(1002, sub) {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("expected ClaimCommitted, got {other:?}"),
    };

    let att_id = match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Equiv,
        },
    ) {
        TrustResponse::CheckCompleted {
            attestation_id,
            verdict: Verdict::Pass,
            fail_feedback: None,
            ..
        } => attestation_id,
        other => panic!("real w-verify check must pass, got {other:?}"),
    };

    let stored = engine.store().get_claim(claim_id).unwrap().unwrap();
    assert_eq!(stored.tier, ClaimTier::Verified);
    let attested_hash = stored
        .attested_fn_hash
        .expect("attested_fn_hash must be recorded");
    assert_eq!(attested_hash.alg, FnHashAlg::LyseFnHashV1);
    assert_ne!(attested_hash.hash, Sha256::ZERO);

    let att = engine.store().get_attestation(att_id).unwrap().unwrap();
    let vk = read_trust_pub(&state_dir.join("trust.pub")).unwrap();
    let verified = verify_attestation(&vk, &att.payload_bytes, &att.signature).unwrap();
    assert_eq!(verified.verdict, Verdict::Pass);
    assert_eq!(verified.fn_content_hash, attested_hash);
    assert_eq!(verified.entry_va, entry_va);
    // The local runner never claims a strict tier (INV-TIER-2).
    assert_eq!(
        verified.isolation_tier,
        IsolationTier::ProcessJailedDegraded
    );
    assert!(
        verified
            .assumptions
            .contains(&AssumptionCode::ProcessJailedDegraded)
    );
}

#[test]
fn s2_inv_id_3_recheck_updates_attested_fn_hash_and_first_check_uses_claimed_hash() {
    let tmp = TempDir::new("s2-inv-id-3");
    let sample = b"sample-inv-id-3-boundary-refinement";
    let (fn_id, slice) = sample_fn_id(sample, 0x401000);
    let (secrets, cfg) = setup_trust_env(tmp.path(), sample, 1001, 1002, 1003, 1004);

    let hash_v1 = FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::digest(b"fn-hash-before-boundary-refinement"),
    };
    let hash_v2 = FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::digest(b"fn-hash-after-boundary-refinement"),
    };

    let seen_expected: Arc<Mutex<Vec<FnContentHash>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_expected);
    let return_hash = Arc::new(Mutex::new(hash_v1));
    let return_hash_c = Arc::clone(&return_hash);

    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        if let WorkerRequest::VerifyCheck {
            expected_fn_hash, ..
        } = inp.request
        {
            seen_clone.lock().unwrap().push(expected_fn_hash);
        }
        let mut v = make_passing_verdict(inp, slice);
        v.fn_content_hash = *return_hash_c.lock().unwrap();
        Ok(v)
    });

    let mut store = TrustStore::open(tmp.path(), secrets.clone(), Duration::ZERO).unwrap();
    let val = sample_impl_value();
    let commit = store
        .submit_claim(NewClaimParams {
            fn_id,
            slice_sha256: slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &slice, &val, 0),
            value: &val,
            effective_tier: ClaimTier::Evidenced,
            contradicted: false,
            mech_check: None,
            propose_human: false,
            origin_human: false,
            claimed_fn_hash: Some(hash_v1),
        })
        .unwrap();

    let mut engine = TrustEngine::new(store, cfg, runner as Arc<dyn Zone2BRunner>);

    // 1. First check: `trustd` sends `claimed_fn_hash` (`hash_v1`) to enforce INV-2B-7.
    let resp1 = engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id: commit.claim_id,
            mode: CheckMode::Equiv,
        },
    );
    assert!(matches!(
        resp1,
        TrustResponse::CheckCompleted {
            verdict: Verdict::Pass,
            ..
        }
    ));
    assert_eq!(seen_expected.lock().unwrap()[0], hash_v1);
    assert_eq!(
        engine
            .store()
            .get_claim(commit.claim_id)
            .unwrap()
            .unwrap()
            .attested_fn_hash,
        Some(hash_v1)
    );

    // 2. Re-check after boundary refinement changes recomputed hash to `hash_v2` (INV-ID-3):
    //    `trustd` must NOT stay pinned to stale `hash_v1`; it sends zero sentinel and updates
    //    `attested_fn_hash` to `hash_v2` when the new check passes!
    *return_hash.lock().unwrap() = hash_v2;
    let att2_id = match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id: commit.claim_id,
            mode: CheckMode::Equiv,
        },
    ) {
        TrustResponse::CheckCompleted {
            attestation_id,
            verdict: Verdict::Pass,
            ..
        } => attestation_id,
        other => panic!("re-check after boundary refinement must pass, got {other:?}"),
    };
    assert_eq!(seen_expected.lock().unwrap()[1].hash, Sha256::ZERO);
    assert_eq!(
        engine
            .store()
            .get_claim(commit.claim_id)
            .unwrap()
            .unwrap()
            .attested_fn_hash,
        Some(hash_v2)
    );
    let att2 = engine.store().get_attestation(att2_id).unwrap().unwrap();
    let payload2 = verify_attestation(
        &secrets.verifying_key(),
        &att2.payload_bytes,
        &att2.signature,
    )
    .unwrap();
    assert_eq!(payload2.fn_content_hash, hash_v2);
}

// ===========================================================================
// 14. S4: Non-authoritative `slice_map` entries never block Zone 2B reports
// ===========================================================================

#[test]
fn s4_non_authoritative_slice_map_cannot_block_zone2b_authoritative_report() {
    let tmp = TempDir::new("s4-slice-map");
    let sample = b"sample-s4-slice-authority";
    let (fn_id, slice_real) = sample_fn_id(sample, 0x401000);
    let slice_spoofed = SliceSha256::digest(b"spoofed-non-authoritative-slice");
    let slice_other_auth = SliceSha256::digest(b"conflicting-second-authoritative-slice");
    let (secrets, _cfg) = setup_trust_env(tmp.path(), sample, 1001, 1002, 1003, 1004);
    let mut store = TrustStore::open(tmp.path(), secrets.clone(), Duration::ZERO).unwrap();

    // 1. Spoofed non-authoritative submission inserts `(bin, Thin, slice_spoofed, authoritative=0)`.
    let spoof_val = ClaimValue::Name("spoofed".to_string());
    let spoof_commit = store
        .submit_claim(NewClaimParams {
            fn_id,
            slice_sha256: slice_spoofed,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &slice_spoofed, &spoof_val, 0),
            value: &spoof_val,
            effective_tier: ClaimTier::Guess,
            contradicted: false,
            mech_check: None,
            propose_human: false,
            origin_human: false,
            claimed_fn_hash: None,
        })
        .unwrap();
    assert_eq!(
        store
            .get_slice_mapping(&fn_id.binary_sha256, fn_id.slice_id)
            .unwrap(),
        Some((slice_spoofed, false))
    );

    // 2. Authoritative Zone 2B report with `slice_real` MUST succeed and REPLACE the
    //    non-authoritative entry, upgrading it to `authoritative = true`!
    let nonce1 = [0x11u8; 32];
    store
        .record_check_requested(
            nonce1,
            spoof_commit.claim_id,
            slice_real,
            CheckMode::Equiv,
            1000,
        )
        .unwrap();
    let payload1 = AttestationPayload {
        schema_version: lyse_proto::attest::ATTESTATION_SCHEMA_VERSION,
        key_id: secrets.key_id(),
        nonce: nonce1,
        binary_sha256: fn_id.binary_sha256,
        slice_id: fn_id.slice_id,
        entry_va: fn_id.entry_va,
        fn_content_hash: FnContentHash {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256::digest(b"real-fn-hash"),
        },
        claim_hash: Sha256::digest(b"claim-1"),
        verifier_image_hash: Sha256::digest(b"vimg"),
        sleigh_spec_hash: Sha256::digest(b"sleigh"),
        check_spec_hash: compute_check_spec_hash(
            CheckMode::Equiv,
            &EquivPolicy::default(),
            &ObservableKind::ALL,
        ),
        stub_spec_hash: Sha256::ZERO,
        input_domain_hash: Sha256::ZERO,
        seed_commitment: Sha256::digest(b"seed"),
        target_arch_abi: TargetArchAbi {
            triple: TargetTriple::Arm64AppleDarwin,
            data_model: DataModel::Lp64,
        },
        isolation_tier: IsolationTier::MicrovmStrict,
        evidence_zones: vec![lyse_proto::attest::EvidenceZone::Zone2B],
        coverage: BlockCoverage {
            hit_blocks: 10,
            total_blocks: 10,
        },
        assumptions: vec![AssumptionCode::BoundedCorpus],
        verdict: Verdict::Pass,
    };
    let (bytes1, sig1) = secrets.sign_attestation(&payload1).unwrap();
    let commit1 = store
        .record_check_completed(
            spoof_commit.claim_id,
            CheckMode::Equiv,
            slice_real,
            &payload1,
            &bytes1,
            sig1,
            None,
            Some(1024),
        )
        .expect("Zone 2B authoritative report must replace non-authoritative slice_map entry");

    // Verify checked_items persisted onto the attested "check" row.
    let raw_conn = rusqlite::Connection::open(store.trust_dir().join("claims.db")).unwrap();
    let stored_cases: Option<i64> = raw_conn
        .query_row(
            "SELECT checked_items FROM \"check\" WHERE att_id = ?1",
            [commit1.attestation_id as i64],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored_cases, Some(1024));

    assert_eq!(
        store
            .get_slice_mapping(&fn_id.binary_sha256, fn_id.slice_id)
            .unwrap(),
        Some((slice_real, true))
    );

    // 3. A subsequent non-authoritative submission conflicting with `authoritative = 1` is rejected!
    let bad_val = ClaimValue::Name("bad_non_auth".to_string());
    let err = store
        .submit_claim(NewClaimParams {
            fn_id,
            slice_sha256: slice_spoofed,
            base_rev: 1,
            idempotency_key: claim_idempotency_key(&fn_id, &slice_spoofed, &bad_val, 1),
            value: &bad_val,
            effective_tier: ClaimTier::Guess,
            contradicted: false,
            mech_check: None,
            propose_human: false,
            origin_human: false,
            claimed_fn_hash: None,
        })
        .unwrap_err();
    assert!(matches!(err, StoreError::SliceMappingConflict));

    // 4. A conflicting SECOND authoritative Zone 2B report is rejected with `SliceMappingConflict`!
    let nonce2 = [0x22u8; 32];
    store
        .record_check_requested(
            nonce2,
            spoof_commit.claim_id,
            slice_other_auth,
            CheckMode::Equiv,
            2000,
        )
        .unwrap();
    let mut payload2 = payload1;
    payload2.nonce = nonce2;
    let (bytes2, sig2) = secrets.sign_attestation(&payload2).unwrap();
    let err2 = store
        .record_check_completed(
            spoof_commit.claim_id,
            CheckMode::Equiv,
            slice_other_auth,
            &payload2,
            &bytes2,
            sig2,
            None,
            None,
        )
        .unwrap_err();
    assert!(matches!(err2, StoreError::SliceMappingConflict));
}

// ===========================================================================
// 15. S7: Human keys MUST be passphrase-encrypted; plaintext keys always refused
// ===========================================================================

#[test]
fn s7_human_keys_require_passphrase_and_refuse_plaintext() {
    let tmp = TempDir::new("s7-human-keys");
    let sk = SigningKey::from_bytes(&random_bytes::<32>().unwrap());

    // 1. `save_human_key` refuses `None` and empty passphrase.
    let key_path = tmp.path().join("human.key");
    assert!(save_human_key(&key_path, &sk, None).is_err());
    assert!(save_human_key(&key_path, &sk, Some(b"")).is_err());
    assert!(!key_path.exists());

    // 2. `save_human_key` with non-empty passphrase writes encrypted key, never 32-byte plaintext.
    save_human_key(&key_path, &sk, Some(b"strong-operator-pass")).unwrap();
    let raw_disk = fs::read(&key_path).unwrap();
    assert_ne!(raw_disk.len(), 32);
    assert!(raw_disk.starts_with(b"LYSEHKEY1"));
    assert!(load_human_key(&key_path, None).is_err());
    assert!(load_human_key(&key_path, Some(b"")).is_err());
    assert!(load_human_key(&key_path, Some(b"wrong")).is_err());
    let loaded = load_human_key(&key_path, Some(b"strong-operator-pass")).unwrap();
    assert_eq!(loaded.to_bytes(), sk.to_bytes());

    // 3. `load_human_key` unconditionally refuses raw 32-byte plaintext key files!
    let plaintext_path = tmp.path().join("plaintext.key");
    fs::write(&plaintext_path, sk.to_bytes()).unwrap();
    assert!(matches!(
        load_human_key(&plaintext_path, None),
        Err(CryptoError::PlaintextKeyRefused)
    ));
    assert!(matches!(
        load_human_key(&plaintext_path, Some(b"any-pass")),
        Err(CryptoError::PlaintextKeyRefused)
    ));

    // 4. `lyse-trust` CLI refuses legacy `--passphrase-env` and empty `--passphrase-env-for-test`.
    let trust_cli = env!("CARGO_BIN_EXE_lyse-trust");
    let state_dir = tmp.path().join("state");
    let trust_pub = tmp.path().join("trust.pub");
    assert!(
        Command::new(trust_cli)
            .args([
                "init",
                "--state",
                state_dir.to_str().unwrap(),
                "--trust-pub",
                trust_pub.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    let out_legacy = Command::new(trust_cli)
        .args([
            "enroll-human",
            "--offline",
            "--state",
            state_dir.to_str().unwrap(),
            "--key-out",
            tmp.path().join("legacy.hkey").to_str().unwrap(),
            "--passphrase-env",
            "TEST_PASS",
        ])
        .env("TEST_PASS", "non-empty")
        .output()
        .unwrap();
    assert!(
        !out_legacy.status.success(),
        "production `--passphrase-env` must be rejected"
    );

    let out_empty = Command::new(trust_cli)
        .args([
            "enroll-human",
            "--offline",
            "--state",
            state_dir.to_str().unwrap(),
            "--key-out",
            tmp.path().join("empty.hkey").to_str().unwrap(),
            "--passphrase-env-for-test",
            "EMPTY_PASS",
        ])
        .env("EMPTY_PASS", "")
        .output()
        .unwrap();
    assert!(
        !out_empty.status.success(),
        "empty passphrase must be rejected by enroll-human"
    );
}

// ===========================================================================
// 16. S8: `ProveVmm` via spawner & `verify_uid` separation enforcement
// ===========================================================================

#[test]
fn s8_prove_vmm_via_spawner_and_verify_uid_separation_enforced() {
    let tmp = TempDir::new("s8-prove-vmm");
    let spawner_bin = env!("CARGO_BIN_EXE_lyse-trust-spawner");
    let trustd_bin = env!("CARGO_BIN_EXE_lyse-trustd");

    // Stub VMM responding to `--prove` with a complete `microvm-strict` proof (S8, S16).
    let stub_vmm = tmp.path().join("prove-vmm.py");
    let script = "#!/usr/bin/env python3\n\
                  import sys\n\
                  assert sys.argv[1] == '--prove', sys.argv\n\
                  print('tier=microvm-strict')\n\
                  print('backend=libkrun')\n\
                  print('hypervisor_available=true')\n\
                  print('no_libkrunfw=true')\n\
                  print('host_confinement_active=true')\n\
                  print('no_inet_in_guest=true')\n\
                  print('readonly_disks=true')\n\
                  print('vsock_isolated=true')\n";
    fs::write(&stub_vmm, script).unwrap();
    fs::set_permissions(&stub_vmm, fs::Permissions::from_mode(0o755)).unwrap();

    let spawn_pair = || {
        let (parent_sock, child_sock) = UnixStream::pair().unwrap();
        let child_fd = child_sock.as_raw_fd();
        unsafe {
            let flags = libc::fcntl(child_fd, libc::F_GETFD);
            libc::fcntl(child_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
        }
        let child = Command::new(spawner_bin)
            .args([
                "--control-fd",
                &child_fd.to_string(),
                "--vmm-bin",
                stub_vmm.to_str().unwrap(),
                "--no-confinement",
            ])
            .spawn()
            .unwrap();
        drop(child_sock);
        (parent_sock, child)
    };

    // 1. Refuses `MicrovmStrict` when `verify_uid` is `None`.
    let (sock1, mut c1) = spawn_pair();
    let err1 = SpawnerZone2BRunner::connect_and_prove(sock1, 1001, None)
        .err()
        .expect("must refuse MicrovmStrict when verify_uid is None");
    assert_eq!(err1.kind(), std::io::ErrorKind::PermissionDenied);
    let _ = c1.wait();

    // 2. Refuses `MicrovmStrict` when `verify_uid == trust_uid`.
    let (sock2, mut c2) = spawn_pair();
    let err2 = SpawnerZone2BRunner::connect_and_prove(sock2, 1001, Some(1001))
        .err()
        .expect("must refuse MicrovmStrict when verify_uid == trust_uid");
    assert_eq!(err2.kind(), std::io::ErrorKind::PermissionDenied);
    let _ = c2.wait();

    // 3. Accepts `MicrovmStrict` when `verify_uid` is set and distinct from `trust_uid`!
    let (sock3, mut c3) = spawn_pair();
    let runner = SpawnerZone2BRunner::connect_and_prove(sock3, 1001, Some(1005)).unwrap();
    assert_eq!(runner.isolation_tier(), IsolationTier::MicrovmStrict);
    assert!(runner.requires_verify_uid_separation());
    drop(runner);
    let _ = c3.wait();

    // 4. `lyse-trustd` rejects `--tier microvm-strict` on CLI (INV-TIER-2).
    let out = Command::new(trustd_bin)
        .args(["--tier", "microvm-strict"])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "lyse-trustd must reject --tier microvm-strict"
    );
}

// ===========================================================================
// 17. S11 (`const` claim `entry_va == value.va`) & S14 (`agent_uids` / `lyse-users`)
// ===========================================================================

#[test]
fn s11_const_claim_entry_va_must_match_value_va() {
    let tmp = TempDir::new("s11-const-va");
    let sample = b"sample-s11-const-va";
    let (fn_id, slice) = sample_fn_id(sample, 0x402000);
    let (secrets, cfg) = setup_trust_env(tmp.path(), sample, 1001, 1002, 1003, 1004);
    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        Ok(make_passing_verdict(inp, slice))
    });
    let store = TrustStore::open(tmp.path(), secrets, Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner);

    // Mismatched `const_val.va != fn_id.entry_va` -> `E_INVALID_REQUEST`.
    let bad_const = ClaimValue::Const(ConstClaimValue {
        va: 0x402004,
        len: 4,
        bytes: vec![1, 2, 3, 4],
    });
    let resp = engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &slice, &bad_const, 0),
            value: bad_const,
            claimed_fn_hash: None,
            tier: SubmittableClaimTier::Guess,
            mech_check: None,
            propose_human: false,
        })),
    );
    match resp {
        TrustResponse::Error(te) => assert_eq!(te.code, ErrorCode::InvalidRequest),
        other => panic!("expected E_INVALID_REQUEST for const va mismatch, got {other:?}"),
    }

    // Matching `const_val.va == fn_id.entry_va` -> committed!
    let good_const = ClaimValue::Const(ConstClaimValue {
        va: 0x402000,
        len: 4,
        bytes: vec![1, 2, 3, 4],
    });
    let resp_ok = engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &slice, &good_const, 0),
            value: good_const,
            claimed_fn_hash: None,
            tier: SubmittableClaimTier::Guess,
            mech_check: None,
            propose_human: false,
        })),
    );
    assert!(matches!(resp_ok, TrustResponse::ClaimCommitted { .. }));
}

#[test]
fn s14_has_dedicated_operator_uid_checks_all_agent_uids_and_group_membership() {
    let tmp = TempDir::new("s14-operator-uids");
    let sample = b"sample-s14";
    let (fn_id, slice) = sample_fn_id(sample, 0x403000);
    let (secrets, mut cfg) = setup_trust_env(tmp.path(), sample, 1001, 1002, 2002, 2001);
    cfg = cfg.with_agent_uids(vec![2001, 2002, 2003]);

    // Operator UID 2002 is in `agent_uids` -> NOT a dedicated operator UID!
    assert!(!cfg.has_dedicated_operator_uid());

    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        Ok(make_passing_verdict(inp, slice))
    });
    let store = TrustStore::open(tmp.path(), secrets, Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner);

    let val = ClaimValue::Name("prop_s14".to_string());
    let prop_id = match engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &slice, &val, 0),
            value: val,
            claimed_fn_hash: None,
            tier: SubmittableClaimTier::Guess,
            mech_check: None,
            propose_human: true,
        })),
    ) {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("unexpected: {other:?}"),
    };

    // Unsigned confirmation by UID 2002 (one of the agent UIDs) MUST be rejected!
    match engine.handle_human_request(
        2002,
        HumanRequest::ConfirmProposal {
            proposal_id: prop_id,
            signature: None,
        },
    ) {
        HumanResponse::Error(te) => assert_eq!(te.code, ErrorCode::Unauthorized),
        other => panic!("agent UID in agent_uids must not confirm unsigned: {other:?}"),
    }

    // Distinct operator UID 2004 (not in agent_uids and not in lyse-users) is dedicated!
    engine.config_mut().operator_uid = 2004;
    assert!(engine.config().has_dedicated_operator_uid());
    assert!(matches!(
        engine.handle_human_request(
            2004,
            HumanRequest::ConfirmProposal {
                proposal_id: prop_id,
                signature: None,
            }
        ),
        HumanResponse::ProposalConfirmed { .. }
    ));

    // Verify `is_uid_in_group` against the current user's real OS primary group and a bogus group.
    let cur_uid = unsafe { libc::geteuid() };
    let cur_gid = unsafe { libc::getegid() };
    let gr_ptr = unsafe { libc::getgrgid(cur_gid) };
    if !gr_ptr.is_null() {
        let gname = unsafe { std::ffi::CStr::from_ptr((*gr_ptr).gr_name) }
            .to_str()
            .unwrap();
        assert!(is_uid_in_group(cur_uid, gname));
    }
    assert!(!is_uid_in_group(
        cur_uid,
        "lyse-nonexistent-group-xyz-99999"
    ));
}

// ===========================================================================
// 18. Review Round 2 invariants: S4 (TrustEngine), S15, S16, S17, S18
// ===========================================================================

#[test]
fn s4_trust_engine_authoritative_zone2b_replaces_poisoned_slice_map_and_unblocks_honest_claim() {
    let tmp = TempDir::new("s4-engine-slice-replace");
    let sample = b"sample-s4-engine-real-bytes";
    let (fn_id, real_slice) = sample_fn_id(sample, 0x401000);
    let fake_slice = SliceSha256::digest(b"compromised-zone2a-poisoned-slice");
    let (secrets, cfg) = setup_trust_env(tmp.path(), sample, 1001, 1002, 1003, 1004);

    // Zone 2B runner always computes and reports the real `real_slice` from the opaque sample.
    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        Ok(make_passing_verdict(inp, real_slice))
    });
    let store = TrustStore::open(tmp.path(), secrets.clone(), Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner as Arc<dyn Zone2BRunner>);

    // 1. Compromised Zone 2A submits a poisoned `impl` claim with `fake_slice` (non-authoritative).
    let poisoned_val = sample_impl_value();
    let poisoned_claim_id = match engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: fake_slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &fake_slice, &poisoned_val, 0),
            value: poisoned_val,
            claimed_fn_hash: None,
            tier: SubmittableClaimTier::Evidenced,
            mech_check: None,
            propose_human: false,
        })),
    ) {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("expected ClaimCommitted for poisoned claim, got {other:?}"),
    };
    assert_eq!(
        engine
            .store()
            .get_slice_mapping(&fn_id.binary_sha256, fn_id.slice_id)
            .unwrap(),
        Some((fake_slice, false))
    );

    // 2. Run `handle_request_check` via `TrustEngine`: Zone 2B reports `real_slice`.
    //    `TrustEngine` MUST replace the non-authoritative mapping with `(real_slice, true)`
    //    and record a signed `Inconclusive(FnHashMismatch)` attestation (never `Verified`!).
    let att_id = match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id: poisoned_claim_id,
            mode: CheckMode::Equiv,
        },
    ) {
        TrustResponse::CheckCompleted {
            attestation_id,
            verdict,
            fail_feedback: None,
            ..
        } => {
            assert_eq!(
                verdict,
                Verdict::Inconclusive(InconclusiveReason::FnHashMismatch)
            );
            attestation_id
        }
        other => panic!("expected CheckCompleted(Inconclusive(FnHashMismatch)), got {other:?}"),
    };
    assert_eq!(
        engine
            .store()
            .get_claim(poisoned_claim_id)
            .unwrap()
            .unwrap()
            .tier,
        ClaimTier::Evidenced,
        "poisoned claim must never reach Verified"
    );
    let att = engine.store().get_attestation(att_id).unwrap().unwrap();
    let verified_att =
        verify_attestation(&secrets.verifying_key(), &att.payload_bytes, &att.signature).unwrap();
    assert_eq!(
        verified_att.verdict,
        Verdict::Inconclusive(InconclusiveReason::FnHashMismatch)
    );
    assert_eq!(
        engine
            .store()
            .get_slice_mapping(&fn_id.binary_sha256, fn_id.slice_id)
            .unwrap(),
        Some((real_slice, true)),
        "Zone 2B must replace poisoned non-authoritative slice_map entry as authoritative=1"
    );

    // 3. Subsequent honest claim + check for `real_slice` now succeeds and reaches `Verified`!
    let honest_val = sample_impl_value();
    let honest_claim_id = match engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: real_slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &real_slice, &honest_val, 0),
            value: honest_val,
            claimed_fn_hash: None,
            tier: SubmittableClaimTier::Evidenced,
            mech_check: None,
            propose_human: false,
        })),
    ) {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("expected ClaimCommitted for honest claim, got {other:?}"),
    };
    assert!(matches!(
        engine.handle_trust_request(
            1002,
            TrustRequest::RequestCheck {
                claim_id: honest_claim_id,
                mode: CheckMode::Equiv,
            }
        ),
        TrustResponse::CheckCompleted {
            verdict: Verdict::Pass,
            ..
        }
    ));
    assert_eq!(
        engine
            .store()
            .get_claim(honest_claim_id)
            .unwrap()
            .unwrap()
            .tier,
        ClaimTier::Verified
    );
}

#[test]
fn s15_verify_gid_ownership_and_modes_on_trust_v2b_and_per_check_socket() {
    let tmp = TempDir::new("s15-verify-gid");
    let sample = b"sample-s15-verify-gid";
    let (secrets, _) = setup_trust_env(tmp.path(), sample, 1001, 1002, 1003, 1004);

    let cur_uid = unsafe { libc::geteuid() };
    let cur_gid = unsafe { libc::getegid() };
    assert_eq!(
        lookup_user_primary_gid(cur_uid).unwrap(),
        cur_gid,
        "lookup_user_primary_gid should resolve current user's primary GID"
    );

    // Pick a GID this process is allowed to chown to (prefer a supplementary GID distinct
    // from `cur_gid` if present so we prove `chown` actually changed st_gid, else `cur_gid`).
    let mut target_gid = cur_gid;
    let mut gids = vec![0 as libc::gid_t; 64];
    let n = unsafe { libc::getgroups(gids.len() as libc::c_int, gids.as_mut_ptr()) };
    if n > 0
        && let Some(&alt) = gids[..n as usize].iter().find(|&&g| g != cur_gid)
    {
        target_gid = alt;
    }

    // 1. `TrustStore::open_with_verify_gid` sets `st_gid == target_gid` and mode `0750` on `trust-v2b/`.
    let mut store =
        TrustStore::open_with_verify_gid(tmp.path(), secrets, Duration::ZERO, Some(target_gid))
            .unwrap();
    let v2b_meta = fs::metadata(store.v2b_sock_dir()).unwrap();
    assert_eq!(v2b_meta.gid(), target_gid);
    assert_eq!(v2b_meta.permissions().mode() & 0o777, 0o750);

    // 2. Per-check socket created by `SpawnerZone2BRunner::run_check` has `st_gid == target_gid`
    //    and mode `0660` BEFORE `lyse-vmm` connects!
    let spawner_bin = env!("CARGO_BIN_EXE_lyse-trust-spawner");
    let stat_out = tmp.path().join("sock-stat.txt");
    let stub_vmm = tmp.path().join("stat-vmm.py");
    let script = format!(
        r#"#!/usr/bin/env python3
import os, socket, struct, sys
args = {{}}
i = 2
while i < len(sys.argv):
    if sys.argv[i].startswith('--') and (i + 1 >= len(sys.argv) or sys.argv[i + 1].startswith('--')):
        args[sys.argv[i]] = True
        i += 1
    else:
        args[sys.argv[i]] = sys.argv[i + 1]
        i += 2
st = os.stat(args['--vsock-sock'])
with open({:?}, 'w') as f:
    f.write(f'{{st.st_gid}} {{st.st_mode & 0o777:o}}')
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect(args['--vsock-sock'])
hdr = sock.recv(4)
plen = struct.unpack('<I', hdr)[0]
buf = b''
while len(buf) < plen:
    buf += sock.recv(plen - len(buf))
resp_body = struct.pack('<BHQ', 6, 5, 99)
sock.sendall(struct.pack('<I', len(resp_body)) + resp_body)
sock.close()
"#,
        stat_out.to_str().unwrap()
    );
    fs::write(&stub_vmm, script).unwrap();
    fs::set_permissions(&stub_vmm, fs::Permissions::from_mode(0o755)).unwrap();

    let (parent_sock, child_sock) = UnixStream::pair().unwrap();
    let child_fd = child_sock.as_raw_fd();
    unsafe {
        let flags = libc::fcntl(child_fd, libc::F_GETFD);
        libc::fcntl(child_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
    }
    let mut spawner_child = Command::new(spawner_bin)
        .args([
            "--control-fd",
            &child_fd.to_string(),
            "--vmm-bin",
            stub_vmm.to_str().unwrap(),
            "--vsock-dir",
            store.v2b_sock_dir().to_str().unwrap(),
            "--no-confinement",
        ])
        .spawn()
        .unwrap();
    drop(child_sock);

    let runner = SpawnerZone2BRunner::new_for_test(IsolationTier::MicrovmStrict, parent_sock)
        .with_verify_gid(Some(target_gid));
    let nonce = [0x5au8; 32];
    let (fn_id, _) = sample_fn_id(sample, 0x401000);
    let sample_path = tmp.path().join("sample-s15.bin");
    fs::write(&sample_path, sample).unwrap();
    let err = runner
        .run_check(&Zone2BCheckInput {
            vsock_path: store.v2b_sock_dir().join("s15-check.sock"),
            vsock_gid: Some(target_gid),
            kernel_path: tmp.path().join("trust/vmlinux"),
            verifier_image_path: tmp.path().join("trust/verifier.img"),
            sample_copy_path: sample_path.clone(),
            binary_sha256: Sha256::digest(sample),
            rootfs_sha256: Sha256::digest(b"fake-verifier-rootfs-bytes"),
            request: WorkerRequest::VerifyCheck {
                nonce,
                seed: [0x11; 32],
                fn_id,
                expected_fn_hash: FnContentHash {
                    alg: FnHashAlg::LyseFnHashV1,
                    hash: Sha256::ZERO,
                },
                mode: CheckMode::Equiv,
                claim_value: sample_impl_value(),
                min_block_coverage_bps: EquivPolicy::default().min_block_coverage_bps,
                max_cases: EquivPolicy::default().min_corpus_cases,
            },
            expected_nonce: nonce,
            timeout: Duration::from_secs(10),
        })
        .unwrap_err();
    assert_eq!(err, TypedError::new(ErrorCode::Unsupported, 99));

    let stat_text = fs::read_to_string(&stat_out).expect("stub must record per-check socket stat");
    assert_eq!(
        stat_text.trim(),
        format!("{target_gid} 660"),
        "per-check socket must have st_gid={target_gid} and mode 0660"
    );

    // 3. Unprivileged `chown` to an unowned GID MUST fail `configure_v2b_sock_dir` and `run_check`!
    if cur_uid != 0 {
        let bogus_gid = 999_997u32;
        assert!(
            store
                .configure_v2b_sock_dir(store.v2b_sock_dir().to_path_buf(), Some(bogus_gid))
                .is_err(),
            "chown failure on trust-v2b/ must fail startup"
        );
        let sock_err = runner
            .run_check(&Zone2BCheckInput {
                vsock_path: store.v2b_sock_dir().join("s15-bad-gid.sock"),
                vsock_gid: Some(bogus_gid),
                kernel_path: tmp.path().join("trust/vmlinux"),
                verifier_image_path: tmp.path().join("trust/verifier.img"),
                sample_copy_path: sample_path,
                binary_sha256: Sha256::digest(sample),
                rootfs_sha256: Sha256::digest(b"fake-verifier-rootfs-bytes"),
                request: WorkerRequest::VerifyCheck {
                    nonce,
                    seed: [0x11; 32],
                    fn_id,
                    expected_fn_hash: FnContentHash {
                        alg: FnHashAlg::LyseFnHashV1,
                        hash: Sha256::ZERO,
                    },
                    mode: CheckMode::Equiv,
                    claim_value: sample_impl_value(),
                    min_block_coverage_bps: EquivPolicy::default().min_block_coverage_bps,
                    max_cases: EquivPolicy::default().min_corpus_cases,
                },
                expected_nonce: nonce,
                timeout: Duration::from_secs(5),
            })
            .unwrap_err();
        assert_eq!(sock_err, TypedError::new(ErrorCode::Internal, 107));
    }

    drop(runner);
    let _ = spawner_child.wait();
}

#[test]
fn s16_parse_prove_output_enforces_all_strict_complete_flags() {
    let full = "\
tier=microvm-strict
backend=libkrun
hypervisor_available=true
no_libkrunfw=true
host_confinement_active=true
no_inet_in_guest=true
readonly_disks=true
vsock_isolated=true
";
    assert_eq!(
        parse_prove_output(full, true),
        Some(IsolationTier::MicrovmStrict)
    );
    assert_eq!(
        parse_prove_output(full, false),
        Some(IsolationTier::MicrovmStrict)
    );

    // Omitting `host_confinement_active` MUST reject `microvm-strict`!
    let missing_confinement = "\
tier=microvm-strict
backend=libkrun
hypervisor_available=true
no_libkrunfw=true
no_inet_in_guest=true
readonly_disks=true
vsock_isolated=true
";
    assert_eq!(parse_prove_output(missing_confinement, true), None);
    assert_eq!(parse_prove_output(missing_confinement, false), None);

    // Setting `no_inet_in_guest=false` MUST reject `microvm-strict`!
    let inet_false = full.replace("no_inet_in_guest=true", "no_inet_in_guest=false");
    assert_eq!(parse_prove_output(&inet_false, true), None);
    assert_eq!(parse_prove_output(&inet_false, false), None);

    // Every single one of the six strict flags must be present and `true`.
    for flag in [
        "hypervisor_available",
        "no_libkrunfw",
        "host_confinement_active",
        "no_inet_in_guest",
        "readonly_disks",
        "vsock_isolated",
    ] {
        let falsified = full.replace(&format!("{flag}=true"), &format!("{flag}=false"));
        assert_eq!(
            parse_prove_output(&falsified, true),
            None,
            "setting {flag}=false must reject microvm-strict"
        );
        let omitted: String = full
            .lines()
            .filter(|l| !l.starts_with(&format!("{flag}=")))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(
            parse_prove_output(&omitted, true),
            None,
            "omitting {flag} must reject microvm-strict"
        );
    }
}

#[test]
fn s17_submit_claim_claimed_fn_hash_wired_to_zone2b_and_enforces_inv_2b_7() {
    let tmp = TempDir::new("s17-claimed-fn-hash");
    let sample = b"sample-s17-claimed-fn-hash";
    let (fn_id, slice) = sample_fn_id(sample, 0x401000);
    let (secrets, cfg) = setup_trust_env(tmp.path(), sample, 1001, 1002, 1003, 1004);

    let agent_seen_hash = FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::digest(b"agent-observed-fn-hash"),
    };
    let zone2b_real_hash = FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::digest(b"zone2b-recomputed-different-hash"),
    };

    let seen_expected: Arc<Mutex<Option<FnContentHash>>> = Arc::new(Mutex::new(None));
    let seen_clone = Arc::clone(&seen_expected);
    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        if let WorkerRequest::VerifyCheck {
            expected_fn_hash, ..
        } = inp.request
        {
            *seen_clone.lock().unwrap() = Some(expected_fn_hash);
        }
        let mut v = make_passing_verdict(inp, slice);
        // Zone 2B computes a different `fn_content_hash` (even if it naively claimed Pass,
        // `TrustEngine` independently enforces INV-2B-7!).
        v.fn_content_hash = zone2b_real_hash;
        Ok(v)
    });

    let store = TrustStore::open(tmp.path(), secrets, Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner as Arc<dyn Zone2BRunner>);

    let val = sample_impl_value();
    let claim_id = match engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &slice, &val, 0),
            value: val,
            claimed_fn_hash: Some(agent_seen_hash),
            tier: SubmittableClaimTier::Evidenced,
            mech_check: None,
            propose_human: false,
        })),
    ) {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("expected ClaimCommitted, got {other:?}"),
    };

    let resp = engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Equiv,
        },
    );
    assert_eq!(
        *seen_expected.lock().unwrap(),
        Some(agent_seen_hash),
        "TrustEngine must forward claimed_fn_hash from SubmitClaimRequest to Zone 2B"
    );
    match resp {
        TrustResponse::CheckCompleted { verdict, .. } => {
            assert_eq!(
                verdict,
                Verdict::Inconclusive(InconclusiveReason::FnHashMismatch)
            );
        }
        other => panic!("expected Inconclusive(FnHashMismatch), got {other:?}"),
    }
    assert_eq!(
        engine.store().get_claim(claim_id).unwrap().unwrap().tier,
        ClaimTier::Evidenced
    );
}

#[test]
fn s18_bytes_mode_enforces_nonzero_and_matching_fn_content_hash() {
    let tmp = TempDir::new("s18-bytes-hash");
    let sample = b"sample-s18-bytes-mode";
    let (fn_id, slice) = sample_fn_id(sample, 0x402000);
    let (secrets, cfg) = setup_trust_env(tmp.path(), sample, 1001, 1002, 1003, 1004);

    let claimed_hash = FnContentHash {
        alg: FnHashAlg::RangeV1,
        hash: Sha256::digest(b"expected-range-hash"),
    };
    let returned_hash = Arc::new(Mutex::new(FnContentHash {
        alg: FnHashAlg::RangeV1,
        hash: Sha256::ZERO,
    }));
    let ret_clone = Arc::clone(&returned_hash);

    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        let mut v = make_passing_verdict(inp, slice);
        v.fn_content_hash = *ret_clone.lock().unwrap();
        Ok(v)
    });
    let store = TrustStore::open(tmp.path(), secrets, Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner as Arc<dyn Zone2BRunner>);

    let const_val = ClaimValue::Const(ConstClaimValue {
        va: 0x402000,
        len: 4,
        bytes: vec![0xaa, 0xbb, 0xcc, 0xdd],
    });
    let claim_id = match engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &slice, &const_val, 0),
            value: const_val,
            claimed_fn_hash: Some(claimed_hash),
            tier: SubmittableClaimTier::Evidenced,
            mech_check: None,
            propose_human: false,
        })),
    ) {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("expected ClaimCommitted, got {other:?}"),
    };

    // 1. Zero `fn_content_hash` in `CheckMode::Bytes` -> downgraded to `Inconclusive(FnHashMismatch)`.
    match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Bytes,
        },
    ) {
        TrustResponse::CheckCompleted { verdict, .. } => {
            assert_eq!(
                verdict,
                Verdict::Inconclusive(InconclusiveReason::FnHashMismatch)
            );
        }
        other => panic!("expected Inconclusive(FnHashMismatch) for zero hash, got {other:?}"),
    }

    // 2. Non-zero but mismatched `fn_content_hash` -> downgraded to `Inconclusive(FnHashMismatch)`.
    *returned_hash.lock().unwrap() = FnContentHash {
        alg: FnHashAlg::RangeV1,
        hash: Sha256::digest(b"different-range-hash"),
    };
    match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Bytes,
        },
    ) {
        TrustResponse::CheckCompleted { verdict, .. } => {
            assert_eq!(
                verdict,
                Verdict::Inconclusive(InconclusiveReason::FnHashMismatch)
            );
        }
        other => panic!("expected Inconclusive(FnHashMismatch) for hash mismatch, got {other:?}"),
    }

    // 3. Exact matching non-zero `fn_content_hash` -> `Pass` and claim reaches `Verified`!
    *returned_hash.lock().unwrap() = claimed_hash;
    match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Bytes,
        },
    ) {
        TrustResponse::CheckCompleted { verdict, .. } => assert_eq!(verdict, Verdict::Pass),
        other => panic!("expected Pass for matching hash, got {other:?}"),
    }
    assert_eq!(
        engine.store().get_claim(claim_id).unwrap().unwrap().tier,
        ClaimTier::Verified
    );
}

#[test]
fn s24_inv_2b_4_rejects_unauthorized_peer_uid_on_per_check_socket_and_shared_verify_gid() {
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, Ordering};

    // 1. `validate_verify_gid_exclusive` refuses a GID shared with any agent/daemon/operator UID
    //    (e.g., macOS `staff` GID 20 shared by the current user).
    let current_uid = unsafe { libc::geteuid() } as u32;
    let current_gid = unsafe { libc::getegid() } as u32;
    let shared_err = lyse_trust::crypto::validate_verify_gid_exclusive(current_gid, &[current_uid])
        .expect_err("verify_gid shared with forbidden UID must be refused (INV-2B-4)");
    assert_eq!(shared_err.kind(), std::io::ErrorKind::PermissionDenied);

    // An unused high GID with no non-existent/shared users passes.
    let unused_gid = 65_432u32;
    if !lyse_trust::crypto::is_uid_in_gid(current_uid, unused_gid) {
        lyse_trust::crypto::validate_verify_gid_exclusive(unused_gid, &[current_uid])
            .expect("dedicated unused verify_gid should pass");
    }

    // 2. Per-check Zone 2B socket enforces `peer_uid == expected_peer_uid` BEFORE writing
    //    the nonce and seed (`INV-2B-4`).
    let sock_root = std::path::PathBuf::from(format!("/tmp/lyse-s24-{}", std::process::id()));
    let _ = fs::remove_dir_all(&sock_root);
    fs::create_dir_all(&sock_root).unwrap();
    let sample_path = sock_root.join("sample.bin");
    let kernel_path = sock_root.join("kernel.bin");
    let rootfs_path = sock_root.join("rootfs.img");
    fs::write(&sample_path, b"sample-s24").unwrap();
    fs::write(&kernel_path, b"kernel-s24").unwrap();
    fs::write(&rootfs_path, b"rootfs-s24").unwrap();
    let vsock_path = sock_root.join("check.sock");

    let (client_ctrl, mut server_ctrl) = UnixStream::pair().unwrap();
    let peer_saw_any_bytes = Arc::new(AtomicBool::new(false));
    let saw_clone = Arc::clone(&peer_saw_any_bytes);
    let vsock_for_attacker = vsock_path.clone();

    let spawner_thread = std::thread::spawn(move || {
        let req = lyse_trust::spawner::SpawnerRequest::decode_opt(&mut server_ctrl)
            .unwrap()
            .expect("expected SpawnVmm");
        match req {
            lyse_trust::spawner::SpawnerRequest::SpawnVmm(_) => {
                // Drain the 3 SCM_RIGHTS FDs (kernel, rootfs, sample).
                for _ in 0..3 {
                    let mut buf = [0u8; 16];
                    let _ = lyse_proto::scm::recv_with_fd(&server_ctrl, &mut buf).unwrap();
                }
                lyse_trust::spawner::SpawnerResponse::Started { pid: 42_424 }
                    .write_to(&mut server_ctrl)
                    .unwrap();
            }
            other => panic!("expected SpawnVmm, got {other:?}"),
        }

        // Simulate an attacker running under a non-`lyse-verify` UID connecting to the
        // per-check socket before the real VM and attempting to read the nonce/seed.
        let mut attacker = UnixStream::connect(&vsock_for_attacker).unwrap();
        attacker
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 64];
        if let Ok(n) = std::io::Read::read(&mut attacker, &mut buf)
            && n > 0
        {
            saw_clone.store(true, Ordering::SeqCst);
        }

        // Expect `VmKillGuard` to send `KillVm` on rejection.
        let kill_req = lyse_trust::spawner::SpawnerRequest::decode_opt(&mut server_ctrl)
            .unwrap()
            .expect("expected KillVm");
        assert!(matches!(
            kill_req,
            lyse_trust::spawner::SpawnerRequest::KillVm { pid: 42_424 }
        ));
        lyse_trust::spawner::SpawnerResponse::Killed
            .write_to(&mut server_ctrl)
            .unwrap();
    });

    // Configure expected peer UID to a distinct UID (`current_uid + 1`) so the connecting
    // `current_uid` process is rejected as an unauthorized non-verifier peer.
    let runner = SpawnerZone2BRunner::new_for_test(IsolationTier::MicrovmStrict, client_ctrl)
        .with_expected_peer_uid(current_uid.wrapping_add(1));

    let (fn_id, _) = sample_fn_id(b"sample-s24", 0x401000);
    let input = Zone2BCheckInput {
        vsock_path: vsock_path.clone(),
        vsock_gid: None,
        kernel_path,
        verifier_image_path: rootfs_path,
        sample_copy_path: sample_path,
        binary_sha256: Sha256::digest(b"sample-s24"),
        rootfs_sha256: Sha256::digest(b"rootfs-s24"),
        request: WorkerRequest::VerifyCheck {
            nonce: [0x55; 32],
            seed: [0xaa; 32],
            fn_id,
            expected_fn_hash: FnContentHash {
                alg: FnHashAlg::LyseFnHashV1,
                hash: Sha256::ZERO,
            },
            mode: CheckMode::Equiv,
            claim_value: ClaimValue::Const(ConstClaimValue {
                va: 0x401000,
                len: 4,
                bytes: vec![1, 2, 3, 4],
            }),
            min_block_coverage_bps: 9000,
            max_cases: 16,
        },
        expected_nonce: [0x55; 32],
        timeout: Duration::from_secs(5),
    };

    let err = runner
        .run_check(&input)
        .expect_err("connection from non-verify UID must be rejected (INV-2B-4)");
    assert_eq!(err.code, ErrorCode::Unauthorized);
    assert_eq!(err.detail, u64::from(current_uid));

    spawner_thread.join().unwrap();
    assert!(
        !peer_saw_any_bytes.load(Ordering::SeqCst),
        "unauthorized peer must NEVER receive nonce or seed bytes"
    );
    let _ = fs::remove_dir_all(&sock_root);
}

#[test]
fn s25_const_claim_ignores_lyse_fnhash_v1_and_passes_with_range_v1() {
    let tmp = TempDir::new("s25-const-alg");
    let sample = b"sample-s25-const-at-fn-entry";
    let (fn_id, slice) = sample_fn_id(sample, 0x403000);
    let (secrets, cfg) = setup_trust_env(tmp.path(), sample, 1001, 1002, 1003, 1004);

    let seen_expected = Arc::new(Mutex::new(None::<FnContentHash>));
    let seen_clone = Arc::clone(&seen_expected);
    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        if let WorkerRequest::VerifyCheck {
            expected_fn_hash, ..
        } = &inp.request
        {
            *seen_clone.lock().unwrap() = Some(*expected_fn_hash);
        }
        let mut v = make_passing_verdict(inp, slice);
        v.fn_content_hash = FnContentHash {
            alg: FnHashAlg::RangeV1,
            hash: Sha256::digest(b"range-v1-bytes"),
        };
        Ok(v)
    });
    let store = TrustStore::open(tmp.path(), secrets, Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner as Arc<dyn Zone2BRunner>);

    // Even if a caller submits a `LyseFnHashV1` hash alongside a `const` claim, trustd ignores
    // mismatched algorithms and sends zero `RangeV1` so `w-verify` binds the range hash cleanly.
    let const_val = ClaimValue::Const(ConstClaimValue {
        va: 0x403000,
        len: 4,
        bytes: vec![0x11, 0x22, 0x33, 0x44],
    });
    let claim_id = match engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &slice, &const_val, 0),
            value: const_val,
            claimed_fn_hash: Some(FnContentHash {
                alg: FnHashAlg::LyseFnHashV1,
                hash: Sha256::digest(b"fn-entry-hash"),
            }),
            tier: SubmittableClaimTier::Evidenced,
            mech_check: None,
            propose_human: false,
        })),
    ) {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("expected ClaimCommitted, got {other:?}"),
    };

    match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Bytes,
        },
    ) {
        TrustResponse::CheckCompleted { verdict, .. } => assert_eq!(verdict, Verdict::Pass),
        other => panic!("expected Pass for const claim at fn entry, got {other:?}"),
    }
    assert_eq!(
        *seen_expected.lock().unwrap(),
        Some(FnContentHash {
            alg: FnHashAlg::RangeV1,
            hash: Sha256::ZERO,
        })
    );
    assert_eq!(
        engine.store().get_claim(claim_id).unwrap().unwrap().tier,
        ClaimTier::Verified
    );

    // S28: a buggy `w-verify` that answers the zero `RangeV1` sentinel of a `const` claim
    // with a `LyseFnHashV1` hash is never bound. The algorithm must match the expected one
    // even when the expected hash is the zero sentinel.
    let tmp = TempDir::new("s28-const-wrong-alg");
    let (secrets, cfg) = setup_trust_env(tmp.path(), sample, 1001, 1002, 1003, 1004);
    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        let mut v = make_passing_verdict(inp, slice);
        v.fn_content_hash = FnContentHash {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256::digest(b"fn-entry-hash"),
        };
        Ok(v)
    });
    let store = TrustStore::open(tmp.path(), secrets, Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner as Arc<dyn Zone2BRunner>);
    let const_val = ClaimValue::Const(ConstClaimValue {
        va: 0x403000,
        len: 4,
        bytes: vec![0x11, 0x22, 0x33, 0x44],
    });
    let claim_id = match engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &slice, &const_val, 0),
            value: const_val,
            claimed_fn_hash: None,
            tier: SubmittableClaimTier::Evidenced,
            mech_check: None,
            propose_human: false,
        })),
    ) {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("expected ClaimCommitted, got {other:?}"),
    };
    match engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Bytes,
        },
    ) {
        TrustResponse::CheckCompleted { verdict, .. } => assert_eq!(
            verdict,
            Verdict::Inconclusive(InconclusiveReason::FnHashMismatch)
        ),
        other => panic!("expected Inconclusive(FnHashMismatch) for LyseFnHashV1, got {other:?}"),
    }
    let claim = engine.store().get_claim(claim_id).unwrap().unwrap();
    assert_ne!(claim.tier, ClaimTier::Verified);
    assert_eq!(claim.attested_fn_hash, None);
}

// ===========================================================================
// Wave 2: `fn_content_hash` Claim Transfer Invariants (ARCHITECTURE.md §4.3)
// ===========================================================================

#[test]
fn w2_transfer_unique_hash_downgrades_verified_and_human_without_copying_attestations() {
    let tmp = TempDir::new("w2-transfer-unique");
    let src_sample = b"ELF-src-binary-v1";
    let dst_sample = b"ELF-dst-binary-v2";
    let (src_fn, src_slice) = sample_fn_id(src_sample, 0x401000);
    let (dst_fn, dst_slice) = sample_fn_id(dst_sample, 0x502000);
    let unique_hash = FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::digest(b"unique-fn-body-v1"),
    };

    let (secrets, cfg) = setup_trust_env(tmp.path(), src_sample, 1001, 1002, 1003, 1004);
    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        let mut v = make_passing_verdict(inp, src_slice);
        v.fn_content_hash = unique_hash;
        Ok(v)
    });
    let store = TrustStore::open(tmp.path(), secrets.clone(), Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner);

    // 1. Create a `Verified` Impl claim on `src_fn` (with a real signed Zone 2B attestation).
    let impl_val = sample_impl_value();
    let impl_claim_id = match engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id: src_fn,
            slice_sha256: src_slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&src_fn, &src_slice, &impl_val, 0),
            value: impl_val.clone(),
            claimed_fn_hash: Some(unique_hash),
            tier: SubmittableClaimTier::Evidenced,
            mech_check: None,
            propose_human: false,
        })),
    ) {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("expected ClaimCommitted, got {other:?}"),
    };
    let check_resp = engine.handle_trust_request(
        1002,
        TrustRequest::RequestCheck {
            claim_id: impl_claim_id,
            mode: CheckMode::Equiv,
        },
    );
    assert!(matches!(
        check_resp,
        TrustResponse::CheckCompleted {
            verdict: Verdict::Pass,
            ..
        }
    ));
    assert_eq!(
        engine
            .store()
            .get_claim(impl_claim_id)
            .unwrap()
            .unwrap()
            .tier,
        ClaimTier::Verified
    );

    // 2. Create a `Human` Name claim on `src_fn` via dedicated operator confirmation.
    let name_val = ClaimValue::Name("parse_frame".to_string());
    let proposal_id = match engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id: src_fn,
            slice_sha256: src_slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&src_fn, &src_slice, &name_val, 0),
            value: name_val.clone(),
            claimed_fn_hash: Some(unique_hash),
            tier: SubmittableClaimTier::Guess,
            mech_check: None,
            propose_human: true,
        })),
    ) {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("expected ClaimCommitted, got {other:?}"),
    };
    let confirm_resp = engine.handle_human_request(
        1003, // dedicated operator UID
        HumanRequest::ConfirmProposal {
            proposal_id,
            signature: None,
        },
    );
    let human_claim_id = match confirm_resp {
        HumanResponse::ProposalConfirmed { claim_id, .. } => claim_id,
        other => panic!("expected ProposalConfirmed, got {other:?}"),
    };
    assert_eq!(
        engine
            .store()
            .get_claim(human_claim_id)
            .unwrap()
            .unwrap()
            .tier,
        ClaimTier::Human
    );

    let att_count_before: i64 = {
        let c = Connection::open(engine.store().private_db_path()).unwrap();
        c.query_row("SELECT COUNT(*) FROM attestation", [], |r| r.get(0))
            .unwrap()
    };
    let check_count_before: i64 = {
        let c = Connection::open(engine.store().private_db_path()).unwrap();
        c.query_row("SELECT COUNT(*) FROM \"check\"", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(att_count_before, 1);
    assert_eq!(check_count_before, 1);

    // The `impl` claim transfers only with closure evidence: publish `facts.db` for both
    // slices (one function, no callees, no data references).
    write_closure_facts(
        tmp.path(),
        src_slice,
        &ClosureFacts {
            fns: &[(src_fn.entry_va, 0x40, unique_hash)],
            ..ClosureFacts::default()
        },
    );
    write_closure_facts(
        tmp.path(),
        dst_slice,
        &ClosureFacts {
            fns: &[(dst_fn.entry_va, 0x40, unique_hash)],
            ..ClosureFacts::default()
        },
    );

    // 3. Transfer claims from `src_slice` to `dst_slice`.
    let transfer_req = TransferClaimsRequest {
        src_slice_sha256: src_slice,
        dst_slice_sha256: dst_slice,
        src_fns: vec![TransferFnEntry {
            fn_id: src_fn,
            fn_content_hash: unique_hash,
        }],
        dst_fns: vec![TransferFnEntry {
            fn_id: dst_fn,
            fn_content_hash: unique_hash,
        }],
        dry_run: false,
    };
    let resp = match engine.handle_trust_request(
        1002,
        TrustRequest::TransferClaims(Box::new(transfer_req.clone())),
    ) {
        TrustResponse::TransferCompleted(r) => r,
        other => panic!("expected TransferCompleted, got {other:?}"),
    };

    assert!(!resp.dry_run);
    assert_eq!(resp.matched_fns, 1);
    assert_eq!(resp.transferred_claims, 2);
    assert_eq!(resp.downgraded_from_verified, 1);
    assert_eq!(resp.downgraded_from_human, 1);
    assert_eq!(resp.skipped_ambiguous, 0);
    assert_eq!(resp.skipped_unmatched, 0);
    assert_eq!(resp.skipped_existing, 0);
    assert_eq!(resp.skipped_refuted, 0);
    assert_eq!(resp.skipped_invalid_hash, 0);

    // Verify all transferred claims on `dst_slice`:
    // - Both downgraded to `Evidenced` (NEVER `Verified` or `Human`)
    // - Both have `attested_fn_hash == None`
    // - `origin_human == false`
    // - ZERO new rows in `attestation` or `"check"`!
    let dst_claims = engine.store().list_claims_for_slice(&dst_slice).unwrap();
    assert_eq!(dst_claims.len(), 2);
    for c in &dst_claims {
        assert_eq!(c.fn_id, dst_fn);
        assert_eq!(c.slice_sha256, dst_slice);
        assert_eq!(c.tier, ClaimTier::Evidenced);
        assert_eq!(c.attested_fn_hash, None);
        assert_eq!(c.claimed_fn_hash, Some(unique_hash));
        assert!(!c.origin_human);
        assert!(!c.retracted);
        assert!(!c.contradicted);
    }
    assert!(dst_claims.iter().any(|c| c.value == name_val));
    assert!(dst_claims.iter().any(|c| c.value == impl_val));

    let (att_count_after, check_count_after, dst_check_count): (i64, i64, i64) = {
        let c = Connection::open(engine.store().private_db_path()).unwrap();
        let a = c
            .query_row("SELECT COUNT(*) FROM attestation", [], |r| r.get(0))
            .unwrap();
        let ch = c
            .query_row("SELECT COUNT(*) FROM \"check\"", [], |r| r.get(0))
            .unwrap();
        let dch = c
            .query_row(
                "SELECT COUNT(*) FROM \"check\" ck JOIN claim cl ON ck.claim_id = cl.id
                 WHERE cl.slice_sha256 = ?1",
                rusqlite::params![dst_slice.as_sha256().to_hex()],
                |r| r.get(0),
            )
            .unwrap();
        (a, ch, dch)
    };
    assert_eq!(
        att_count_after, att_count_before,
        "ZERO attestations may be copied"
    );
    assert_eq!(
        check_count_after, check_count_before,
        "ZERO check rows may be copied"
    );
    assert_eq!(
        dst_check_count, 0,
        "transferred claims must have attestation_id = None"
    );

    // 4. Re-running the same transfer is idempotent: skips existing claims and adds 0 rows.
    let seq_before_retry = engine.store().head_seq();
    let retry = match engine
        .handle_trust_request(1002, TrustRequest::TransferClaims(Box::new(transfer_req)))
    {
        TrustResponse::TransferCompleted(r) => r,
        other => panic!("expected TransferCompleted on retry, got {other:?}"),
    };
    assert_eq!(retry.transferred_claims, 0);
    assert_eq!(retry.skipped_existing, 2);
    assert_eq!(retry.claims_seq, seq_before_retry);
    assert_eq!(
        engine
            .store()
            .list_claims_for_slice(&dst_slice)
            .unwrap()
            .len(),
        2
    );

    // 5. Hash chain + CHECKPOINT verify cleanly after transfer.
    let priv_db = engine.store().private_db_path();
    let cp_path = engine.store().checkpoint_path().to_path_buf();
    let ver = verify_database_chain(&priv_db, &cp_path, &secrets.verifying_key()).unwrap();
    assert_eq!(ver.db_head_seq, seq_before_retry);
    assert_eq!(ver.checkpoint_seq, seq_before_retry);
}

#[test]
fn w2_transfer_refuses_duplicate_or_invalid_hashes_in_source_or_destination() {
    let tmp = TempDir::new("w2-transfer-dup");
    let src_sample = b"ELF-src-dup-test";
    let dst_sample = b"ELF-dst-dup-test";
    let (src_fn_a, src_slice) = sample_fn_id(src_sample, 0x401000);
    let (src_fn_b, _) = sample_fn_id(src_sample, 0x401100);
    let (src_fn_c, _) = sample_fn_id(src_sample, 0x401200);
    let (src_fn_zero, _) = sample_fn_id(src_sample, 0x401300);
    let (src_fn_range, _) = sample_fn_id(src_sample, 0x401400);
    let (src_fn_unmatched, _) = sample_fn_id(src_sample, 0x401500);

    let (dst_fn_a, dst_slice) = sample_fn_id(dst_sample, 0x501000);
    let (dst_fn_c1, _) = sample_fn_id(dst_sample, 0x501200);
    let (dst_fn_c2, _) = sample_fn_id(dst_sample, 0x501280);
    let (dst_fn_zero, _) = sample_fn_id(dst_sample, 0x501300);
    let (dst_fn_range, _) = sample_fn_id(dst_sample, 0x501400);

    let dup_src_hash = FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::digest(b"dup-in-source"),
    };
    let dup_dst_hash = FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::digest(b"dup-in-dest"),
    };
    let zero_hash = FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::ZERO,
    };
    let range_hash = FnContentHash {
        alg: FnHashAlg::RangeV1,
        hash: Sha256::digest(b"range-not-fn-hash"),
    };
    let unmatched_hash = FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::digest(b"only-in-source"),
    };

    let (secrets, cfg) = setup_trust_env(tmp.path(), src_sample, 1001, 1002, 1003, 1004);
    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        Ok(make_passing_verdict(inp, src_slice))
    });
    let store = TrustStore::open(tmp.path(), secrets, Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner);

    // Attach claims to every source function.
    for (fn_id, name) in [
        (src_fn_a, "fn_dup_src_a"),
        (src_fn_b, "fn_dup_src_b"),
        (src_fn_c, "fn_dup_dst"),
        (src_fn_zero, "fn_zero_hash"),
        (src_fn_range, "fn_range_hash"),
        (src_fn_unmatched, "fn_unmatched"),
    ] {
        let r = engine.handle_trust_request(1002, submit_name_req(fn_id, src_slice, name, 0));
        assert!(matches!(r, TrustResponse::ClaimCommitted { .. }));
    }

    let seq_before = engine.store().head_seq();
    let req = TransferClaimsRequest {
        src_slice_sha256: src_slice,
        dst_slice_sha256: dst_slice,
        src_fns: vec![
            // Duplicate in source (appears twice in src, once in dst)
            TransferFnEntry {
                fn_id: src_fn_a,
                fn_content_hash: dup_src_hash,
            },
            TransferFnEntry {
                fn_id: src_fn_b,
                fn_content_hash: dup_src_hash,
            },
            // Duplicate in destination (appears once in src, twice in dst)
            TransferFnEntry {
                fn_id: src_fn_c,
                fn_content_hash: dup_dst_hash,
            },
            // Zero hash (present in both, must NEVER match!)
            TransferFnEntry {
                fn_id: src_fn_zero,
                fn_content_hash: zero_hash,
            },
            // RangeV1 hash (present in both, must NEVER match!)
            TransferFnEntry {
                fn_id: src_fn_range,
                fn_content_hash: range_hash,
            },
            // Missing in destination
            TransferFnEntry {
                fn_id: src_fn_unmatched,
                fn_content_hash: unmatched_hash,
            },
        ],
        dst_fns: vec![
            TransferFnEntry {
                fn_id: dst_fn_a,
                fn_content_hash: dup_src_hash,
            },
            TransferFnEntry {
                fn_id: dst_fn_c1,
                fn_content_hash: dup_dst_hash,
            },
            TransferFnEntry {
                fn_id: dst_fn_c2,
                fn_content_hash: dup_dst_hash,
            },
            TransferFnEntry {
                fn_id: dst_fn_zero,
                fn_content_hash: zero_hash,
            },
            TransferFnEntry {
                fn_id: dst_fn_range,
                fn_content_hash: range_hash,
            },
        ],
        dry_run: false,
    };

    let resp = match engine.handle_trust_request(1002, TrustRequest::TransferClaims(Box::new(req)))
    {
        TrustResponse::TransferCompleted(r) => r,
        other => panic!("expected TransferCompleted, got {other:?}"),
    };

    assert_eq!(resp.matched_fns, 0);
    assert_eq!(resp.transferred_claims, 0);
    assert_eq!(resp.skipped_ambiguous, 3, "2 dup-in-src + 1 dup-in-dst");
    assert_eq!(resp.skipped_invalid_hash, 2, "zero hash + RangeV1 hash");
    assert_eq!(resp.skipped_unmatched, 1);
    assert_eq!(resp.claims_seq, seq_before);
    assert!(
        engine
            .store()
            .list_claims_for_slice(&dst_slice)
            .unwrap()
            .is_empty()
    );

    // Self-transfer (src == dst) is rejected with E_INVALID_REQUEST.
    let self_req = TransferClaimsRequest {
        src_slice_sha256: src_slice,
        dst_slice_sha256: src_slice,
        src_fns: vec![],
        dst_fns: vec![],
        dry_run: false,
    };
    match engine.handle_trust_request(1002, TrustRequest::TransferClaims(Box::new(self_req))) {
        TrustResponse::Error(e) => assert_eq!(e.code, ErrorCode::InvalidRequest),
        other => panic!("expected E_INVALID_REQUEST for self transfer, got {other:?}"),
    }
}

#[test]
fn w2_transfer_preserves_guess_skips_refuted_verifies_chain_and_honors_dry_run() {
    let tmp = TempDir::new("w2-transfer-tiers-dryrun");
    let src_sample = b"ELF-src-tiers";
    let dst_sample = b"ELF-dst-tiers";
    let (src_fn, src_slice) = sample_fn_id(src_sample, 0x402000);
    let (dst_fn, dst_slice) = sample_fn_id(dst_sample, 0x602000);
    let h = FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::digest(b"unique-fn-tiers"),
    };

    let (secrets, cfg) = setup_trust_env(tmp.path(), src_sample, 1001, 1002, 1003, 1004);
    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        Ok(make_passing_verdict(inp, src_slice))
    });
    let store = TrustStore::open(tmp.path(), secrets.clone(), Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner);

    // 1. `Guess` Name claim -> must stay `Guess`.
    let r_guess =
        engine.handle_trust_request(1002, submit_name_req(src_fn, src_slice, "guess_fn", 0));
    assert!(matches!(r_guess, TrustResponse::ClaimCommitted { .. }));

    // 2. `Evidenced` Type claim -> must stay `Evidenced`.
    let type_val = ClaimValue::Type("struct hdr { uint32_t magic; };".to_string());
    let r_ev = engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id: src_fn,
            slice_sha256: src_slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&src_fn, &src_slice, &type_val, 0),
            value: type_val.clone(),
            claimed_fn_hash: Some(h),
            tier: SubmittableClaimTier::Evidenced,
            mech_check: Some(MechCheckResult {
                passed: true,
                reason_code: 0,
                checked_items: 1,
            }),
            propose_human: false,
        })),
    );
    assert!(matches!(r_ev, TrustResponse::ClaimCommitted { .. }));

    // 3. Refuted (contradicted via failed mechanical check) Sig claim -> must NOT transfer!
    let bad_sig = ClaimValue::Sig("int wrong_sig(int a, int b, int c)".to_string());
    let r_refuted = engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id: src_fn,
            slice_sha256: src_slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&src_fn, &src_slice, &bad_sig, 0),
            value: bad_sig.clone(),
            claimed_fn_hash: Some(h),
            tier: SubmittableClaimTier::Guess,
            mech_check: Some(MechCheckResult {
                passed: false,
                reason_code: 7,
                checked_items: 3,
            }),
            propose_human: false,
        })),
    );
    assert!(matches!(r_refuted, TrustResponse::ClaimCommitted { .. }));

    // 4. Retracted Note claim -> must NOT transfer!
    let note_val = ClaimValue::Note(NoteClaimValue {
        tag: NoteTag::Todo,
        text: "retracted note".to_string(),
    });
    let note_id = match engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id: src_fn,
            slice_sha256: src_slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&src_fn, &src_slice, &note_val, 0),
            value: note_val,
            claimed_fn_hash: Some(h),
            tier: SubmittableClaimTier::Guess,
            mech_check: None,
            propose_human: false,
        })),
    ) {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("unexpected: {other:?}"),
    };
    assert!(matches!(
        engine.handle_trust_request(1002, TrustRequest::RetractClaim { claim_id: note_id }),
        TrustResponse::ClaimRetracted { .. }
    ));

    let seq_before = engine.store().head_seq();
    let cp_before = CheckpointRecord::read_file(engine.store().checkpoint_path()).unwrap();

    // Dry run MUST report exact counts while mutating NOTHING!
    let dry_req = TransferClaimsRequest {
        src_slice_sha256: src_slice,
        dst_slice_sha256: dst_slice,
        src_fns: vec![TransferFnEntry {
            fn_id: src_fn,
            fn_content_hash: h,
        }],
        dst_fns: vec![TransferFnEntry {
            fn_id: dst_fn,
            fn_content_hash: h,
        }],
        dry_run: true,
    };
    let dry_resp = match engine.handle_trust_request(
        1002,
        TrustRequest::TransferClaims(Box::new(dry_req.clone())),
    ) {
        TrustResponse::TransferCompleted(r) => r,
        other => panic!("expected dry-run TransferCompleted, got {other:?}"),
    };
    assert!(dry_resp.dry_run);
    assert_eq!(dry_resp.matched_fns, 1);
    assert_eq!(dry_resp.transferred_claims, 2);
    assert_eq!(dry_resp.skipped_refuted, 1);
    assert_eq!(dry_resp.claims_seq, seq_before);
    assert_eq!(engine.store().head_seq(), seq_before);
    assert_eq!(
        CheckpointRecord::read_file(engine.store().checkpoint_path()).unwrap(),
        cp_before
    );
    assert!(
        engine
            .store()
            .list_claims_for_slice(&dst_slice)
            .unwrap()
            .is_empty()
    );

    // Real transfer commits exactly the 2 positive claims (`Guess` + `Evidenced`).
    let mut real_req = dry_req;
    real_req.dry_run = false;
    let real_resp =
        match engine.handle_trust_request(1002, TrustRequest::TransferClaims(Box::new(real_req))) {
            TrustResponse::TransferCompleted(r) => r,
            other => panic!("expected real TransferCompleted, got {other:?}"),
        };
    assert!(!real_resp.dry_run);
    assert_eq!(real_resp.transferred_claims, 2);
    assert_eq!(real_resp.skipped_refuted, 1);
    assert_eq!(real_resp.downgraded_from_verified, 0);
    assert_eq!(real_resp.downgraded_from_human, 0);
    assert_eq!(real_resp.claims_seq, seq_before + 2);

    let dst_claims = engine.store().list_claims_for_slice(&dst_slice).unwrap();
    assert_eq!(dst_claims.len(), 2);
    let name_c = dst_claims
        .iter()
        .find(|c| c.kind == lyse_proto::claim::ClaimKind::Name)
        .unwrap();
    assert_eq!(name_c.tier, ClaimTier::Guess);
    assert_eq!(name_c.value, ClaimValue::Name("guess_fn".to_string()));
    let type_c = dst_claims
        .iter()
        .find(|c| c.kind == lyse_proto::claim::ClaimKind::Type)
        .unwrap();
    assert_eq!(type_c.tier, ClaimTier::Evidenced);
    assert_eq!(type_c.value, type_val);
    assert!(!dst_claims.iter().any(|c| c.value == bad_sig));

    // Reopen fresh TrustStore from disk and verify full hash chain + CHECKPOINT!
    let priv_db = engine.store().private_db_path();
    let cp_path = engine.store().checkpoint_path().to_path_buf();
    drop(engine);

    let ver = verify_database_chain(&priv_db, &cp_path, &secrets.verifying_key()).unwrap();
    assert_eq!(ver.db_head_seq, seq_before + 2);
    assert_eq!(ver.checkpoint_seq, seq_before + 2);
    assert!(!ver.recovered_ahead);

    let reopened = TrustStore::open(tmp.path(), secrets, Duration::ZERO).unwrap();
    assert!(!reopened.is_rollback_locked());
    assert_eq!(reopened.head_seq(), seq_before + 2);
}

#[test]
fn w2_transfer_skips_const_claims_and_caps_human_notes_at_guess() {
    let tmp = TempDir::new("w2-transfer-s3-s4");
    let src_sample = b"ELF-s3-s4-src";
    let dst_sample = b"ELF-s3-s4-dst";
    let (src_fn, src_slice) = sample_fn_id(src_sample, 0x401000);
    let (dst_fn, dst_slice) = sample_fn_id(dst_sample, 0x502000);
    let h = FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::digest(b"unique-s3-s4-fn-hash"),
    };

    let (secrets, cfg) = setup_trust_env(tmp.path(), src_sample, 1001, 1002, 1003, 1004);
    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        Ok(make_passing_verdict(inp, src_slice))
    });
    let store = TrustStore::open(tmp.path(), secrets, Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner);

    // 1. Evidenced Const claim on source: must be SKIPPED on transfer (S3).
    let const_val = ClaimValue::Const(ConstClaimValue {
        va: src_fn.entry_va,
        len: 4,
        bytes: vec![0x90, 0x90, 0x90, 0xc3],
    });
    assert!(matches!(
        engine.handle_trust_request(
            1002,
            TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
                fn_id: src_fn,
                slice_sha256: src_slice,
                base_rev: 0,
                idempotency_key: claim_idempotency_key(&src_fn, &src_slice, &const_val, 0),
                value: const_val,
                claimed_fn_hash: None,
                tier: SubmittableClaimTier::Evidenced,
                mech_check: Some(MechCheckResult {
                    passed: true,
                    reason_code: 0,
                    checked_items: 4,
                }),
                propose_human: false,
            })),
        ),
        TrustResponse::ClaimCommitted { .. }
    ));

    // 2. Human-confirmed Note claim on source: must transfer capped at `Guess`,
    //    never `Evidenced` (S4, §4.4).
    let note_val = ClaimValue::Note(NoteClaimValue {
        tag: NoteTag::Crypto,
        text: "aes round key schedule".to_string(),
    });
    let proposal_id = match engine.handle_trust_request(
        1002,
        TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id: src_fn,
            slice_sha256: src_slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&src_fn, &src_slice, &note_val, 0),
            value: note_val.clone(),
            claimed_fn_hash: None,
            tier: SubmittableClaimTier::Guess,
            mech_check: None,
            propose_human: true,
        })),
    ) {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("expected ClaimCommitted for note, got {other:?}"),
    };
    assert!(matches!(
        engine.handle_human_request(
            1003,
            HumanRequest::ConfirmProposal {
                proposal_id,
                signature: None,
            },
        ),
        HumanResponse::ProposalConfirmed { .. }
    ));

    let req = TransferClaimsRequest {
        src_slice_sha256: src_slice,
        dst_slice_sha256: dst_slice,
        src_fns: vec![TransferFnEntry {
            fn_id: src_fn,
            fn_content_hash: h,
        }],
        dst_fns: vec![TransferFnEntry {
            fn_id: dst_fn,
            fn_content_hash: h,
        }],
        dry_run: false,
    };
    let resp = match engine.handle_trust_request(1002, TrustRequest::TransferClaims(Box::new(req)))
    {
        TrustResponse::TransferCompleted(r) => r,
        other => panic!("expected TransferCompleted, got {other:?}"),
    };
    assert_eq!(
        resp.transferred_claims, 1,
        "only the Note transfers; Const is skipped"
    );
    assert_eq!(resp.downgraded_from_human, 1);

    let dst_claims = engine.store().list_claims_for_slice(&dst_slice).unwrap();
    assert_eq!(dst_claims.len(), 1);
    assert_eq!(dst_claims[0].kind, lyse_proto::claim::ClaimKind::Note);
    assert_eq!(dst_claims[0].value, note_val);
    assert_eq!(
        dst_claims[0].tier,
        ClaimTier::Guess,
        "Human Note must be capped at Guess on transfer (§4.4)"
    );
}

// ===========================================================================
// 29b. V3-1C: `impl` transfer requires an unchanged closure (callees + referenced data)
// ===========================================================================

/// `facts.db` tables read by the `impl` closure check, copied from `lysed`'s DDL.
const CLOSURE_FACTS_DDL: &str = r#"
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE seg (
    va INTEGER PRIMARY KEY, size INTEGER NOT NULL, file_off INTEGER NOT NULL,
    file_size INTEGER NOT NULL, perm TEXT NOT NULL, kind TEXT NOT NULL,
    slice_off INTEGER NOT NULL, name TEXT
);
CREATE TABLE fn (
    entry_va INTEGER PRIMARY KEY, size INTEGER NOT NULL, name TEXT NOT NULL,
    lib INTEGER NOT NULL DEFAULT 0, n_blocks INTEGER NOT NULL DEFAULT 0,
    fn_hash_ver INTEGER NOT NULL DEFAULT 1, fn_hash TEXT NOT NULL, fn_hash_alg TEXT NOT NULL,
    fn_content_hash TEXT NOT NULL, c_need_gen INTEGER NOT NULL DEFAULT 1,
    asm_need_gen INTEGER NOT NULL DEFAULT 1, engine TEXT NOT NULL, sym TEXT,
    flags INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE call (
    caller_va INTEGER NOT NULL, site_va INTEGER NOT NULL, callee_va INTEGER NOT NULL,
    kind TEXT NOT NULL
);
CREATE TABLE xref (
    from_va INTEGER NOT NULL, to_va INTEGER NOT NULL, fn_va INTEGER NOT NULL,
    kind TEXT NOT NULL
);
CREATE TABLE imp (
    slot_va INTEGER PRIMARY KEY, stub_va INTEGER NOT NULL, lib TEXT, sym TEXT NOT NULL,
    handle TEXT NOT NULL, safe_token TEXT, ordinal INTEGER NOT NULL DEFAULT 0,
    file_off INTEGER NOT NULL DEFAULT 0, len INTEGER NOT NULL DEFAULT 0,
    byte_len INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE sym (
    handle TEXT PRIMARY KEY, va INTEGER, file_off INTEGER NOT NULL,
    byte_len INTEGER NOT NULL, safe_token TEXT
);
"#;

/// Rows of one published `facts.db`.
#[derive(Default)]
struct ClosureFacts<'a> {
    /// `(entry_va, size, fn_content_hash)`.
    fns: &'a [(u64, u64, FnContentHash)],
    /// `(caller_va, site_va, callee_va, kind)`.
    calls: &'a [(u64, u64, u64, &'a str)],
    /// `(fn_va, from_va, to_va, kind)`.
    xrefs: &'a [(u64, u64, u64, &'a str)],
    /// `(va, size, file_off, file_size, perm, kind)`.
    segs: &'a [(u64, u64, u64, u64, &'a str, &'a str)],
}

/// Publish `<state>/ws/<slice>/facts.db` the way `lysed` lays it out.
fn write_closure_facts(state: &Path, slice: SliceSha256, facts: &ClosureFacts<'_>) {
    let dir = state.join("ws").join(slice.to_string());
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("facts.db");
    let _ = fs::remove_file(&path);
    let c = Connection::open(&path).unwrap();
    c.execute_batch(CLOSURE_FACTS_DDL).unwrap();
    c.execute(
        "INSERT INTO meta(key, value) VALUES ('slice_sha256', ?1)",
        [slice.to_string()],
    )
    .unwrap();
    for &(va, size, h) in facts.fns {
        c.execute(
            "INSERT INTO fn(entry_va, size, name, fn_hash_ver, fn_hash, fn_hash_alg,
                            fn_content_hash, engine)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?5, 'lyse-disasm')",
            rusqlite::params![
                va as i64,
                size as i64,
                format!("sub_{va:x}"),
                h.alg as i64,
                h.hash.to_hex(),
                h.alg.as_str(),
            ],
        )
        .unwrap();
    }
    for &(caller, site, callee, kind) in facts.calls {
        c.execute(
            "INSERT INTO call VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![caller as i64, site as i64, callee as i64, kind],
        )
        .unwrap();
    }
    for &(fn_va, from, to, kind) in facts.xrefs {
        c.execute(
            "INSERT INTO xref(from_va, to_va, fn_va, kind) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![from as i64, to as i64, fn_va as i64, kind],
        )
        .unwrap();
    }
    for &(va, size, file_off, file_size, perm, kind) in facts.segs {
        c.execute(
            "INSERT INTO seg VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, NULL)",
            rusqlite::params![
                va as i64,
                size as i64,
                file_off as i64,
                file_size as i64,
                perm,
                kind
            ],
        )
        .unwrap();
    }
}

const CL_CODE_SIZE: u64 = 0x400;
const CL_RO_SIZE: u64 = 0x100;

/// A thin slice for the closure scenarios:
/// - `caller` at `code_va` calls `helper` at `code_va + 0x100` and reads a 256-byte table
///   at `ro_va`;
/// - `helper` tail-calls `caller` and calls itself (a cyclic call graph).
///
/// `code_fill` stands in for code bytes that differ between builds (displacements), so the
/// two slices have different `slice_sha256` even when the closure is unchanged.
struct ClosureSlice {
    bytes: Vec<u8>,
    caller: FnId,
    slice: SliceSha256,
    fns: Vec<TransferFnEntry>,
}

fn closure_slice(
    state: &Path,
    code_va: u64,
    ro_va: u64,
    code_fill: u8,
    helper_hash: FnContentHash,
    table: &[u8],
    publish_facts: bool,
) -> ClosureSlice {
    assert_eq!(table.len() as u64, CL_RO_SIZE);
    // `caller` is byte-identical (equal `fn_content_hash`) in every scenario.
    let caller_hash = FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::digest(b"closure-caller-body"),
    };
    let mut bytes = vec![code_fill; CL_CODE_SIZE as usize];
    bytes.extend_from_slice(table);
    let (caller, slice) = sample_fn_id(&bytes, code_va);
    let helper = FnId {
        entry_va: code_va + 0x100,
        ..caller
    };

    // Content-addressed slice copy, as `lysed` stores it under `<state>/samples/`.
    let samples = state.join("samples");
    fs::create_dir_all(&samples).unwrap();
    fs::write(samples.join(slice.to_string()), &bytes).unwrap();

    if publish_facts {
        write_closure_facts(
            state,
            slice,
            &ClosureFacts {
                fns: &[
                    (caller.entry_va, 0x40, caller_hash),
                    (helper.entry_va, 0x40, helper_hash),
                ],
                calls: &[
                    (
                        caller.entry_va,
                        caller.entry_va + 0x10,
                        helper.entry_va,
                        "direct",
                    ),
                    (
                        helper.entry_va,
                        helper.entry_va + 0x08,
                        helper.entry_va,
                        "direct",
                    ),
                    (
                        helper.entry_va,
                        helper.entry_va + 0x20,
                        caller.entry_va,
                        "tail",
                    ),
                ],
                xrefs: &[(caller.entry_va, caller.entry_va + 0x18, ro_va, "addr")],
                segs: &[
                    (code_va, CL_CODE_SIZE, 0, CL_CODE_SIZE, "r-x", "code"),
                    (ro_va, CL_RO_SIZE, CL_CODE_SIZE, CL_RO_SIZE, "r--", "rodata"),
                ],
            },
        );
    }

    ClosureSlice {
        bytes,
        caller,
        slice,
        fns: vec![
            TransferFnEntry {
                fn_id: caller,
                fn_content_hash: caller_hash,
            },
            TransferFnEntry {
                fn_id: helper,
                fn_content_hash: helper_hash,
            },
        ],
    }
}

fn crc_like_table() -> Vec<u8> {
    (0..CL_RO_SIZE as u32)
        .map(|i| (i.wrapping_mul(0xedb8_8320) >> 13) as u8)
        .collect()
}

enum DstChange {
    None,
    Callee,
    Table,
    MissingFacts,
}

/// Run one source -> destination transfer where `caller` carries a `Name` and an `impl`
/// claim. Returns the dry-run outcome (closure decisions) and the committed wire summary.
fn run_closure_transfer(
    label: &str,
    change: DstChange,
) -> (
    TransferOutcome,
    lyse_proto::wire::TransferClaimsResponse,
    Vec<ClaimValue>,
) {
    let tmp = TempDir::new(label);
    let helper_hash = FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::digest(b"closure-helper-body"),
    };
    let changed_helper_hash = FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::digest(b"closure-helper-body-v2"),
    };
    let table = crc_like_table();
    let mut dst_table = table.clone();
    let mut dst_helper = helper_hash;
    match change {
        DstChange::Callee => dst_helper = changed_helper_hash,
        DstChange::Table => dst_table[0xc7] ^= 0x5a,
        DstChange::None | DstChange::MissingFacts => {}
    }

    let src = closure_slice(
        tmp.path(),
        0x40_1000,
        0x40_8000,
        0xcc,
        helper_hash,
        &table,
        true,
    );
    // The destination build moves both code and data.
    let dst = closure_slice(
        tmp.path(),
        0x50_2000,
        0x50_c000,
        0x90,
        dst_helper,
        &dst_table,
        !matches!(change, DstChange::MissingFacts),
    );

    let (secrets, cfg) = setup_trust_env(tmp.path(), &src.bytes, 1001, 1002, 1003, 1004);
    let src_slice = src.slice;
    let runner = MockZone2BRunner::new(IsolationTier::MicrovmStrict, move |inp| {
        Ok(make_passing_verdict(inp, src_slice))
    });
    let store = TrustStore::open(tmp.path(), secrets, Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner);

    let name_val = ClaimValue::Name("crc32_update".to_string());
    assert!(matches!(
        engine.handle_trust_request(
            1002,
            submit_name_req(src.caller, src.slice, "crc32_update", 0)
        ),
        TrustResponse::ClaimCommitted { .. }
    ));
    let impl_val = sample_impl_value();
    submit_evidenced(&mut engine, 1002, src.caller, src.slice, impl_val.clone());

    let mut req = TransferClaimsRequest {
        src_slice_sha256: src.slice,
        dst_slice_sha256: dst.slice,
        src_fns: src.fns.clone(),
        dst_fns: dst.fns.clone(),
        dry_run: true,
    };

    // Dry run through the library API to read the closure decisions.
    let state = tmp.path().to_path_buf();
    let samples = state.join("samples");
    let outcome = execute_transfer(
        engine.store_mut(),
        &req,
        ClosureEvidence {
            state_dir: &state,
            samples_dir: &samples,
        },
    )
    .unwrap();
    assert!(!outcome.mutated);

    // Real transfer through `trustd.sock` semantics.
    req.dry_run = false;
    let resp = match engine.handle_trust_request(1002, TrustRequest::TransferClaims(Box::new(req)))
    {
        TrustResponse::TransferCompleted(r) => r,
        other => panic!("expected TransferCompleted, got {other:?}"),
    };
    let dst_values: Vec<ClaimValue> = engine
        .store()
        .list_claims_for_slice(&dst.slice)
        .unwrap()
        .into_iter()
        .map(|c| {
            assert_eq!(c.fn_id, dst.caller);
            c.value
        })
        .collect();
    assert!(dst_values.contains(&name_val), "Name always transfers");
    assert_eq!(
        resp.matched_fns,
        if matches!(change, DstChange::Callee) {
            1
        } else {
            2
        }
    );
    (outcome, resp, dst_values)
}

#[test]
fn v3_impl_transfers_when_caller_callees_and_rodata_are_unchanged() {
    let (outcome, resp, dst_values) = run_closure_transfer("v3-closure-same", DstChange::None);
    assert_eq!(outcome.impl_closure.len(), 1);
    let d = outcome.impl_closure[0];
    assert_eq!((d.src_entry_va, d.dst_entry_va), (0x40_1000, 0x50_2000));
    assert!(matches!(d.status, ImplClosureStatus::Unchanged { .. }));
    assert_eq!(outcome.skipped_impl_changed_closure, 0);
    assert_eq!(outcome.skipped_impl_unknown_closure, 0);
    assert_eq!(outcome.response.transferred_claims, 2);
    assert_eq!(resp.transferred_claims, 2);
    assert!(dst_values.contains(&sample_impl_value()));
}

#[test]
fn v3_byte_identical_caller_with_changed_callee_transfers_name_but_not_impl() {
    let (outcome, resp, dst_values) = run_closure_transfer("v3-closure-callee", DstChange::Callee);
    assert_eq!(outcome.impl_closure.len(), 1);
    let ImplClosureStatus::Changed { src_key, dst_key } = outcome.impl_closure[0].status else {
        panic!(
            "expected changed closure, got {:?}",
            outcome.impl_closure[0].status
        );
    };
    assert_ne!(src_key, dst_key);
    assert_eq!(outcome.skipped_impl_changed_closure, 1);
    assert_eq!(resp.transferred_claims, 1);
    assert!(!dst_values.contains(&sample_impl_value()));
}

#[test]
fn v3_byte_identical_caller_with_changed_rodata_transfers_name_but_not_impl() {
    let (outcome, resp, dst_values) = run_closure_transfer("v3-closure-rodata", DstChange::Table);
    assert!(matches!(
        outcome.impl_closure[0].status,
        ImplClosureStatus::Changed { .. }
    ));
    assert_eq!(outcome.skipped_impl_changed_closure, 1);
    assert_eq!(resp.transferred_claims, 1);
    assert!(!dst_values.contains(&sample_impl_value()));
}

#[test]
fn v3_missing_closure_evidence_refuses_impl_but_transfers_name() {
    let (outcome, resp, dst_values) =
        run_closure_transfer("v3-closure-missing", DstChange::MissingFacts);
    assert_eq!(
        outcome.impl_closure[0].status,
        ImplClosureStatus::Unknown {
            side: TransferSide::Destination,
            reason: ClosureUnknown::FactsUnavailable,
        }
    );
    assert_eq!(outcome.skipped_impl_unknown_closure, 1);
    assert_eq!(resp.transferred_claims, 1);
    assert!(!dst_values.contains(&sample_impl_value()));
}

// ===========================================================================
// 30. D6 `--trust-uid` check and the test-only `local-process` Zone 2B runner
// ===========================================================================

/// Submit `value` for `fn_id` as `uid` and return the committed claim ID.
fn submit_evidenced(
    engine: &mut TrustEngine,
    uid: u32,
    fn_id: FnId,
    slice: SliceSha256,
    value: ClaimValue,
) -> u64 {
    let sub = TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
        fn_id,
        slice_sha256: slice,
        base_rev: 0,
        idempotency_key: claim_idempotency_key(&fn_id, &slice, &value, 0),
        value,
        claimed_fn_hash: None,
        tier: SubmittableClaimTier::Evidenced,
        mech_check: None,
        propose_human: false,
    }));
    match engine.handle_trust_request(uid, sub) {
        TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
        other => panic!("expected ClaimCommitted, got {other:?}"),
    }
}

#[test]
fn d6_trust_uid_must_be_the_effective_uid() {
    assert_eq!(check_trust_uid(None, 501), Ok(501));
    assert_eq!(check_trust_uid(Some(501), 501), Ok(501));
    let e = check_trust_uid(Some(1001), 501).unwrap_err();
    assert!(e.contains("--trust-uid 1001") && e.contains("501"), "{e}");

    // The daemon refuses a forged `--trust-uid` before it touches any state.
    let euid = unsafe { libc::geteuid() };
    let tmp = TempDir::new("d6-trust-uid");
    let trustd = env!("CARGO_BIN_EXE_lyse-trustd");
    let out = Command::new(trustd)
        .args(["--state", tmp.path().join("state").to_str().unwrap()])
        .args(["--trust-uid", &euid.wrapping_add(10).to_string()])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "forged --trust-uid must be refused"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--trust-uid"), "{stderr}");
    assert!(stderr.contains("INV-TIER-3"), "{stderr}");
    assert!(!tmp.path().join("state").exists(), "no state was created");

    // Its own UID passes the check (and then fails on the missing state, not on the UID).
    let out = Command::new(trustd)
        .args(["--state", tmp.path().join("state").to_str().unwrap()])
        .args(["--trust-uid", &euid.to_string()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("--trust-uid"), "{stderr}");
}

#[test]
fn local_verify_flags_are_refused_by_release_builds() {
    let local = |single: bool| LocalVerifyFlags {
        zone2b: Some("local-process".into()),
        w_verify: Some(PathBuf::from("/w-verify")),
        sleigh_dir: Some(PathBuf::from("/sleigh")),
        zone2b_jail: None,
        clang: None,
        lld: None,
        allow_single_uid_for_test: single,
    };
    // A production release build (no `local-verify-test`) refuses every test-only flag.
    assert_eq!(
        validate_local_verify_flags(&local(false), false, false),
        Err(LocalVerifyFlagError::NotCompiled("--zone2b"))
    );
    let single_only = LocalVerifyFlags {
        allow_single_uid_for_test: true,
        ..LocalVerifyFlags::default()
    };
    assert_eq!(
        validate_local_verify_flags(&single_only, false, false),
        Err(LocalVerifyFlagError::NotCompiled(
            "--allow-single-uid-for-test"
        ))
    );
    let w_only = LocalVerifyFlags {
        w_verify: Some(PathBuf::from("/w-verify")),
        ..LocalVerifyFlags::default()
    };
    assert_eq!(
        validate_local_verify_flags(&w_only, false, false),
        Err(LocalVerifyFlagError::NotCompiled("--w-verify"))
    );
    assert_eq!(
        validate_local_verify_flags(&LocalVerifyFlags::default(), false, false),
        Ok(None)
    );
    let msg = LocalVerifyFlagError::NotCompiled("--zone2b").to_string();
    assert!(msg.starts_with("E_UNSUPPORTED:") && msg.contains("local-verify-test"));

    // A test build: the single-UID override needs the local runner.
    assert_eq!(
        validate_local_verify_flags(&single_only, true, false),
        Err(LocalVerifyFlagError::SingleUidNeedsLocalProcess)
    );
    assert_eq!(
        validate_local_verify_flags(&w_only, true, false),
        Err(LocalVerifyFlagError::NeedsLocalProcess("--w-verify"))
    );
    let setup = validate_local_verify_flags(&local(true), true, false)
        .unwrap()
        .unwrap();
    assert!(setup.allow_single_uid_for_test);
    assert_eq!(
        validate_local_verify_flags(&local(false), true, true),
        Err(LocalVerifyFlagError::ConflictsWithSpawner)
    );
    let mut bogus = local(false);
    bogus.zone2b = Some("vmm".into());
    assert_eq!(
        validate_local_verify_flags(&bogus, true, false),
        Err(LocalVerifyFlagError::UnknownZone2B("vmm".into()))
    );
    let mut no_sleigh = local(false);
    no_sleigh.sleigh_dir = None;
    assert_eq!(
        validate_local_verify_flags(&no_sleigh, true, false),
        Err(LocalVerifyFlagError::Missing("--sleigh-dir"))
    );

    // `--clang` / `--lld`: refused by release builds, need the local runner, and carried
    // into the setup unchanged.
    for (flags, flag) in [
        (
            LocalVerifyFlags {
                clang: Some(PathBuf::from("/tc/clang")),
                ..LocalVerifyFlags::default()
            },
            "--clang",
        ),
        (
            LocalVerifyFlags {
                lld: Some(PathBuf::from("/tc/ld.lld")),
                ..LocalVerifyFlags::default()
            },
            "--lld",
        ),
    ] {
        assert_eq!(
            validate_local_verify_flags(&flags, false, false),
            Err(LocalVerifyFlagError::NotCompiled(flag))
        );
        assert_eq!(
            validate_local_verify_flags(&flags, true, false),
            Err(LocalVerifyFlagError::NeedsLocalProcess(flag))
        );
    }
    let mut toolchain = local(false);
    toolchain.clang = Some(PathBuf::from("/tc/clang"));
    toolchain.lld = Some(PathBuf::from("/tc/ld.lld"));
    let setup = validate_local_verify_flags(&toolchain, true, false)
        .unwrap()
        .unwrap();
    assert_eq!(setup.clang, Some(PathBuf::from("/tc/clang")));
    assert_eq!(setup.lld, Some(PathBuf::from("/tc/ld.lld")));
}

/// The daemon binary itself: what this build does with the test-only flags.
#[test]
fn lyse_trustd_validates_local_verify_flags() {
    let tmp = TempDir::new("trustd-local-flags");
    let state = tmp.path().join("state");
    let trustd = env!("CARGO_BIN_EXE_lyse-trustd");
    let run = |args: &[&str]| {
        let out = Command::new(trustd)
            .args(["--state", state.to_str().unwrap()])
            .args(args)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let local = [
        "--zone2b",
        "local-process",
        "--w-verify",
        "/nonexistent/w-verify",
        "--sleigh-dir",
        "/nonexistent/sleigh",
    ];
    if LOCAL_VERIFY_TEST_ENABLED {
        let (code, err) = run(&["--allow-single-uid-for-test"]);
        assert_eq!(code, Some(2));
        assert!(err.contains("requires --zone2b local-process"), "{err}");
        let (code, err) = run(&["--zone2b", "vmm"]);
        assert_eq!(code, Some(2));
        assert!(err.contains("unknown --zone2b"), "{err}");
        let (code, err) = run(&["--zone2b", "local-process", "--sleigh-dir", "/x"]);
        assert_eq!(code, Some(2));
        assert!(err.contains("requires --w-verify"), "{err}");
        let mut with_spawner = local.to_vec();
        with_spawner.extend(["--spawner-bin", "/bin/true"]);
        let (code, err) = run(&with_spawner);
        assert_eq!(code, Some(2));
        assert!(err.contains("--spawner-bin"), "{err}");
        // Toolchain flags need the local runner and must name executable files.
        let (code, err) = run(&["--clang", "/bin/sh"]);
        assert_eq!(code, Some(2));
        assert!(
            err.contains("--clang requires --zone2b local-process"),
            "{err}"
        );
        let (code, err) = run(&["--lld", "/bin/sh"]);
        assert_eq!(code, Some(2));
        assert!(
            err.contains("--lld requires --zone2b local-process"),
            "{err}"
        );
        for (flag, bad) in [("--clang", "/nonexistent/clang"), ("--lld", "/")] {
            let mut args = local.to_vec();
            args.extend([flag, bad]);
            let (code, err) = run(&args);
            assert_eq!(code, Some(2), "{args:?}");
            assert!(
                err.contains(&format!("{flag} {bad} is not an executable file")),
                "{err}"
            );
        }
    } else {
        // Release build without `local-verify-test`: every test-only flag is refused, typed.
        for args in [
            &local[..],
            &["--allow-single-uid-for-test"][..],
            &["--clang", "/bin/sh"][..],
            &["--lld", "/bin/sh"][..],
        ] {
            let (code, err) = run(args);
            assert_eq!(code, Some(2), "{args:?}");
            assert!(err.contains("E_UNSUPPORTED"), "{err}");
            assert!(err.contains("local-verify-test"), "{err}");
        }
    }
    assert!(
        !state.exists(),
        "flags are checked before any state is touched"
    );
}

/// INV-TIER-3 on a single-UID install: the override needs BOTH the flag and the
/// test-only local runner; nothing else ever signs.
#[test]
#[cfg(any(debug_assertions, feature = "local-verify-test"))]
fn inv_tier_3_single_uid_signs_only_with_override_and_local_runner() {
    let tmp = TempDir::new("tier3-override");
    let sample = b"sample-tier3-override";
    let (fn_id, slice) = sample_fn_id(sample, 0x401000);
    // Every role is the same UID: no separation.
    let (secrets, mut cfg) = setup_trust_env(tmp.path(), sample, 1001, 1001, 1001, 1001);
    cfg.check_lyse_users_group = false;
    assert!(!cfg.has_uid_separation());
    let local = Arc::new(LocalProcessZone2BRunner::new(
        "/nonexistent/w-verify",
        "/nonexistent/sleigh",
        tmp.path().join("scratch"),
        None,
    ));
    let called = Arc::new(AtomicU64::new(0));
    let called_c = Arc::clone(&called);
    let degraded_mock = MockZone2BRunner::new(IsolationTier::ProcessJailedDegraded, move |inp| {
        called_c.fetch_add(1, Ordering::SeqCst);
        Ok(make_passing_verdict(
            inp,
            SliceSha256::digest(b"sample-tier3-override"),
        ))
    });
    let unsupported = |engine: &mut TrustEngine, claim_id| {
        let resp = engine.handle_trust_request(
            1001,
            TrustRequest::RequestCheck {
                claim_id,
                mode: CheckMode::Equiv,
            },
        );
        assert!(
            matches!(
                resp,
                TrustResponse::CheckCompleted {
                    attestation_id: 0,
                    verdict: Verdict::Unsupported,
                    ..
                }
            ),
            "single-UID check must be unsupported, got {resp:?}"
        );
    };

    // 1. Local runner, no override: unsupported, the runner is never reached.
    let store = TrustStore::open(tmp.path(), secrets.clone(), Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg.clone(), local.clone() as Arc<dyn Zone2BRunner>);
    assert!(!engine.single_uid_test_override_active());
    let claim_id = submit_evidenced(&mut engine, 1001, fn_id, slice, sample_impl_value());
    unsupported(&mut engine, claim_id);
    drop(engine);

    // 2. Override, but a runner that is not the local test runner: still unsupported.
    let mut cfg_override = cfg.clone();
    cfg_override.allow_single_uid_for_test = true;
    let store = TrustStore::open(tmp.path(), secrets.clone(), Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(
        store,
        cfg_override.clone(),
        degraded_mock as Arc<dyn Zone2BRunner>,
    );
    assert!(!engine.single_uid_test_override_active());
    unsupported(&mut engine, claim_id);
    assert_eq!(called.load(Ordering::SeqCst), 0);
    drop(engine);

    // 3. Override and the local runner: the gate opens and the check reaches the runner
    //    (whose w-verify is missing here, so the check fails without any attestation).
    let store = TrustStore::open(tmp.path(), secrets, Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg_override, local as Arc<dyn Zone2BRunner>);
    assert!(engine.single_uid_test_override_active());
    let resp = engine.handle_trust_request(
        1001,
        TrustRequest::RequestCheck {
            claim_id,
            mode: CheckMode::Equiv,
        },
    );
    assert!(
        matches!(resp, TrustResponse::Error(ref e) if e.code == ErrorCode::WorkerFailed),
        "{resp:?}"
    );
}

/// Real `w-verify` `equiv` and `bytes` checks through `LocalProcessZone2BRunner` on a
/// single-UID install with the override: both are signed, both `process-jailed-degraded`.
#[test]
#[cfg(any(debug_assertions, feature = "local-verify-test"))]
fn local_process_runner_signs_real_equiv_and_bytes_checks_as_degraded() {
    let (w_verify_bin, sleigh_dir) = real_w_verify_and_sleigh();
    let tmp = TempDir::new("local-equiv-bytes");
    let (sample_bytes, entry_va) = build_add_one_elf(tmp.path());
    let (fn_id, slice) = sample_fn_id(&sample_bytes, entry_va);
    let state_dir = tmp.path().join("state");
    let (secrets, mut cfg) = setup_trust_env(&state_dir, &sample_bytes, 1001, 1001, 1001, 1001);
    cfg.check_lyse_users_group = false;
    cfg.allow_single_uid_for_test = true;
    let scratch_root = tmp.path().join("scratch");
    let runner = Arc::new(LocalProcessZone2BRunner::new(
        w_verify_bin,
        sleigh_dir,
        &scratch_root,
        None,
    ));
    let store = TrustStore::open(&state_dir, secrets, Duration::ZERO).unwrap();
    let mut engine = TrustEngine::new(store, cfg, runner as Arc<dyn Zone2BRunner>);
    assert!(engine.single_uid_test_override_active());
    let vk = read_trust_pub(&state_dir.join("trust.pub")).unwrap();

    let code = elf64_bytes_at(&sample_bytes, entry_va, 4);
    let checks = [
        (add_one_impl_claim(), CheckMode::Equiv, fn_id),
        (
            ClaimValue::Const(ConstClaimValue {
                va: entry_va,
                len: code.len() as u32,
                bytes: code,
            }),
            CheckMode::Bytes,
            fn_id,
        ),
    ];
    for (value, mode, fid) in checks {
        let claim_id = submit_evidenced(&mut engine, 1001, fid, slice, value);
        let att_id = match engine
            .handle_trust_request(1001, TrustRequest::RequestCheck { claim_id, mode })
        {
            TrustResponse::CheckCompleted {
                attestation_id,
                verdict: Verdict::Pass,
                ..
            } => attestation_id,
            other => panic!("{mode:?}: real w-verify check must pass, got {other:?}"),
        };
        assert_ne!(att_id, 0);
        let att = engine.store().get_attestation(att_id).unwrap().unwrap();
        let payload = verify_attestation(&vk, &att.payload_bytes, &att.signature).unwrap();
        assert_eq!(payload.verdict, Verdict::Pass, "{mode:?}");
        assert_eq!(
            payload.isolation_tier,
            IsolationTier::ProcessJailedDegraded,
            "{mode:?}"
        );
        assert!(
            payload
                .assumptions
                .contains(&AssumptionCode::ProcessJailedDegraded)
        );
    }
    // INV-2B-1: every per-check scratch directory was removed.
    let left: Vec<_> = fs::read_dir(&scratch_root)
        .map(|d| d.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    assert!(left.is_empty(), "leftover scratch: {left:?}");
}

/// The rootless evaluation stack end to end: a real `lyse-trustd` process with
/// `--zone2b local-process --allow-single-uid-for-test` signs a real `w-verify` check as
/// `process-jailed-degraded`; the same daemon without the override refuses (INV-TIER-3).
#[test]
#[cfg(any(debug_assertions, feature = "local-verify-test"))]
fn lyse_trustd_local_process_signs_single_uid_checks_only_with_override() {
    let (w_verify_bin, sleigh_dir) = real_w_verify_and_sleigh();
    let tmp = TempDir::new("trustd-local-e2e");
    let (sample_bytes, entry_va) = build_add_one_elf(tmp.path());
    let (fn_id, slice) = sample_fn_id(&sample_bytes, entry_va);
    let trust_cli = env!("CARGO_BIN_EXE_lyse-trust");
    let trustd = env!("CARGO_BIN_EXE_lyse-trustd");

    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            unsafe {
                libc::kill(self.0.id() as i32, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if matches!(self.0.try_wait(), Ok(Some(_))) {
                    return;
                }
                thread::sleep(Duration::from_millis(20));
            }
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    for (n, override_flag) in [true, false].into_iter().enumerate() {
        let state = tmp.path().join(format!("state-{n}"));
        let trust_pub = state.join("trust.pub");
        assert!(
            Command::new(trust_cli)
                .args(["init", "--state", state.to_str().unwrap()])
                .args(["--trust-pub", trust_pub.to_str().unwrap()])
                .status()
                .unwrap()
                .success()
        );
        let samples = state.join("samples");
        fs::create_dir_all(&samples).unwrap();
        fs::write(
            samples.join(BinarySha256::digest(&sample_bytes).as_sha256().to_hex()),
            &sample_bytes,
        )
        .unwrap();
        let sock = state.join("run/trustd.sock");
        let mut cmd = Command::new(trustd);
        cmd.args(["--state", state.to_str().unwrap()])
            .args(["--trust-pub", trust_pub.to_str().unwrap()])
            .args(["--publish-interval-ms", "5"])
            .args(["--zone2b", "local-process"])
            .arg("--w-verify")
            .arg(&w_verify_bin)
            .arg("--sleigh-dir")
            .arg(&sleigh_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if override_flag {
            cmd.arg("--allow-single-uid-for-test");
        }
        let mut daemon = Daemon(cmd.spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(20);
        while !sock.exists() {
            assert!(
                daemon.0.try_wait().unwrap().is_none(),
                "lyse-trustd exited early"
            );
            assert!(Instant::now() < deadline, "no trustd.sock");
            thread::sleep(Duration::from_millis(20));
        }

        let value = add_one_impl_claim();
        let sub = TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
            fn_id,
            slice_sha256: slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &slice, &value, 0),
            value,
            claimed_fn_hash: None,
            tier: SubmittableClaimTier::Evidenced,
            mech_check: None,
            propose_human: false,
        }));
        let claim_id = match send_trust_request(&sock, &sub).unwrap() {
            TrustResponse::ClaimCommitted { claim_id, .. } => claim_id,
            other => panic!("expected ClaimCommitted, got {other:?}"),
        };
        let resp = send_trust_request(
            &sock,
            &TrustRequest::RequestCheck {
                claim_id,
                mode: CheckMode::Equiv,
            },
        )
        .unwrap();
        if !override_flag {
            assert!(
                matches!(
                    resp,
                    TrustResponse::CheckCompleted {
                        attestation_id: 0,
                        verdict: Verdict::Unsupported,
                        ..
                    }
                ),
                "without the override a single-UID install never signs: {resp:?}"
            );
            continue;
        }
        let TrustResponse::CheckCompleted {
            attestation_id,
            verdict: Verdict::Pass,
            ..
        } = resp
        else {
            panic!("expected a signed pass, got {resp:?}");
        };
        drop(daemon);
        // Read the signed attestation back from the published snapshot.
        let conn = Connection::open_with_flags(
            state.join("trust-pub/claims.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let (payload, sig): (Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT payload, signature FROM \"check\" WHERE att_id = ?1",
                [attestation_id as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let vk = read_trust_pub(&trust_pub).unwrap();
        let sig: [u8; 64] = sig.try_into().unwrap();
        let p = verify_attestation(&vk, &payload, &sig).unwrap();
        assert_eq!(p.verdict, Verdict::Pass);
        assert_eq!(p.isolation_tier, IsolationTier::ProcessJailedDegraded);
        assert_eq!(p.entry_va, entry_va);
        // The verifier image hash is the hash of the w-verify that ran.
        assert_eq!(
            p.verifier_image_hash,
            Sha256::digest(&fs::read(fs::canonicalize(&w_verify_bin).unwrap()).unwrap())
        );
    }
}
