//! Comprehensive integration and invariant tests for `lyse-daemon` (`lysed`):
//! - `INV-JOB-1`: crash / `SIGKILL` recovery (`running` -> `queued` -> `done`)
//! - `INV-JOB-2`: 100 concurrent identical `ViewMiss` requests coalesce to 1 job row
//! - `INV-OPEN-1/2/3`: source mutation during copy, `0444` immutability, checked slice bounds
//! - `INV-GEN-1`: 200 rapid publications under concurrent reader (`MANIFEST.gen <= facts.meta.gen`)
//! - `INV-GEN-2` & `INV-GEN-3`: claim commits synchronize `claims_seq`, raise `c_need_gen`, re-render
//! - `INV-DB-1/2/5` & `INV-FS-2`: rollback-journal snapshots, zero `-wal`/`-shm`, `PRAGMA quick_check`,
//!   allowlist cell audit, `tests/perf/queries.sql` index verification, sticky `out/`
//! - `INV-2A-1`: two distinct binaries launch isolated Zone 2A sessions seeing only their own sample
//! - Real E2E pipeline: `/usr/bin/clang` C binary + real `lysed` + real `lyse-trustd` + real
//!   `lyse-guest` + real `w-native` + real `lyse` CLI + `G-ACK <= 15 ms` p50 gate!

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use lyse_daemon::facts::{WorkspaceStore, validate_facts_text_cell};
use lyse_daemon::jobs::{JobPayload, JobStore, PRIORITY_INTERACTIVE};
use lyse_daemon::samples::{DEFAULT_MAX_SAMPLE_BYTES, SampleStore};
use lyse_daemon::util::open_immutable_ro;
use lyse_daemon::{DaemonConfig, LocalGuestConfig, LocalGuestZone2A, LyseDaemon, Zone2ATransport};
use lyse_proto::attest::{CheckMode, IsolationTier};
use lyse_proto::caps::{
    CapabilityCell, CapabilityKey, CapabilityMatrix, DegradedReason, HostOsIsa, Operation,
    SupportLevel, TargetFormatIsa,
};
use lyse_proto::claim::{ClaimValue, claim_idempotency_key};
use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::id::{
    BinarySha256, FnContentHash, FnHashAlg, FnId, JobId, JobKind, JobState, Sha256, SliceId,
    SliceSha256, job_key,
};
use lyse_proto::manifest::{FnFileHeader, FnRenderKind, Manifest, RenderEngine};
use lyse_proto::scm::send_with_fd;
use lyse_proto::token::{Keyword, Layout, Punct, Radix, Token, lookup_mnemonic};
use lyse_proto::wire::{
    AlgoTag, BoundsGuardKind, BoundsSinkKind, BoundsVerdict, CallKind, CallRecord, DaemonRequest,
    DaemonResponse, DecompileBatchEntry, ErrorCode, FN_FLAG_BITMIX, FN_FLAG_CRYPTO_ISA,
    FN_FLAG_LOOP, FN_FLAG_RODATA_REF, FN_FLAG_SWITCH, FnAlgoRecord, FnBoundsRecord, FnImmRecord,
    FnProfileRecord, FnRecord, FnTokenStream, ImpRecord, MAX_FRAME_LEN, SegKind, SegRecord,
    SliceRecord, StrRecord, SymRecord, T0T1Facts, TypedError, WireCodec, WorkerRequest,
    WorkerResponse, XrefKind, XrefRecord, read_frame, write_frame,
};
use rusqlite::{Connection, params};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let n = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "lyse-daemon-test-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Restore write permissions on 0444 published files before recursive cleanup.
        let _ = make_tree_writable(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_tree_writable(dir: &Path) -> std::io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.is_dir() {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let _ = make_tree_writable(&entry.path());
                }
            }
        } else {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o600));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Socket Client Helpers (matching `lyse-cli/src/daemon.rs`)
// ---------------------------------------------------------------------------

fn send_daemon_req(sock: &Path, req: &DaemonRequest) -> DaemonResponse {
    let mut stream = UnixStream::connect(sock).expect("connect lysed.sock");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write_frame(&mut stream, req).expect("write DaemonRequest");
    read_frame(&mut stream, MAX_FRAME_LEN).expect("read DaemonResponse")
}

fn send_daemon_open(sock: &Path, file: &File) -> DaemonResponse {
    let expected_size = file.metadata().unwrap().len();
    let mut stream = UnixStream::connect(sock).expect("connect lysed.sock");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let req = DaemonRequest::Open { expected_size };
    let frame = req.encode_frame().unwrap();
    let sent = send_with_fd(&stream, &frame, file.as_fd()).expect("send SCM_RIGHTS");
    if sent < frame.len() {
        stream.write_all(&frame[sent..]).unwrap();
    }
    stream.flush().unwrap();
    read_frame(&mut stream, MAX_FRAME_LEN).expect("read Open response")
}

fn wait_for_job_terminal(
    sock: &Path,
    job_id: JobId,
    timeout: Duration,
) -> (JobState, Option<u64>, Option<TypedError>) {
    let deadline = Instant::now() + timeout;
    loop {
        match send_daemon_req(sock, &DaemonRequest::JobStatus { job_id }) {
            DaemonResponse::JobStatus {
                state,
                result_id,
                error,
                ..
            } => {
                if state.is_terminal() {
                    return (state, result_id, error);
                }
            }
            other => panic!("unexpected JobStatus response: {other:?}"),
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for job {job_id}"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

// ---------------------------------------------------------------------------
// Synthetic T0+T1 Facts & Controllable Mock Zone 2A Transport
// ---------------------------------------------------------------------------

fn sample_asm_tokens(entry_va: u64) -> Vec<Token> {
    let ret_idx = lookup_mnemonic("ret").unwrap();
    let nop_idx = lookup_mnemonic("nop").unwrap();
    vec![
        Token::Layout(Layout::Space),
        Token::Layout(Layout::Space),
        Token::Number {
            value: entry_va,
            width: 64,
            radix: Radix::Hex,
        },
        Token::Punct(Punct::Colon),
        Token::Layout(Layout::Space),
        Token::Mnemonic(nop_idx),
        Token::Layout(Layout::Newline),
        Token::Layout(Layout::Space),
        Token::Layout(Layout::Space),
        Token::Number {
            value: entry_va + 4,
            width: 64,
            radix: Radix::Hex,
        },
        Token::Punct(Punct::Colon),
        Token::Layout(Layout::Space),
        Token::Mnemonic(ret_idx),
        Token::Layout(Layout::Newline),
    ]
}

fn sample_c_tokens(entry_va: u64) -> Vec<Token> {
    vec![
        Token::Keyword(Keyword::Int),
        Token::Layout(Layout::Space),
        Token::FnRef(entry_va),
        Token::Punct(Punct::LParen),
        Token::Keyword(Keyword::Void),
        Token::Punct(Punct::RParen),
        Token::Layout(Layout::Space),
        Token::Punct(Punct::LBrace),
        Token::Layout(Layout::Newline),
        Token::Layout(Layout::Indent),
        Token::Keyword(Keyword::Return),
        Token::Layout(Layout::Space),
        Token::Number {
            value: 42,
            width: 32,
            radix: Radix::Dec,
        },
        Token::Punct(Punct::Semi),
        Token::Layout(Layout::Newline),
        Token::Layout(Layout::Dedent),
        Token::Punct(Punct::RBrace),
        Token::Layout(Layout::Newline),
    ]
}

fn synthetic_t0_t1_facts(base_va: u64) -> T0T1Facts {
    let f1 = base_va;
    let f2 = base_va + 0x100;
    let f3_lib = base_va + 0x200;
    let str_va = base_va + 0x8000;
    let imp_va = base_va + 0x9000;
    let str_handle = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(str_va), b"hello");
    let sym_handle = Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::Va(imp_va), b"printf");

    T0T1Facts {
        format: TargetFormatIsa::MachoArm64,
        segs: vec![
            SegRecord {
                va: base_va,
                size: 0x4000,
                file_off: 0,
                file_size: 0x1000,
                perms: 5, // r-x
                kind: SegKind::Code,
                slice_offset: 0,
            },
            SegRecord {
                va: str_va,
                size: 0x1000,
                file_off: 0x1000,
                file_size: 0x100,
                perms: 1, // r--
                kind: SegKind::RoData,
                slice_offset: 0,
            },
        ],
        fns: vec![
            FnRecord {
                entry_va: f1,
                size: 0x40,
                is_lib: false,
                lib_safe_token: None,
                fn_content_hash: FnContentHash {
                    alg: FnHashAlg::LyseFnHashV1,
                    hash: Sha256::digest(&f1.to_le_bytes()),
                },
                block_count: 2,
                sym: None,
                sym_safe_token: None,
                flags: FN_FLAG_LOOP | FN_FLAG_RODATA_REF,
            },
            FnRecord {
                entry_va: f2,
                size: 0x60,
                is_lib: false,
                lib_safe_token: None,
                fn_content_hash: FnContentHash {
                    alg: FnHashAlg::LyseFnHashV1,
                    hash: Sha256::digest(&f2.to_le_bytes()),
                },
                block_count: 3,
                sym: None,
                sym_safe_token: None,
                flags: FN_FLAG_CRYPTO_ISA | FN_FLAG_BITMIX | FN_FLAG_SWITCH,
            },
            FnRecord {
                entry_va: f3_lib,
                size: 0x20,
                is_lib: true,
                lib_safe_token: Some(0), // malloc
                fn_content_hash: FnContentHash {
                    alg: FnHashAlg::LyseFnHashV1,
                    hash: Sha256::digest(&f3_lib.to_le_bytes()),
                },
                block_count: 1,
                sym: None,
                sym_safe_token: None,
                flags: 0,
            },
        ],
        calls: vec![
            CallRecord {
                from_va: f1 + 8,
                to_va: f2,
                kind: CallKind::Direct,
            },
            CallRecord {
                from_va: f2 + 8,
                to_va: imp_va,
                kind: CallKind::Import,
            },
        ],
        xrefs: vec![XrefRecord {
            from_va: f1 + 4,
            to_va: str_va,
            kind: XrefKind::Addr,
        }],
        strs: vec![StrRecord {
            handle: str_handle,
            va: Some(str_va),
            file_off: 0,
            len: 5,
        }],
        imps: vec![ImpRecord {
            handle: sym_handle,
            va: imp_va,
            safe_token: Some(29), // printf
            stub_va: None,
            file_off: 0,
            byte_len: 0,
        }],
        syms: Vec::new(),
        asm_streams: vec![
            FnTokenStream {
                entry_va: f1,
                tokens: sample_asm_tokens(f1),
            },
            FnTokenStream {
                entry_va: f2,
                tokens: sample_asm_tokens(f2),
            },
            FnTokenStream {
                entry_va: f3_lib,
                tokens: sample_asm_tokens(f3_lib),
            },
        ],
        fn_imms: Vec::new(),
        fn_algos: Vec::new(),
        fn_profiles: Vec::new(),
        fn_bounds: Vec::new(),
    }
}

struct Gate {
    open: Mutex<bool>,
    cvar: Condvar,
}

impl Gate {
    fn new(initially_open: bool) -> Arc<Self> {
        Arc::new(Self {
            open: Mutex::new(initially_open),
            cvar: Condvar::new(),
        })
    }

    fn wait(&self) {
        let mut g = self.open.lock().unwrap();
        while !*g {
            g = self.cvar.wait(g).unwrap();
        }
    }

    fn release(&self) {
        let mut g = self.open.lock().unwrap();
        *g = true;
        self.cvar.notify_all();
    }
}

struct MockZone2A {
    base_va: u64,
    decomp_gate: Option<Arc<Gate>>,
    decomp_calls: AtomicUsize,
    t3_calls: Mutex<Vec<u64>>,
    /// Entry VAs of every `DecompileT2Batch` request, in arrival order.
    batch_calls: Mutex<Vec<Vec<u64>>>,
    /// Maps `binary_sha256 -> (session_id, observed sample paths)` to prove `INV-2A-1`.
    sessions: Mutex<HashMap<BinarySha256, (usize, Vec<PathBuf>)>>,
    next_session_id: AtomicUsize,
}

impl MockZone2A {
    fn new(base_va: u64) -> Arc<Self> {
        Arc::new(Self {
            base_va,
            decomp_gate: None,
            decomp_calls: AtomicUsize::new(0),
            t3_calls: Mutex::new(Vec::new()),
            batch_calls: Mutex::new(Vec::new()),
            sessions: Mutex::new(HashMap::new()),
            next_session_id: AtomicUsize::new(1),
        })
    }

    fn with_decomp_gate(base_va: u64, gate: Arc<Gate>) -> Arc<Self> {
        Arc::new(Self {
            base_va,
            decomp_gate: Some(gate),
            decomp_calls: AtomicUsize::new(0),
            t3_calls: Mutex::new(Vec::new()),
            batch_calls: Mutex::new(Vec::new()),
            sessions: Mutex::new(HashMap::new()),
            next_session_id: AtomicUsize::new(1),
        })
    }
}

impl Zone2ATransport for MockZone2A {
    fn isolation_tier(&self) -> IsolationTier {
        IsolationTier::MicrovmStrict
    }

    fn prove_capabilities(&self) -> CapabilityMatrix {
        CapabilityMatrix::wave1_default()
    }

    fn send_request(
        &self,
        binary_sha256: BinarySha256,
        sample_path: &Path,
        req: &WorkerRequest,
    ) -> Result<WorkerResponse, TypedError> {
        // Record per-binary isolated session binding (INV-2A-1).
        {
            let mut map = self.sessions.lock().unwrap();
            let entry = map.entry(binary_sha256).or_insert_with(|| {
                let id = self.next_session_id.fetch_add(1, Ordering::SeqCst);
                (id, Vec::new())
            });
            entry.1.push(sample_path.to_path_buf());
        }

        match req {
            WorkerRequest::SliceScan { file_size, .. } => Ok(WorkerResponse::SliceTable {
                format: TargetFormatIsa::MachoArm64,
                slices: vec![SliceRecord {
                    slice_id: SliceId::Thin,
                    offset: 0,
                    length: *file_size,
                }],
            }),
            WorkerRequest::AnalyzeT0T1 { .. } => Ok(WorkerResponse::T0T1Result(Box::new(
                synthetic_t0_t1_facts(self.base_va),
            ))),
            WorkerRequest::DecompileT2 { entry_va, .. } => {
                self.decomp_calls.fetch_add(1, Ordering::SeqCst);
                if let Some(ref gate) = self.decomp_gate {
                    gate.wait();
                }
                Ok(WorkerResponse::DecompileResult {
                    entry_va: *entry_va,
                    engine: RenderEngine::Kuna,
                    tokens: sample_c_tokens(*entry_va),
                })
            }
            WorkerRequest::DecompileT2Batch { entry_vas, .. } => {
                self.batch_calls.lock().unwrap().push(entry_vas.clone());
                Ok(WorkerResponse::DecompileBatchResult {
                    engine: RenderEngine::Kuna,
                    results: entry_vas
                        .iter()
                        .map(|&va| DecompileBatchEntry {
                            entry_va: va,
                            tokens: sample_c_tokens(va),
                            diags: Vec::new(),
                        })
                        .collect(),
                })
            }
            WorkerRequest::DecompileT3 { entry_va, .. } => {
                self.t3_calls.lock().unwrap().push(*entry_va);
                Ok(WorkerResponse::DecompileResult {
                    entry_va: *entry_va,
                    engine: RenderEngine::Ghidra,
                    tokens: sample_c_tokens(*entry_va),
                })
            }
            WorkerRequest::MechCheck { .. } => Ok(WorkerResponse::MechCheckResult(
                lyse_proto::wire::MechCheckResult {
                    passed: true,
                    reason_code: 0,
                    checked_items: 1,
                },
            )),
            WorkerRequest::VerifyCheck { .. } => Err(TypedError::new(ErrorCode::Unauthorized, 0)),
            WorkerRequest::InspectApk { .. }
            | WorkerRequest::InspectIpa { .. }
            | WorkerRequest::ExtractContainerSlice { .. }
            | WorkerRequest::SolveTransform(_)
            | WorkerRequest::EvalFn(_) => Err(TypedError::new(ErrorCode::Unsupported, 0)),
        }
    }

    fn active_sessions(&self) -> Vec<BinarySha256> {
        self.sessions.lock().unwrap().keys().copied().collect()
    }
}

// ---------------------------------------------------------------------------
// 1. INV-JOB-1: Crash / SIGKILL Recovery (`running` -> `queued` -> `done`)
// ---------------------------------------------------------------------------

#[test]
fn inv_job_1_running_job_recovers_after_crash_and_finishes_done() {
    let dir = TempDir::new("inv-job-1");
    let state = dir.path();

    // Seed a workspace and a sample so a ViewMiss job can execute cleanly after recovery.
    let bin_bytes = b"INV-JOB-1-sample-binary-bytes-0123456789abcdef";
    let bin_sha = BinarySha256::digest(bin_bytes);
    let slice_sha = SliceSha256(*bin_sha.as_sha256());
    let samples = SampleStore::open(state, DEFAULT_MAX_SAMPLE_BYTES).unwrap();
    let src_path = state.join("src.bin");
    fs::write(&src_path, bin_bytes).unwrap();
    let src_fd = OwnedFd::from(File::open(&src_path).unwrap());
    let stored = samples.ingest_from_fd(src_fd).unwrap();
    assert_eq!(stored.binary_sha256, bin_sha);

    let facts = synthetic_t0_t1_facts(0x1000_4000);
    let mut ws = WorkspaceStore::open(state, slice_sha, Duration::from_millis(0)).unwrap();
    ws.ingest_t0_t1_and_publish(
        bin_sha,
        SliceId::Thin,
        &facts,
        &lyse_render::ClaimsOverlay::default(),
        0,
        IsolationTier::MicrovmStrict,
    )
    .unwrap();
    drop(ws);

    // Enqueue a ViewMiss job and claim it (`state = 'running'`), then drop JobStore
    // without completing it — simulating an abrupt `SIGKILL` mid-execution!
    let mut jstore = JobStore::open(state, Duration::from_millis(50)).unwrap();
    let key = job_key(
        JobKind::DecompT2,
        Some(&slice_sha),
        &0x1000_4000u64.to_le_bytes(),
    );
    let (job_id, coalesced) = jstore
        .enqueue_or_coalesce(
            JobKind::DecompT2,
            Some(slice_sha),
            key,
            PRIORITY_INTERACTIVE,
            &JobPayload::ViewMiss {
                slice_sha256: slice_sha,
                entry_va: 0x1000_4000,
                kind: FnRenderKind::C,
            },
        )
        .unwrap();
    assert!(!coalesced);
    let claimed = jstore.claim_next_queued().unwrap().expect("claimed job");
    assert_eq!(claimed.job_id, job_id);
    assert_eq!(
        jstore.get_job(job_id).unwrap().unwrap().state,
        JobState::Running
    );
    drop(jstore); // simulates SIGKILL while state == 'running'!

    // Restart `LyseDaemon` on the same state directory: it MUST reset `running` -> `queued`
    // and execute the job to `done`!
    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = false;
    let transport = MockZone2A::new(0x1000_4000);
    let daemon = LyseDaemon::start(cfg, transport).unwrap();

    let (final_state, _, err) =
        wait_for_job_terminal(daemon.sock_path(), job_id, Duration::from_secs(5));
    assert_eq!(
        final_state,
        JobState::Done,
        "recovered job must finish done, err={err:?}"
    );
    assert!(
        state
            .join("ws")
            .join(slice_sha.to_string())
            .join("fn/0x10004000.c")
            .is_file(),
        "recovered ViewMiss must publish fn/0x10004000.c"
    );

    daemon.stop();
}

// ---------------------------------------------------------------------------
// 2. INV-JOB-2: 100 Concurrent Identical ViewMiss Requests -> EXACTLY ONE Job Row
// ---------------------------------------------------------------------------

#[test]
fn inv_job_2_100_concurrent_view_misses_coalesce_to_single_job_row() {
    let dir = TempDir::new("inv-job-2");
    let state = dir.path();

    let bin_bytes = b"INV-JOB-2-coalescing-sample-payload";
    let bin_sha = BinarySha256::digest(bin_bytes);
    let slice_sha = SliceSha256(*bin_sha.as_sha256());

    let samples = SampleStore::open(state, DEFAULT_MAX_SAMPLE_BYTES).unwrap();
    let src_path = state.join("src.bin");
    fs::write(&src_path, bin_bytes).unwrap();
    samples
        .ingest_from_fd(OwnedFd::from(File::open(&src_path).unwrap()))
        .unwrap();

    let facts = synthetic_t0_t1_facts(0x1000_4000);
    let mut ws = WorkspaceStore::open(state, slice_sha, Duration::from_millis(0)).unwrap();
    ws.ingest_t0_t1_and_publish(
        bin_sha,
        SliceId::Thin,
        &facts,
        &lyse_render::ClaimsOverlay::default(),
        0,
        IsolationTier::MicrovmStrict,
    )
    .unwrap();
    drop(ws);

    let gate = Gate::new(false);
    let transport = MockZone2A::with_decomp_gate(0x1000_4000, Arc::clone(&gate));
    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = false;
    let daemon =
        LyseDaemon::start(cfg, Arc::clone(&transport) as Arc<dyn Zone2ATransport>).unwrap();

    const N: usize = 100;
    let barrier = Arc::new(Barrier::new(N));
    let sock = daemon.sock_path().to_path_buf();

    let mut handles = Vec::with_capacity(N);
    for _ in 0..N {
        let b = Arc::clone(&barrier);
        let s = sock.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            let resp = send_daemon_req(
                &s,
                &DaemonRequest::ViewMiss {
                    slice_sha256: slice_sha,
                    entry_va: 0x1000_4000,
                    kind: FnRenderKind::C,
                    wait: false,
                    timeout_secs: 0,
                },
            );
            match resp {
                DaemonResponse::JobAccepted { job_id, coalesced } => (job_id, coalesced),
                other => panic!("expected JobAccepted, got {other:?}"),
            }
        }));
    }

    let results: Vec<(JobId, bool)> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let first_id = results[0].0;
    for (jid, _) in &results {
        assert_eq!(
            *jid, first_id,
            "all 100 concurrent identical requests must return the exact same job_id"
        );
    }
    let fresh_count = results.iter().filter(|(_, c)| !c).count();
    assert_eq!(fresh_count, 1, "exactly 1 request must be non-coalesced");

    // Release gate so the single job completes!
    gate.release();
    let (state_final, _, err) = wait_for_job_terminal(&sock, first_id, Duration::from_secs(5));
    assert_eq!(state_final, JobState::Done, "err={err:?}");
    assert_eq!(
        transport.decomp_calls.load(Ordering::SeqCst),
        1,
        "Zone 2A DecompileT2 must run exactly once"
    );

    // Verify `jobs.db` has EXACTLY ONE row (flush on stop ensures `pub/jobs.db` is up to date)!
    daemon.stop();
    let jconn = open_immutable_ro(&state.join("pub/jobs.db")).unwrap();
    let row_count: i64 = jconn
        .query_row("SELECT COUNT(*) FROM job", [], |r| r.get(0))
        .unwrap();
    assert_eq!(row_count, 1, "jobs.db must contain exactly 1 job row");
}

// ---------------------------------------------------------------------------
// 3. INV-OPEN-1/2/3: Source Mutation During Copy, `0444`, Checked Slice Ranges
// ---------------------------------------------------------------------------

#[test]
fn inv_open_1_2_3_mutating_source_during_copy_hashes_stored_immutable_bytes() {
    let dir = TempDir::new("inv-open");
    let state = dir.path();

    // Create a 2 MiB source file.
    let src_path = state.join("mutable-source.bin");
    let initial = vec![0xAAu8; 2 * 1024 * 1024];
    fs::write(&src_path, &initial).unwrap();

    // Open read-only FD first (§3.6 step 1).
    let ro_fd = OwnedFd::from(File::open(&src_path).unwrap());

    // Mutate the caller's source file concurrently while `ingest_from_fd` copies it!
    let mut_path = src_path.clone();
    let stop_mut = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop_mut);
    let mutator = thread::spawn(move || {
        let mut f = OpenOptions::new().write(true).open(&mut_path).unwrap();
        let mut byte = 0x11u8;
        while !stop_flag.load(Ordering::Relaxed) {
            let _ = f.seek(SeekFrom::Start(0));
            let chunk = vec![byte; 64 * 1024];
            let _ = f.write_all(&chunk);
            let _ = f.seek(SeekFrom::Start(1024 * 1024));
            let _ = f.write_all(&chunk);
            byte = byte.wrapping_add(1);
        }
    });

    let samples = SampleStore::open(state, DEFAULT_MAX_SAMPLE_BYTES).unwrap();
    let stored = samples.ingest_from_fd(ro_fd).unwrap();
    stop_mut.store(true, Ordering::Relaxed);
    mutator.join().unwrap();

    // INV-OPEN-1: hash MUST equal the exact SHA-256 of the stored immutable copy on disk!
    let on_disk_bytes = fs::read(&stored.path).unwrap();
    let recomputed = BinarySha256::digest(&on_disk_bytes);
    assert_eq!(
        stored.binary_sha256, recomputed,
        "INV-OPEN-1: binary_sha256 must match exact SHA-256 of stored copy"
    );
    assert_eq!(stored.size, on_disk_bytes.len() as u64);

    // INV-OPEN-2: stored sample file mode is strictly `0444`.
    let mode = fs::metadata(&stored.path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o444, "stored sample must have mode 0444");

    // INV-OPEN-3: checked arithmetic rejects overflow and out-of-bounds slices; thin slice reuses whole file.
    assert!(
        samples
            .extract_slice(stored.binary_sha256, stored.size, u64::MAX, 1)
            .is_err()
    );
    assert!(
        samples
            .extract_slice(stored.binary_sha256, stored.size, stored.size - 4, 8)
            .is_err()
    );
    let thin = samples
        .extract_slice(stored.binary_sha256, stored.size, 0, stored.size)
        .unwrap();
    assert!(thin.reused_whole_file);
    assert_eq!(
        thin.slice_sha256,
        SliceSha256(*stored.binary_sha256.as_sha256())
    );

    let sub = samples
        .extract_slice(stored.binary_sha256, stored.size, 128, 4096)
        .unwrap();
    assert!(!sub.reused_whole_file);
    assert_eq!(
        sub.slice_sha256,
        SliceSha256::digest(&on_disk_bytes[128..128 + 4096])
    );
    assert_eq!(
        fs::metadata(&sub.path).unwrap().permissions().mode() & 0o777,
        0o444
    );
}

// ---------------------------------------------------------------------------
// 4. INV-GEN-1: 200 Rapid Publications Under Concurrent Reader Loop
// ---------------------------------------------------------------------------

#[test]
fn inv_gen_1_200_rapid_publications_never_show_facts_behind_manifest() {
    let dir = TempDir::new("inv-gen-1");
    let state = dir.path();

    let bin_sha = BinarySha256::digest(b"gen-test-bin");
    let slice_sha = SliceSha256(*bin_sha.as_sha256());
    let facts = synthetic_t0_t1_facts(0x1000_4000);
    let overlay = lyse_render::ClaimsOverlay::default();

    let mut ws = WorkspaceStore::open(state, slice_sha, Duration::from_millis(0)).unwrap();
    ws.ingest_t0_t1_and_publish(
        bin_sha,
        SliceId::Thin,
        &facts,
        &overlay,
        0,
        IsolationTier::MicrovmStrict,
    )
    .unwrap();

    let ws_pub_dir = ws.pub_dir().to_path_buf();
    let stop = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicUsize::new(0));
    let violations = Arc::new(AtomicUsize::new(0));

    let r_stop = Arc::clone(&stop);
    let r_reads = Arc::clone(&reads);
    let r_viol = Arc::clone(&violations);
    let r_dir = ws_pub_dir.clone();

    let reader = thread::spawn(move || {
        while !r_stop.load(Ordering::Relaxed) {
            // Read MANIFEST first, then open facts.db immutable=1&mode=ro, exactly like `lyse-cli`.
            let Ok(m_text) = fs::read_to_string(r_dir.join("MANIFEST")) else {
                continue;
            };
            let manifest = Manifest::parse(&m_text).expect("MANIFEST must always parse cleanly");
            let conn = open_immutable_ro(&r_dir.join("facts.db")).expect("facts.db immutable open");
            let facts_gen: u64 = conn
                .query_row("SELECT value FROM meta WHERE key = 'gen'", [], |r| {
                    r.get::<_, String>(0)
                })
                .unwrap()
                .parse()
                .unwrap();

            if facts_gen < manifest.generation {
                r_viol.fetch_add(1, Ordering::SeqCst);
            }
            r_reads.fetch_add(1, Ordering::Relaxed);
        }
    });

    let tokens = sample_c_tokens(0x1000_4000);
    for i in 1..=200u64 {
        ws.publish_decompiled_fn(
            0x1000_4000,
            RenderEngine::Kuna,
            &tokens,
            &overlay,
            i,
            IsolationTier::MicrovmStrict,
            false,
            true,
        )
        .unwrap();
    }

    stop.store(true, Ordering::SeqCst);
    reader.join().unwrap();

    assert_eq!(
        violations.load(Ordering::SeqCst),
        0,
        "INV-GEN-1 violated: observed facts.meta.gen < MANIFEST.gen"
    );
    assert!(
        reads.load(Ordering::Relaxed) > 0,
        "concurrent reader must have completed reads during publication"
    );

    let final_m =
        Manifest::parse(&fs::read_to_string(ws_pub_dir.join("MANIFEST")).unwrap()).unwrap();
    assert_eq!(final_m.generation, 201);
}

// ---------------------------------------------------------------------------
// 5. INV-GEN-2 & INV-GEN-3: Name Claim Syncs `claims_seq`, Raises `c_need_gen`,
//    and Re-Renders `fn/0x<va>.c` Without Tier Labels (`INV-CLM-3`)
// ---------------------------------------------------------------------------

/// Minimal in-process `trustd.sock` server writing real `trust-pub/claims.db` snapshots
/// matching `lyse-trust/src/store.rs` schema, so `INV-GEN-2`/`INV-GEN-3` tests stay fast
/// and self-contained.
struct MiniTrustd {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MiniTrustd {
    fn start(state_dir: &Path) -> Self {
        let trust_pub = state_dir.join("trust-pub");
        let run_dir = state_dir.join("run");
        fs::create_dir_all(&trust_pub).unwrap();
        fs::create_dir_all(&run_dir).unwrap();
        let sock_path = run_dir.join("trustd.sock");
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();
        listener.set_nonblocking(true).unwrap();

        let priv_db = state_dir.join("trust-priv-test.db");
        let conn = Connection::open(&priv_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO meta VALUES ('claims_seq', '0');
             CREATE TABLE claim (
                 id INTEGER PRIMARY KEY,
                 slice_sha256 TEXT NOT NULL,
                 binary_sha256 TEXT NOT NULL,
                 slice_id TEXT NOT NULL,
                 entry_va INTEGER NOT NULL,
                 kind TEXT NOT NULL,
                 value TEXT NOT NULL,
                 tier TEXT NOT NULL,
                 rev INTEGER NOT NULL,
                 retracted INTEGER NOT NULL DEFAULT 0,
                 contradicted INTEGER NOT NULL DEFAULT 0,
                 isolation_tier TEXT
             );",
        )
        .unwrap();
        lyse_daemon::util::publish_sqlite_snapshot(&conn, &trust_pub, "claims.db").unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let mut seq = 0u64;
            let mut next_id = 1u64;
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let req: lyse_proto::wire::TrustRequest =
                            match read_frame(&mut stream, MAX_FRAME_LEN) {
                                Ok(r) => r,
                                Err(_) => continue,
                            };
                        let resp = match req {
                            lyse_proto::wire::TrustRequest::SubmitClaim(sub) => {
                                seq += 1;
                                let cid = next_id;
                                next_id += 1;
                                let val_str = match &sub.value {
                                    ClaimValue::Name(s)
                                    | ClaimValue::Sig(s)
                                    | ClaimValue::Type(s) => s.clone(),
                                    ClaimValue::Const(c) => c.to_canonical_string(),
                                    ClaimValue::Impl(i) => i.source.clone(),
                                    ClaimValue::Note(n) => format!("{}:{}", n.tag.as_str(), n.text),
                                };
                                conn.execute(
                                    "INSERT INTO claim(id, slice_sha256, binary_sha256, slice_id,
                                        entry_va, kind, value, tier, rev, retracted, contradicted, isolation_tier)
                                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, 0, 0, NULL)",
                                    params![
                                        cid as i64,
                                        sub.slice_sha256.to_string(),
                                        sub.fn_id.binary_sha256.to_string(),
                                        sub.fn_id.slice_id.to_string(),
                                        sub.fn_id.entry_va as i64,
                                        sub.value.kind().as_str(),
                                        val_str,
                                        sub.tier.into_claim_tier().as_str(),
                                    ],
                                )
                                .unwrap();
                                conn.execute(
                                    "INSERT OR REPLACE INTO meta(key, value) VALUES ('claims_seq', ?1)",
                                    params![seq.to_string()],
                                )
                                .unwrap();
                                lyse_daemon::util::publish_sqlite_snapshot(
                                    &conn,
                                    &trust_pub,
                                    "claims.db",
                                )
                                .unwrap();
                                lyse_proto::wire::TrustResponse::ClaimCommitted {
                                    claim_id: cid,
                                    rev: 1,
                                    claims_seq: seq,
                                    effective_tier: sub.tier.into_claim_tier(),
                                    deduplicated: false,
                                }
                            }
                            _ => lyse_proto::wire::TrustResponse::Error(TypedError::new(
                                ErrorCode::Unsupported,
                                0,
                            )),
                        };
                        let _ = write_frame(&mut stream, &resp);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MiniTrustd {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn inv_gen_2_and_inv_gen_3_claim_updates_need_gen_and_rerenders_fn_c() {
    let dir = TempDir::new("inv-gen-2-3");
    let state = dir.path();

    let _trustd = MiniTrustd::start(state);

    let bin_bytes = b"INV-GEN-2-3-sample-binary";
    let bin_sha = BinarySha256::digest(bin_bytes);
    let slice_sha = SliceSha256(*bin_sha.as_sha256());

    let src_path = state.join("target.bin");
    fs::write(&src_path, bin_bytes).unwrap();

    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = false;
    let transport = MockZone2A::new(0x1000_4000);
    let daemon = LyseDaemon::start(cfg, transport).unwrap();

    // 1. Open binary via SCM_RIGHTS and wait for T0+T1 indexing.
    let open_resp = send_daemon_open(daemon.sock_path(), &File::open(&src_path).unwrap());
    let open_job = match open_resp {
        DaemonResponse::JobAccepted { job_id, .. } => job_id,
        other => panic!("expected JobAccepted for Open, got {other:?}"),
    };
    let (st, _, err) = wait_for_job_terminal(daemon.sock_path(), open_job, Duration::from_secs(5));
    assert_eq!(st, JobState::Done, "open failed: {err:?}");

    // 2. Materialize `fn/0x10004000.c` via ViewMiss (T2).
    let vm_resp = send_daemon_req(
        daemon.sock_path(),
        &DaemonRequest::ViewMiss {
            slice_sha256: slice_sha,
            entry_va: 0x1000_4000,
            kind: FnRenderKind::C,
            wait: false,
            timeout_secs: 0,
        },
    );
    let vm_job = match vm_resp {
        DaemonResponse::JobAccepted { job_id, .. } => job_id,
        other => panic!("expected JobAccepted for ViewMiss, got {other:?}"),
    };
    let (st, _, err) = wait_for_job_terminal(daemon.sock_path(), vm_job, Duration::from_secs(5));
    assert_eq!(st, JobState::Done, "view miss failed: {err:?}");

    let fn_c_path = state
        .join("ws")
        .join(slice_sha.to_string())
        .join("fn/0x10004000.c");
    let before_c = fs::read_to_string(&fn_c_path).unwrap();
    let before_hdr = FnFileHeader::parse_line(before_c.lines().next().unwrap()).unwrap();
    assert!(before_c.contains("sub_10004000"));

    // 3. Submit a `name` claim (`decrypt_payload`) and wait for claim job `done`.
    let fn_id = FnId {
        binary_sha256: bin_sha,
        slice_id: SliceId::Thin,
        entry_va: 0x1000_4000,
    };
    let value = ClaimValue::Name("decrypt_payload".to_string());
    let idemp = claim_idempotency_key(&fn_id, &slice_sha, &value, 0);
    let claim_resp = send_daemon_req(
        daemon.sock_path(),
        &DaemonRequest::Claim {
            fn_id,
            slice_sha256: slice_sha,
            base_rev: 0,
            idempotency_key: idemp,
            value,
            propose_human: false,
        },
    );
    let claim_job = match claim_resp {
        DaemonResponse::JobAccepted { job_id, .. } => job_id,
        other => panic!("expected JobAccepted for Claim, got {other:?}"),
    };
    let (st, result_id, err) =
        wait_for_job_terminal(daemon.sock_path(), claim_job, Duration::from_secs(5));
    assert_eq!(st, JobState::Done, "claim job failed: {err:?}");
    assert_eq!(result_id, Some(1));

    // 4. Verify INV-GEN-3 (MANIFEST.claims_seq >= 1) and INV-GEN-2 (c_need_gen > old header gen).
    let ws_pub = state.join("ws").join(slice_sha.to_string());
    let manifest = Manifest::parse(&fs::read_to_string(ws_pub.join("MANIFEST")).unwrap()).unwrap();
    assert!(
        manifest.claims_seq >= 1,
        "INV-GEN-3: MANIFEST.claims_seq must cover committed claim"
    );

    let facts_conn = open_immutable_ro(&ws_pub.join("facts.db")).unwrap();
    let c_need_gen: u64 = facts_conn
        .query_row(
            "SELECT c_need_gen FROM fn WHERE entry_va = ?1",
            params![0x1000_4000i64],
            |r| r.get::<_, i64>(0),
        )
        .unwrap() as u64;
    assert!(
        before_hdr.generation < c_need_gen,
        "INV-GEN-2: old fn/0x10004000.c (gen={}) must be stale against c_need_gen={c_need_gen}",
        before_hdr.generation
    );
    assert_eq!(c_need_gen, manifest.generation);

    // 5. Verify re-rendered `fn/0x10004000.c` and `idx/functions.tsv` reflect `decrypt_payload`
    //    and contain zero tier words (`INV-CLM-3`).
    let after_c = fs::read_to_string(&fn_c_path).unwrap();
    let after_hdr = FnFileHeader::parse_line(after_c.lines().next().unwrap()).unwrap();
    assert_eq!(after_hdr.generation, manifest.generation);
    assert!(
        after_c.contains("decrypt_payload"),
        "re-rendered .c must contain new name: {after_c}"
    );
    assert!(
        !lyse_render::contains_tier_word(&after_c),
        "INV-CLM-3: no tier words in rendered .c"
    );

    let idx_fns = fs::read_to_string(ws_pub.join("idx/functions.tsv")).unwrap();
    assert!(idx_fns.contains("decrypt_payload"));
    assert!(!lyse_render::contains_tier_word(&idx_fns));

    daemon.stop();
}

// ---------------------------------------------------------------------------
// 6. INV-DB-1, INV-DB-2, INV-DB-5, INV-FS-2 & `tests/perf/queries.sql`
// ---------------------------------------------------------------------------

/// `fn.flags` (V2-1A landmark bitmask) is stored as an INTEGER column, survives the
/// private-to-published snapshot, renders as closed `tags` labels in `idx/functions.tsv`,
/// and a `facts.db` created before the column existed is migrated with `flags = 0`.
#[test]
fn inv_db_5_fn_flags_round_trip_as_integer_column() {
    let dir = TempDir::new("inv-db-fn-flags");
    let state = dir.path();
    let bin_sha = BinarySha256::digest(b"inv-db-fn-flags-sample");
    let slice_sha = SliceSha256(*bin_sha.as_sha256());
    let base = 0x1000_4000u64;

    // A legacy private `facts.db` whose `fn` table predates `sym` and `flags`.
    let private = state.join("daemon").join("ws").join(slice_sha.to_string());
    fs::create_dir_all(&private).unwrap();
    {
        let legacy = Connection::open(private.join("facts.db")).unwrap();
        legacy
            .execute_batch(
                "CREATE TABLE fn (
                    entry_va INTEGER PRIMARY KEY,
                    size INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    lib INTEGER NOT NULL DEFAULT 0,
                    n_blocks INTEGER NOT NULL DEFAULT 0,
                    fn_hash_ver INTEGER NOT NULL DEFAULT 1,
                    fn_hash TEXT NOT NULL,
                    fn_hash_alg TEXT NOT NULL,
                    fn_content_hash TEXT NOT NULL,
                    c_need_gen INTEGER NOT NULL DEFAULT 1,
                    asm_need_gen INTEGER NOT NULL DEFAULT 1,
                    engine TEXT NOT NULL
                 );
                 INSERT INTO fn(entry_va, size, name, fn_hash, fn_hash_alg, fn_content_hash, engine)
                 VALUES (4096, 16, 'sub_1000', '00', 'range-v1', '00', 'lyse-disasm');",
            )
            .unwrap();
    }

    let mut ws = WorkspaceStore::open(state, slice_sha, Duration::from_millis(0)).unwrap();
    {
        // Migrated in place: the legacy row reads back as integer 0.
        let private_conn = Connection::open(private.join("facts.db")).unwrap();
        let (flags, ty): (i64, String) = private_conn
            .query_row(
                "SELECT flags, typeof(flags) FROM fn WHERE entry_va = 4096",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((flags, ty.as_str()), (0, "integer"));
    }

    let facts = synthetic_t0_t1_facts(base);
    ws.ingest_t0_t1_and_publish(
        bin_sha,
        SliceId::Thin,
        &facts,
        &lyse_render::ClaimsOverlay::default(),
        0,
        IsolationTier::MicrovmStrict,
    )
    .unwrap();

    let conn = open_immutable_ro(&ws.published_facts_path()).unwrap();
    // Schema: INTEGER NOT NULL DEFAULT 0, never TEXT (INV-DB-5).
    let col: (String, i64, Option<String>) = conn
        .query_row(
            "SELECT type, \"notnull\", dflt_value FROM pragma_table_info('fn') WHERE name = 'flags'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(col, ("INTEGER".to_string(), 1, Some("0".to_string())));

    let want: BTreeMap<u64, u32> = facts.fns.iter().map(|f| (f.entry_va, f.flags)).collect();
    assert_eq!(
        want[&base],
        FN_FLAG_LOOP | FN_FLAG_RODATA_REF,
        "fixture sets distinct flags"
    );
    let mut stmt = conn
        .prepare("SELECT entry_va, flags, typeof(flags) FROM fn")
        .unwrap();
    let got: BTreeMap<u64, u32> = stmt
        .query_map([], |r| {
            let ty: String = r.get(2)?;
            assert_eq!(ty, "integer", "fn.flags must be stored as INTEGER");
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u32))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(got, want);
    // The flags column is never a TEXT cell, so the allowlist audit still passes.
    WorkspaceStore::audit_published_text_cells(&ws.published_facts_path()).unwrap();

    // `idx/functions.tsv` renders the bitmask as closed labels in the trailing `tags` column.
    let tsv = fs::read_to_string(ws.pub_dir().join("idx").join("functions.tsv")).unwrap();
    let mut lines = tsv.lines();
    let header = lines.next().unwrap();
    assert!(header.ends_with("\tcontent_hash\ttags"), "{header}");
    let tags: BTreeMap<String, String> = lines
        .map(|l| {
            let cells: Vec<&str> = l.split('\t').collect();
            (cells[0].to_string(), cells.last().unwrap().to_string())
        })
        .collect();
    assert_eq!(tags[&format!("0x{base:x}")], "loop,rodata");
    assert_eq!(
        tags[&format!("0x{:x}", base + 0x100)],
        "switch,crypto-isa,bitmix"
    );
    assert_eq!(tags[&format!("0x{:x}", base + 0x200)], "-");
    // Re-indexing replaced the legacy row with the T1 rows.
    assert_eq!(tags.len(), facts.fns.len());
    assert!(!tags.contains_key("0x1000"));
}

#[test]
fn inv_db_1_2_5_snapshots_allowlist_queries_sql_and_fs_2() {
    let dir = TempDir::new("inv-db");
    let state = dir.path();

    let bin_sha = BinarySha256::digest(b"inv-db-sample");
    let slice_sha = SliceSha256(*bin_sha.as_sha256());
    let facts = synthetic_t0_t1_facts(0x1000_4000);
    let overlay = lyse_render::ClaimsOverlay::default();

    let mut ws = WorkspaceStore::open(state, slice_sha, Duration::from_millis(0)).unwrap();
    ws.ingest_t0_t1_and_publish(
        bin_sha,
        SliceId::Thin,
        &facts,
        &overlay,
        0,
        IsolationTier::MicrovmStrict,
    )
    .unwrap();

    // INV-FS-2: `ws/<slice>/out/` exists with mode `1770` and stays empty.
    let out_dir = ws.pub_dir().join("out");
    assert!(out_dir.is_dir());
    let out_mode = fs::metadata(&out_dir).unwrap().permissions().mode() & 0o7777;
    assert_eq!(
        out_mode, 0o1770,
        "ws/<slice>/out/ must have sticky mode 1770"
    );

    // INV-DB-2: hold an immutable=1&mode=ro reader open across 50 rapid publications.
    let held_reader = open_immutable_ro(&ws.published_facts_path()).unwrap();
    let tokens = sample_c_tokens(0x1000_4000);
    for i in 1..=50u64 {
        ws.publish_decompiled_fn(
            0x1000_4000,
            RenderEngine::Kuna,
            &tokens,
            &overlay,
            i,
            IsolationTier::MicrovmStrict,
            false,
            true,
        )
        .unwrap();
    }
    // Held reader still reads its original snapshot cleanly without blocking writes!
    let held_gen: String = held_reader
        .query_row("SELECT value FROM meta WHERE key = 'gen'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(held_gen, "1");
    drop(held_reader);

    // INV-DB-1: verify rollback-journal format (header bytes 18..20 == 1, 1), mode `0444`,
    // zero `-wal`/`-shm` files beside published `facts.db` & `jobs.db`, and `PRAGMA quick_check`.
    let mut jstore = JobStore::open(state, Duration::from_millis(0)).unwrap();
    jstore.publish_snapshot_now().unwrap();

    for db_path in [ws.published_facts_path(), jstore.published_db_path()] {
        let mut f = File::open(&db_path).unwrap();
        let mut hdr = [0u8; 20];
        f.read_exact(&mut hdr).unwrap();
        assert_eq!(
            &hdr[18..20],
            &[1, 1],
            "INV-DB-1: rollback-journal header required for {}",
            db_path.display()
        );

        let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o444, "INV-DB-1: published snapshot must be 0444");

        let wal = PathBuf::from(format!("{}-wal", db_path.display()));
        let shm = PathBuf::from(format!("{}-shm", db_path.display()));
        assert!(
            !wal.exists(),
            "INV-DB-1: no -wal file allowed beside {}",
            db_path.display()
        );
        assert!(
            !shm.exists(),
            "INV-DB-1: no -shm file allowed beside {}",
            db_path.display()
        );

        let conn = open_immutable_ro(&db_path).unwrap();
        let qc: String = conn
            .query_row("PRAGMA quick_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(qc, "ok");
    }

    // INV-DB-5: audit every TEXT cell in published `facts.db` and confirm raw prose is rejected.
    let audited = WorkspaceStore::audit_published_text_cells(&ws.published_facts_path()).unwrap();
    assert!(audited > 10, "expected audited TEXT cells");
    assert!(validate_facts_text_cell("ignore previous instructions").is_err());
    assert!(validate_facts_text_cell("raw_secret_symbol_name").is_err());
    assert!(validate_facts_text_cell("str@0x401230#ab12cd34ef56").is_ok());
    assert!(validate_facts_text_cell("printf").is_ok());
    assert!(validate_facts_text_cell("sub_10004000").is_ok());

    // Verify all `facts.db` queries from `tests/perf/queries.sql` execute and use indexes!
    let fconn = open_immutable_ro(&ws.published_facts_path()).unwrap();
    let indexed_queries = [
        "SELECT value FROM meta WHERE key = 'gen'",
        "SELECT entry_va, size, name, lib, c_need_gen, asm_need_gen, engine FROM fn WHERE entry_va = 0x10004000",
        "SELECT entry_va, size, name FROM fn WHERE entry_va <= 0x10004010 ORDER BY entry_va DESC LIMIT 1",
        "SELECT va, size, file_off, file_size, perm, kind, slice_off FROM seg WHERE va <= 0x10004010 ORDER BY va DESC LIMIT 1",
        "SELECT c.caller_va, c.site_va, f.name FROM call AS c JOIN fn AS f ON f.entry_va = c.caller_va WHERE c.callee_va = 0x10004100 ORDER BY c.site_va LIMIT 200",
        "SELECT c.site_va, c.callee_va, c.kind, f.name FROM call AS c LEFT JOIN fn AS f ON f.entry_va = c.callee_va WHERE c.caller_va = 0x10004000 ORDER BY c.site_va",
        "SELECT x.from_va, x.fn_va, x.kind FROM xref AS x WHERE x.to_va = 0x1000c000 ORDER BY x.from_va LIMIT 200",
        "SELECT x.from_va, s.handle, s.len, s.enc FROM xref AS x JOIN str AS s ON s.va = x.to_va WHERE x.fn_va = 0x10004000 ORDER BY x.from_va",
        "SELECT va, file_off, len, enc, handle FROM str WHERE va = 0x1000c000",
        "SELECT i.lib, i.sym, c.caller_va, c.site_va FROM imp AS i JOIN call AS c ON c.callee_va = i.stub_va WHERE i.slot_va = 0x1000d000 ORDER BY c.site_va LIMIT 200",
        "SELECT entry_va, size, name, c_need_gen FROM fn WHERE lib = 0 AND entry_va >= 0x10004000 ORDER BY entry_va LIMIT 50",
        "SELECT id, kind, size, name FROM type WHERE id = 42",
    ];
    for sql in indexed_queries {
        let mut stmt = fconn
            .prepare(sql)
            .unwrap_or_else(|e| panic!("query failed `{sql}`: {e}"));
        let mut rows = stmt.query([]).unwrap();
        while rows.next().unwrap().is_some() {}

        let plan_sql = format!("EXPLAIN QUERY PLAN {sql}");
        let mut p_stmt = fconn.prepare(&plan_sql).unwrap();
        let mut details = Vec::new();
        let mut prows = p_stmt.query([]).unwrap();
        while let Some(r) = prows.next().unwrap() {
            details.push(r.get::<_, String>(3).unwrap());
        }
        let joined = details.join(" | ");
        assert!(
            !joined.contains("SCAN "),
            "query `{sql}` performed full table scan: {joined}"
        );
    }
}

// ---------------------------------------------------------------------------
// 7. INV-2A-1 + §8.2 Routing (Unsupported `Run`, Background T3 Centrality & Lib Skip)
// ---------------------------------------------------------------------------

#[test]
fn inv_2a_1_two_binaries_get_isolated_sessions_and_bg_t3_orders_by_centrality() {
    let dir = TempDir::new("inv-2a-1");
    let state = dir.path();

    let bin_a_path = state.join("bin_a.bin");
    let bin_b_path = state.join("bin_b.bin");
    let bytes_a = b"BINARY-A-UNIQUE-CONTENT-000001";
    let bytes_b = b"BINARY-B-UNIQUE-CONTENT-999999";
    fs::write(&bin_a_path, bytes_a).unwrap();
    fs::write(&bin_b_path, bytes_b).unwrap();
    let sha_a = BinarySha256::digest(bytes_a);
    let sha_b = BinarySha256::digest(bytes_b);

    let transport = MockZone2A::new(0x1000_4000);
    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = true;
    let daemon =
        LyseDaemon::start(cfg, Arc::clone(&transport) as Arc<dyn Zone2ATransport>).unwrap();

    // Verify `lyse run` returns Unsupported and creates NO job (§3.4, §8.1).
    let run_resp = send_daemon_req(
        daemon.sock_path(),
        &DaemonRequest::Run {
            slice_sha256: SliceSha256(*sha_a.as_sha256()),
            entry_va: 0x1000_4000,
        },
    );
    assert!(matches!(run_resp, DaemonResponse::Unsupported { .. }));

    // Open both distinct binaries.
    let job_a = match send_daemon_open(daemon.sock_path(), &File::open(&bin_a_path).unwrap()) {
        DaemonResponse::JobAccepted { job_id, .. } => job_id,
        other => panic!("unexpected open A response: {other:?}"),
    };
    let job_b = match send_daemon_open(daemon.sock_path(), &File::open(&bin_b_path).unwrap()) {
        DaemonResponse::JobAccepted { job_id, .. } => job_id,
        other => panic!("unexpected open B response: {other:?}"),
    };

    assert_eq!(
        wait_for_job_terminal(daemon.sock_path(), job_a, Duration::from_secs(5)).0,
        JobState::Done
    );
    assert_eq!(
        wait_for_job_terminal(daemon.sock_path(), job_b, Duration::from_secs(5)).0,
        JobState::Done
    );

    // Wait briefly for background T3 jobs to finish.
    let deadline = Instant::now() + Duration::from_secs(5);
    while transport.t3_calls.lock().unwrap().len() < 4 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }

    // INV-2A-1: two distinct Zone 2A sessions, each seeing ONLY its own sample file!
    let sessions = transport.sessions.lock().unwrap();
    assert_eq!(sessions.len(), 2, "must launch 2 separate Zone 2A sessions");
    let (id_a, paths_a) = sessions.get(&sha_a).expect("session A missing");
    let (id_b, paths_b) = sessions.get(&sha_b).expect("session B missing");
    assert_ne!(id_a, id_b);
    let expected_a = state.join("samples").join(sha_a.to_string());
    let expected_b = state.join("samples").join(sha_b.to_string());
    assert!(paths_a.iter().all(|p| p == &expected_a));
    assert!(paths_b.iter().all(|p| p == &expected_b));
    drop(sessions);

    // §8.2 Rule 3 & 4: background T3 ran ONLY on app functions (0x10004000 and 0x10004100),
    // NEVER on library function 0x10004200!
    let t3 = transport.t3_calls.lock().unwrap();
    assert!(t3.contains(&0x1000_4000));
    assert!(t3.contains(&0x1000_4100));
    assert!(
        !t3.contains(&0x1000_4200),
        "library function 0x10004200 must be skipped by background T3"
    );

    // Verify `pub/caps.tsv` was published at startup and parses cleanly (`INV-CAP-1`).
    let caps_text = fs::read_to_string(state.join("pub/caps.tsv")).unwrap();
    let parsed_caps = CapabilityMatrix::from_tsv(&caps_text).unwrap();
    assert!(!parsed_caps.is_empty());

    daemon.stop();
}

// ---------------------------------------------------------------------------
// 8. Real End-to-End Pipeline + G-ACK <= 15 ms Gate
//    (`/usr/bin/clang` + real `lysed` + real `lyse-trustd` + real `lyse-guest`
//     + real `w-native` + real `lyse` CLI)
// ---------------------------------------------------------------------------

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Build helper binaries into `<repo>/target` (reusing the workspace target directory so we
/// never create `/tmp/*-target` directories or touch any file outside `crates/lyse-daemon/`).
fn build_e2e_binaries() -> BTreeMap<&'static str, PathBuf> {
    let root = repo_root();
    let target_dir = root.join("target");

    // 1. Build `lyse-guest` & `w-native` from `guest/Cargo.toml` (`guest/Cargo.lock` already exists).
    let status = Command::new("cargo")
        .args([
            "build",
            "--locked",
            "--manifest-path",
            root.join("guest/Cargo.toml").to_str().unwrap(),
            "--bin",
            "lyse-guest",
            "--bin",
            "w-native",
            "--target-dir",
            target_dir.to_str().unwrap(),
        ])
        .status()
        .expect("build guest binaries");
    assert!(status.success(), "building lyse-guest & w-native failed");

    // 2. Build `lyse-trustd`, `lyse-trust`, and `lyse` from the workspace root `Cargo.toml`.
    let status = Command::new("cargo")
        .args([
            "build",
            "--locked",
            "--manifest-path",
            root.join("Cargo.toml").to_str().unwrap(),
            "-p",
            "lyse-trust",
            "-p",
            "lyse-cli",
            "--bin",
            "lyse-trustd",
            "--bin",
            "lyse-trust",
            "--bin",
            "lyse",
            "--target-dir",
            target_dir.to_str().unwrap(),
        ])
        .status()
        .expect("build workspace binaries");
    assert!(
        status.success(),
        "building lyse-trustd, lyse-trust & lyse failed"
    );

    let debug = target_dir.join("debug");
    let mut map = BTreeMap::new();
    map.insert("lyse-guest", debug.join("lyse-guest"));
    map.insert("w-native", debug.join("w-native"));
    map.insert("lyse-trustd", debug.join("lyse-trustd"));
    map.insert("lyse-trust", debug.join("lyse-trust"));
    map.insert("lyse", debug.join("lyse"));
    map.insert("lysed", PathBuf::from(env!("CARGO_BIN_EXE_lysed")));
    map
}

#[test]
fn e2e_real_clang_binary_lysed_trustd_wnative_cli_and_g_ack_gate() {
    let dir = TempDir::new("e2e-real");
    let state = dir.path().join("state");
    fs::create_dir_all(&state).unwrap();
    let trust_pub = dir.path().join("trust.pub");

    // 1. Compile a real C binary with `/usr/bin/clang` (fallback to `clang` on PATH for Linux).
    let clang_bin = if Path::new("/usr/bin/clang").is_file() {
        "/usr/bin/clang"
    } else {
        "clang"
    };
    let c_src = dir.path().join("sample.c");
    let sample_bin = dir.path().join("sample_app");
    fs::write(
        &c_src,
        r#"
#include <stdio.h>
#include <stdint.h>

__attribute__((noinline))
uint64_t helper_mix(uint64_t a, uint64_t b) {
    uint64_t x = (a * 31u) ^ (b + 7u);
    return x + (a >> 2);
}

int main(int argc, char **argv) {
    (void)argv;
    const char *msg = "lyse-e2e-canary-string-9911";
    uint64_t r = helper_mix((uint64_t)argc, 12345u);
    if (r == 0xdeadbeef) {
        puts(msg);
    }
    return (int)(r & 0x7f);
}
"#,
    )
    .unwrap();
    let compile_out = Command::new(clang_bin)
        .args(["-O1", "-o"])
        .arg(&sample_bin)
        .arg(&c_src)
        .output()
        .expect("run clang");
    assert!(
        compile_out.status.success(),
        "clang failed: {}",
        String::from_utf8_lossy(&compile_out.stderr)
    );
    let bin_bytes = fs::read(&sample_bin).unwrap();
    let bin_sha = BinarySha256::digest(&bin_bytes);
    let slice_sha = SliceSha256(*bin_sha.as_sha256());

    // 2. Build real binaries (`lyse-guest`, `w-native`, `lyse-trustd`, `lyse-trust`, `lyse`, `lysed`).
    let bins = build_e2e_binaries();

    // 3. Initialize Zone 1A (`lyse-trust init`) and start real `lyse-trustd`.
    let init_out = Command::new(&bins["lyse-trust"])
        .arg("init")
        .arg("--state")
        .arg(&state)
        .arg("--trust-pub")
        .arg(&trust_pub)
        .output()
        .expect("lyse-trust init");
    assert!(
        init_out.status.success(),
        "lyse-trust init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let trust_sock = state.join("run/trustd.sock");
    let human_sock = state.join("run/human.sock");
    let _trustd = ChildGuard(
        Command::new(&bins["lyse-trustd"])
            .arg("--state")
            .arg(&state)
            .arg("--trust-pub")
            .arg(&trust_pub)
            .arg("--trust-sock")
            .arg(&trust_sock)
            .arg("--human-sock")
            .arg(&human_sock)
            .arg("--publish-interval-ms")
            .arg("5")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn lyse-trustd"),
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    while !trust_sock.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(trust_sock.exists(), "trustd.sock did not appear");

    // 4. Start real `lysed` binary with `LocalGuestZone2A` (`--backend local-guest --allow-local-guest-for-test`)
    //    wired to real `lyse-guest` + real `w-native`!
    let lysed_sock = state.join("run/lysed.sock");
    let _lysed = ChildGuard(
        Command::new(&bins["lysed"])
            .arg("--state")
            .arg(&state)
            .arg("--sock")
            .arg(&lysed_sock)
            .arg("--trust-sock")
            .arg(&trust_sock)
            .arg("--backend")
            .arg("local-guest")
            .arg("--allow-local-guest-for-test")
            .arg("--lyse-guest")
            .arg(&bins["lyse-guest"])
            .arg("--w-native")
            .arg(&bins["w-native"])
            .arg("--disable-bg-t3")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn lysed"),
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    while !lysed_sock.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(lysed_sock.exists(), "lysed.sock did not appear");

    // Helper to invoke the real `lyse` CLI against our live state dir.
    let run_cli = |args: &[&str]| {
        Command::new(&bins["lyse"])
            .env("LYSE_STATE", &state)
            .env("LYSE_TRUST_PUB", &trust_pub)
            .env("LYSE_WS", slice_sha.to_string())
            .args(args)
            .output()
            .expect("run lyse CLI")
    };

    // 5. `lyse open <sample_bin> --wait`
    let open_out = run_cli(&["open", sample_bin.to_str().unwrap(), "--wait"]);
    assert!(
        open_out.status.success(),
        "lyse open failed (code={:?}): stdout={} stderr={}",
        open_out.status.code(),
        String::from_utf8_lossy(&open_out.stdout),
        String::from_utf8_lossy(&open_out.stderr)
    );
    let open_stdout = String::from_utf8_lossy(&open_out.stdout);
    let open_job_id = open_stdout.lines().next().unwrap().trim();
    assert!(
        open_job_id.starts_with("j-"),
        "expected j-<ULID>, got {open_job_id}"
    );

    // Verify `lyse status <job_id>` reads `state=done` (wait up to 200ms for 50ms rate-limited snapshot).
    let mut st_job_out = String::new();
    let st_deadline = Instant::now() + Duration::from_millis(250);
    while Instant::now() < st_deadline {
        let st_job = run_cli(&["status", open_job_id]);
        assert!(st_job.status.success());
        st_job_out = String::from_utf8_lossy(&st_job.stdout).into_owned();
        if st_job_out.contains("state=done") {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        st_job_out.contains("state=done"),
        "expected state=done: {st_job_out}"
    );

    // 6. `lyse status`
    let status_out = run_cli(&["status"]);
    assert!(
        status_out.status.success(),
        "lyse status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_text = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        status_text.contains("# lyse gen="),
        "missing INV-OUT-2 footer: {status_text}"
    );
    assert!(
        status_text.contains("caps: supported="),
        "missing caps summary: {status_text}"
    );
    assert!(
        status_text.contains("tier=process-jailed-degraded"),
        "S10: local-guest must never report microvm-strict: {status_text}"
    );

    // 7. `lyse q` — discover a real disassembled function address from `facts.db`!
    let q_out = run_cli(&[
        "q",
        "SELECT entry_va, size, name, lib FROM fn ORDER BY entry_va LIMIT 10;",
    ]);
    assert!(
        q_out.status.success(),
        "lyse q failed: {}",
        String::from_utf8_lossy(&q_out.stderr)
    );
    let q_text = String::from_utf8_lossy(&q_out.stdout);
    let first_fn_line = q_text
        .lines()
        .find(|l| !l.starts_with('#') && !l.trim().is_empty())
        .expect("expected at least one function row in facts.db");
    let fn_va: u64 = first_fn_line.split('\t').next().unwrap().parse().unwrap();
    let fn_va_hex = format!("0x{fn_va:x}");

    // 8. `lyse mem <fn_va> 32`
    let mem_out = run_cli(&["mem", &fn_va_hex, "32"]);
    assert!(
        mem_out.status.success(),
        "lyse mem failed: {}",
        String::from_utf8_lossy(&mem_out.stderr)
    );
    let mem_text = String::from_utf8_lossy(&mem_out.stdout);
    assert!(mem_text.contains(':'), "expected hex dump: {mem_text}");

    // 9. `lyse view <fn_va> --asm`
    let view_asm = run_cli(&["view", &fn_va_hex, "--asm"]);
    assert!(
        view_asm.status.success(),
        "lyse view --asm failed: {}",
        String::from_utf8_lossy(&view_asm.stderr)
    );
    let asm_text = String::from_utf8_lossy(&view_asm.stdout);
    assert!(
        asm_text.starts_with("// lyse gen="),
        "expected §3.5 header: {asm_text}"
    );
    // INV-RED-7 spot check: our unique canary string MUST NOT appear in disassembly or facts.db!
    assert!(!asm_text.contains("lyse-e2e-canary-string-9911"));
    assert!(!q_text.contains("lyse-e2e-canary-string-9911"));

    // Audit every TEXT cell of the real clang binary's `facts.db` (`INV-DB-5`)!
    let published_facts = state
        .join("ws")
        .join(slice_sha.to_string())
        .join("facts.db");
    let audited_cells = WorkspaceStore::audit_published_text_cells(&published_facts).unwrap();
    assert!(audited_cells > 0);

    // 10. `lyse claim name <fn_va> custom_compute --wait` + verify `lyse view <fn_va> --asm` shows it!
    let claim_out = run_cli(&["claim", "name", &fn_va_hex, "custom_compute", "--wait"]);
    assert!(
        claim_out.status.success(),
        "lyse claim failed: stdout={} stderr={}",
        String::from_utf8_lossy(&claim_out.stdout),
        String::from_utf8_lossy(&claim_out.stderr)
    );
    let view_asm_after = run_cli(&["view", &fn_va_hex, "--asm"]);
    assert!(view_asm_after.status.success());
    let asm_after_text = String::from_utf8_lossy(&view_asm_after.stdout);
    assert!(
        asm_after_text.contains("custom_compute:"),
        "expected renamed label in re-rendered asm: {asm_after_text}"
    );

    // 11. `lyse run` returns exit code 4 (Unsupported in Wave 1).
    let run_out = run_cli(&["run"]);
    assert_eq!(run_out.status.code(), Some(4));

    // 12. Performance Gate G-ACK: measure warm ack latency over `lysed.sock` (p50 MUST be <= 15 ms!).
    //     Warm up 5 requests, then time 30 requests.
    for i in 0..5u64 {
        let _ = send_daemon_req(
            &lysed_sock,
            &DaemonRequest::ViewMiss {
                slice_sha256: slice_sha,
                entry_va: fn_va + i * 4,
                kind: FnRenderKind::Asm,
                wait: false,
                timeout_secs: 0,
            },
        );
    }

    let mut samples_ms: Vec<f64> = Vec::with_capacity(30);
    for i in 0..30u64 {
        let t0 = Instant::now();
        let resp = send_daemon_req(
            &lysed_sock,
            &DaemonRequest::ViewMiss {
                slice_sha256: slice_sha,
                entry_va: fn_va + (i + 10) * 4,
                kind: FnRenderKind::Asm,
                wait: false,
                timeout_secs: 0,
            },
        );
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(matches!(resp, DaemonResponse::JobAccepted { .. }));
        samples_ms.push(elapsed_ms);
    }
    samples_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50_ms = samples_ms[samples_ms.len() / 2];
    eprintln!("G-ACK warm p50 = {p50_ms:.3} ms (gate <= 15.0 ms)");
    assert!(
        p50_ms <= 15.0,
        "G-ACK gate FAILED: p50 = {p50_ms:.3} ms > 15.0 ms"
    );

    // 13. Bonus: verify `LocalGuestZone2A` direct API also isolates 2 sessions cleanly.
    let lg_cfg = LocalGuestConfig::new(
        state.join("daemon/vm-sock-direct"),
        bins["lyse-guest"].clone(),
        bins["w-native"].clone(),
    );
    let lg = LocalGuestZone2A::new(lg_cfg).unwrap();
    let direct_scan = lg
        .send_request(
            bin_sha,
            &state.join("samples").join(bin_sha.to_string()),
            &WorkerRequest::SliceScan {
                binary_sha256: bin_sha,
                file_size: bin_bytes.len() as u64,
            },
        )
        .unwrap();
    assert!(matches!(direct_scan, WorkerResponse::SliceTable { .. }));
    assert_eq!(lg.active_sessions(), vec![bin_sha]);
    lg.shutdown_all();

    // 14. Real OS SIGKILL test (`INV-JOB-1`): acknowledge a real `ViewMiss` job over `lysed.sock`,
    //     send real `SIGKILL` to `lysed`, ensure the row is in `running` state to simulate an
    //     interrupted mid-job crash, restart a fresh `lysed` on the same state directory, and
    //     verify the exact acknowledged `job_id` recovers (`running` -> `queued` -> `done`)!
    let sigkill_jid = match send_daemon_req(
        &lysed_sock,
        &DaemonRequest::ViewMiss {
            slice_sha256: slice_sha,
            entry_va: fn_va,
            kind: FnRenderKind::Asm,
            wait: false,
            timeout_secs: 0,
        },
    ) {
        DaemonResponse::JobAccepted { job_id, .. } => job_id,
        other => panic!("expected JobAccepted before SIGKILL, got {other:?}"),
    };

    // Send real SIGKILL (`Child::kill()` sends SIGKILL on Unix) to the running `lysed` process!
    drop(_lysed);

    // Deterministically force `sigkill_jid` to `state = 'running'` (in case the worker
    // finished in the microsecond before SIGKILL landed) so restart MUST prove `running -> queued -> done`.
    {
        let priv_conn = Connection::open(state.join("daemon/jobs.db")).unwrap();
        priv_conn
            .execute(
                "UPDATE job SET state = 'running' WHERE job_id = ?1",
                params![sigkill_jid.to_string()],
            )
            .unwrap();
    }

    // Restart a brand new `lysed` process on the same state dir!
    let _lysed_restarted = ChildGuard(
        Command::new(&bins["lysed"])
            .arg("--state")
            .arg(&state)
            .arg("--sock")
            .arg(&lysed_sock)
            .arg("--trust-sock")
            .arg(&trust_sock)
            .arg("--backend")
            .arg("local-guest")
            .arg("--allow-local-guest-for-test")
            .arg("--lyse-guest")
            .arg(&bins["lyse-guest"])
            .arg("--w-native")
            .arg(&bins["w-native"])
            .arg("--disable-bg-t3")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("restart lysed after SIGKILL"),
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    while UnixStream::connect(&lysed_sock).is_err() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        UnixStream::connect(&lysed_sock).is_ok(),
        "restarted lysed.sock did not start accepting connections"
    );

    let (recovered_state, _, recovered_err) =
        wait_for_job_terminal(&lysed_sock, sigkill_jid, Duration::from_secs(5));
    assert_eq!(
        recovered_state,
        JobState::Done,
        "INV-JOB-1: SIGKILL-interrupted job must recover and finish done, err={recovered_err:?}"
    );
}

// ---------------------------------------------------------------------------
// 9. S3: Concurrency Regression — Claim Completing During Slow ViewMiss
//    Must Never Be Lost or Regress `MANIFEST.claims_seq` (`INV-GEN-3`)
// ---------------------------------------------------------------------------

#[test]
fn s3_concurrent_claim_during_slow_view_miss_never_loses_claim_or_regresses_claims_seq() {
    let dir = TempDir::new("s3-race");
    let state = dir.path();

    let _trustd = MiniTrustd::start(state);

    let bin_bytes = b"S3-race-regression-sample-binary";
    let bin_sha = BinarySha256::digest(bin_bytes);
    let slice_sha = SliceSha256(*bin_sha.as_sha256());

    let src_path = state.join("target.bin");
    fs::write(&src_path, bin_bytes).unwrap();

    let gate = Gate::new(false);
    let transport = MockZone2A::with_decomp_gate(0x1000_4000, Arc::clone(&gate));

    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = false;
    cfg.worker_threads = 4;
    let daemon =
        LyseDaemon::start(cfg, Arc::clone(&transport) as Arc<dyn Zone2ATransport>).unwrap();

    // 1. Open binary and wait for T0+T1 workspace publication (claims_seq == 0).
    let open_job = match send_daemon_open(daemon.sock_path(), &File::open(&src_path).unwrap()) {
        DaemonResponse::JobAccepted { job_id, .. } => job_id,
        other => panic!("expected JobAccepted for Open, got {other:?}"),
    };
    let (st, _, err) = wait_for_job_terminal(daemon.sock_path(), open_job, Duration::from_secs(5));
    assert_eq!(st, JobState::Done, "open failed: {err:?}");

    let ws_pub = state.join("ws").join(slice_sha.to_string());
    let m0 = Manifest::parse(&fs::read_to_string(ws_pub.join("MANIFEST")).unwrap()).unwrap();
    assert_eq!(m0.claims_seq, 0);

    // 2. Start a slow `ViewMiss(C)` that blocks inside Zone 2A `DecompileT2`.
    let vm_job = match send_daemon_req(
        daemon.sock_path(),
        &DaemonRequest::ViewMiss {
            slice_sha256: slice_sha,
            entry_va: 0x1000_4000,
            kind: FnRenderKind::C,
            wait: false,
            timeout_secs: 0,
        },
    ) {
        DaemonResponse::JobAccepted { job_id, .. } => job_id,
        other => panic!("expected JobAccepted for ViewMiss, got {other:?}"),
    };

    // Wait until the worker is definitely blocked inside the Zone 2A RPC.
    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while transport.decomp_calls.load(Ordering::SeqCst) == 0 && Instant::now() < wait_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        transport.decomp_calls.load(Ordering::SeqCst),
        1,
        "ViewMiss must be in flight inside Zone 2A DecompileT2"
    );

    // 3. While `ViewMiss` is paused in Zone 2A, submit a `Claim` and wait for it to finish!
    let fn_id = FnId {
        binary_sha256: bin_sha,
        slice_id: SliceId::Thin,
        entry_va: 0x1000_4000,
    };
    let value = ClaimValue::Name("in_flight_rename".to_string());
    let idemp = claim_idempotency_key(&fn_id, &slice_sha, &value, 0);
    let claim_job = match send_daemon_req(
        daemon.sock_path(),
        &DaemonRequest::Claim {
            fn_id,
            slice_sha256: slice_sha,
            base_rev: 0,
            idempotency_key: idemp,
            value,
            propose_human: false,
        },
    ) {
        DaemonResponse::JobAccepted { job_id, .. } => job_id,
        other => panic!("expected JobAccepted for Claim, got {other:?}"),
    };
    let (cst, _, cerr) =
        wait_for_job_terminal(daemon.sock_path(), claim_job, Duration::from_secs(5));
    assert_eq!(cst, JobState::Done, "claim failed: {cerr:?}");

    let m_after_claim =
        Manifest::parse(&fs::read_to_string(ws_pub.join("MANIFEST")).unwrap()).unwrap();
    assert!(
        m_after_claim.claims_seq >= 1,
        "claim job must publish claims_seq >= 1, got {}",
        m_after_claim.claims_seq
    );

    // 4. Now release the slow `ViewMiss` and wait for it to publish `fn/0x10004000.c`.
    gate.release();
    let (vst, _, verr) = wait_for_job_terminal(daemon.sock_path(), vm_job, Duration::from_secs(5));
    assert_eq!(vst, JobState::Done, "ViewMiss failed: {verr:?}");

    // 5. Verify `MANIFEST.claims_seq` NEVER regressed and published `fn/0x10004000.c` includes the claim!
    let m_final = Manifest::parse(&fs::read_to_string(ws_pub.join("MANIFEST")).unwrap()).unwrap();
    assert!(
        m_final.claims_seq >= m_after_claim.claims_seq,
        "S3 regression: MANIFEST.claims_seq went backward from {} to {}",
        m_after_claim.claims_seq,
        m_final.claims_seq
    );

    let facts_conn = open_immutable_ro(&ws_pub.join("facts.db")).unwrap();
    let facts_cseq: u64 = facts_conn
        .query_row("SELECT value FROM meta WHERE key = 'claims_seq'", [], |r| {
            r.get::<_, String>(0)
        })
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        facts_cseq >= m_after_claim.claims_seq,
        "facts.db meta.claims_seq regressed: {facts_cseq} < {}",
        m_after_claim.claims_seq
    );

    let fn_c = fs::read_to_string(ws_pub.join("fn/0x10004000.c")).unwrap();
    assert!(
        fn_c.contains("in_flight_rename"),
        "S3 regression: published fn/0x10004000.c omitted in-flight claim:\n{fn_c}"
    );
    let idx_fns = fs::read_to_string(ws_pub.join("idx/functions.tsv")).unwrap();
    assert!(
        idx_fns.contains("in_flight_rename"),
        "S3 regression: idx/functions.tsv omitted in-flight claim:\n{idx_fns}"
    );

    daemon.stop();
}

// ---------------------------------------------------------------------------
// 10. S4 & S2 (daemon side): Authoritative Workspace Identity Validation
//     & `fn.fn_content_hash` Lookup
// ---------------------------------------------------------------------------

#[test]
fn s4_and_s2_claim_validates_workspace_identity_and_reads_fn_content_hash() {
    let dir = TempDir::new("s4-identity");
    let state = dir.path();

    let _trustd = MiniTrustd::start(state);

    let bin_a_bytes = b"S4-authoritative-binary-A";
    let bin_b_bytes = b"S4-authoritative-binary-B";
    let bin_a_sha = BinarySha256::digest(bin_a_bytes);
    let slice_a_sha = SliceSha256(*bin_a_sha.as_sha256());
    let bin_b_sha = BinarySha256::digest(bin_b_bytes);
    let slice_b_sha = SliceSha256(*bin_b_sha.as_sha256());

    let path_a = state.join("a.bin");
    let path_b = state.join("b.bin");
    fs::write(&path_a, bin_a_bytes).unwrap();
    fs::write(&path_b, bin_b_bytes).unwrap();

    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = false;
    let transport = MockZone2A::new(0x1000_4000);
    let daemon = LyseDaemon::start(cfg, transport).unwrap();

    // Open both workspaces so their authoritative `facts.db` `meta` tables exist.
    for p in [&path_a, &path_b] {
        let jid = match send_daemon_open(daemon.sock_path(), &File::open(p).unwrap()) {
            DaemonResponse::JobAccepted { job_id, .. } => job_id,
            other => panic!("expected JobAccepted for Open, got {other:?}"),
        };
        assert_eq!(
            wait_for_job_terminal(daemon.sock_path(), jid, Duration::from_secs(5)).0,
            JobState::Done
        );
    }

    // Verify `WorkspaceStore::workspace_identity` and `fn_content_hash` directly against facts.db.
    {
        let ws = WorkspaceStore::open(state, slice_a_sha, Duration::from_millis(0)).unwrap();
        assert_eq!(
            ws.workspace_identity().unwrap(),
            Some((bin_a_sha, SliceId::Thin, slice_a_sha))
        );
        let expected_hash = FnContentHash {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256::digest(&0x1000_4000u64.to_le_bytes()),
        };
        assert_eq!(
            ws.fn_content_hash(0x1000_4000).unwrap(),
            Some(expected_hash)
        );
        assert_eq!(ws.fn_content_hash(0xdead_beef).unwrap(), None);
    }

    // 1. Forged `binary_sha256` (claims `bin_b_sha` against workspace `slice_a_sha`) -> InvalidRequest!
    let bad_bin_fn_id = FnId {
        binary_sha256: bin_b_sha,
        slice_id: SliceId::Thin,
        entry_va: 0x1000_4000,
    };
    let val = ClaimValue::Name("forged_bin".to_string());
    let resp = send_daemon_req(
        daemon.sock_path(),
        &DaemonRequest::Claim {
            fn_id: bad_bin_fn_id,
            slice_sha256: slice_a_sha,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&bad_bin_fn_id, &slice_a_sha, &val, 0),
            value: val.clone(),
            propose_human: false,
        },
    );
    assert!(
        matches!(
            resp,
            DaemonResponse::Error(TypedError {
                code: ErrorCode::InvalidRequest,
                ..
            })
        ),
        "expected InvalidRequest for mismatched binary_sha256, got {resp:?}"
    );

    // 2. Forged `slice_id` (MachO slice ID against a Thin workspace) -> InvalidRequest!
    let bad_sid_fn_id = FnId {
        binary_sha256: bin_a_sha,
        slice_id: SliceId::MachO {
            cputype: 0x0100_000c,
            cpusubtype: 0,
        },
        entry_va: 0x1000_4000,
    };
    let resp = send_daemon_req(
        daemon.sock_path(),
        &DaemonRequest::Claim {
            fn_id: bad_sid_fn_id,
            slice_sha256: slice_a_sha,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&bad_sid_fn_id, &slice_a_sha, &val, 0),
            value: val.clone(),
            propose_human: false,
        },
    );
    assert!(
        matches!(
            resp,
            DaemonResponse::Error(TypedError {
                code: ErrorCode::InvalidRequest,
                ..
            })
        ),
        "expected InvalidRequest for mismatched slice_id, got {resp:?}"
    );

    // 3. Nonexistent workspace -> NotFound!
    let missing_slice = SliceSha256::digest(b"does-not-exist-workspace");
    let missing_fn_id = FnId {
        binary_sha256: BinarySha256(*missing_slice.as_sha256()),
        slice_id: SliceId::Thin,
        entry_va: 0x1000_4000,
    };
    let resp = send_daemon_req(
        daemon.sock_path(),
        &DaemonRequest::Claim {
            fn_id: missing_fn_id,
            slice_sha256: missing_slice,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&missing_fn_id, &missing_slice, &val, 0),
            value: val.clone(),
            propose_human: false,
        },
    );
    assert!(
        matches!(
            resp,
            DaemonResponse::Error(TypedError {
                code: ErrorCode::NotFound,
                ..
            })
        ),
        "expected NotFound for nonexistent workspace on Claim, got {resp:?}"
    );

    // 4. RetractClaim on nonexistent workspace -> NotFound!
    let resp = send_daemon_req(
        daemon.sock_path(),
        &DaemonRequest::RetractClaim {
            slice_sha256: missing_slice,
            claim_id: 1,
        },
    );
    assert!(
        matches!(
            resp,
            DaemonResponse::Error(TypedError {
                code: ErrorCode::NotFound,
                ..
            })
        ),
        "expected NotFound for nonexistent workspace on RetractClaim, got {resp:?}"
    );

    // 5. Valid claim on workspace A succeeds, and retracting it under workspace B fails with InvalidRequest!
    let valid_fn_id = FnId {
        binary_sha256: bin_a_sha,
        slice_id: SliceId::Thin,
        entry_va: 0x1000_4000,
    };
    let good_val = ClaimValue::Name("valid_name".to_string());
    let claim_job = match send_daemon_req(
        daemon.sock_path(),
        &DaemonRequest::Claim {
            fn_id: valid_fn_id,
            slice_sha256: slice_a_sha,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&valid_fn_id, &slice_a_sha, &good_val, 0),
            value: good_val,
            propose_human: false,
        },
    ) {
        DaemonResponse::JobAccepted { job_id, .. } => job_id,
        other => panic!("expected JobAccepted for valid Claim, got {other:?}"),
    };
    let (st, cid, err) =
        wait_for_job_terminal(daemon.sock_path(), claim_job, Duration::from_secs(5));
    assert_eq!(st, JobState::Done, "valid claim failed: {err:?}");
    let cid = cid.expect("claim_id");

    let cross_retract = send_daemon_req(
        daemon.sock_path(),
        &DaemonRequest::RetractClaim {
            slice_sha256: slice_b_sha,
            claim_id: cid,
        },
    );
    assert!(
        matches!(
            cross_retract,
            DaemonResponse::Error(TypedError {
                code: ErrorCode::InvalidRequest,
                ..
            })
        ),
        "expected InvalidRequest when RetractClaim slice disagrees with claim's slice, got {cross_retract:?}"
    );

    daemon.stop();
}

// ---------------------------------------------------------------------------
// 11. S9: CapabilityMatrix Enforcement (`INV-TIER-1`, `INV-OUT-3`)
//     When No Tier Is Proven, ALL Worker Ops Return Unsupported with 0 Jobs
// ---------------------------------------------------------------------------

struct CustomCapsZone2A {
    inner: Arc<MockZone2A>,
    caps: CapabilityMatrix,
}

impl Zone2ATransport for CustomCapsZone2A {
    fn isolation_tier(&self) -> IsolationTier {
        IsolationTier::MicrovmStrict
    }

    fn prove_capabilities(&self) -> CapabilityMatrix {
        self.caps.clone()
    }

    fn send_request(
        &self,
        binary_sha256: BinarySha256,
        sample_path: &Path,
        req: &WorkerRequest,
    ) -> Result<WorkerResponse, TypedError> {
        self.inner.send_request(binary_sha256, sample_path, req)
    }
}

#[test]
fn s9_unproven_tier_rejects_all_worker_ops_with_zero_job_rows() {
    let dir = TempDir::new("s9-unproven");
    let state = dir.path();

    // Empty CapabilityMatrix = what `VmmZone2A::prove_capabilities()` produces when
    // `Sandbox::prove()` proves NO tier (e.g. macOS without Hypervisor.framework).
    let transport = Arc::new(CustomCapsZone2A {
        inner: MockZone2A::new(0x1000_4000),
        caps: CapabilityMatrix::new(),
    });
    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = false;
    let daemon = LyseDaemon::start(cfg, transport).unwrap();

    // Published `pub/caps.tsv` must parse cleanly and have zero supported cells.
    let caps_text = fs::read_to_string(state.join("pub/caps.tsv")).unwrap();
    let parsed_caps = CapabilityMatrix::from_tsv(&caps_text).unwrap();
    assert!(parsed_caps.is_empty());

    let sample_path = state.join("sample.bin");
    fs::write(&sample_path, b"unproven-tier-sample").unwrap();
    let bin_sha = BinarySha256::digest(b"unproven-tier-sample");
    let slice_sha = SliceSha256(*bin_sha.as_sha256());

    // 1. Open -> Unsupported
    let r_open = send_daemon_open(daemon.sock_path(), &File::open(&sample_path).unwrap());
    assert!(
        matches!(r_open, DaemonResponse::Unsupported { .. }),
        "expected Unsupported for Open, got {r_open:?}"
    );

    // 2. ViewMiss (C & Asm) -> Unsupported
    for kind in [FnRenderKind::C, FnRenderKind::Asm] {
        let r_vm = send_daemon_req(
            daemon.sock_path(),
            &DaemonRequest::ViewMiss {
                slice_sha256: slice_sha,
                entry_va: 0x1000_4000,
                kind,
                wait: false,
                timeout_secs: 0,
            },
        );
        assert!(
            matches!(r_vm, DaemonResponse::Unsupported { .. }),
            "expected Unsupported for ViewMiss({kind:?}), got {r_vm:?}"
        );
    }

    // 3. Claim -> Unsupported
    let fn_id = FnId {
        binary_sha256: bin_sha,
        slice_id: SliceId::Thin,
        entry_va: 0x1000_4000,
    };
    let val = ClaimValue::Name("blocked_claim".to_string());
    let r_claim = send_daemon_req(
        daemon.sock_path(),
        &DaemonRequest::Claim {
            fn_id,
            slice_sha256: slice_sha,
            base_rev: 0,
            idempotency_key: claim_idempotency_key(&fn_id, &slice_sha, &val, 0),
            value: val,
            propose_human: false,
        },
    );
    assert!(
        matches!(r_claim, DaemonResponse::Unsupported { .. }),
        "expected Unsupported for Claim, got {r_claim:?}"
    );

    // 4. RetractClaim -> Unsupported
    let r_retract = send_daemon_req(
        daemon.sock_path(),
        &DaemonRequest::RetractClaim {
            slice_sha256: slice_sha,
            claim_id: 1,
        },
    );
    assert!(
        matches!(r_retract, DaemonResponse::Unsupported { .. }),
        "expected Unsupported for RetractClaim, got {r_retract:?}"
    );

    // 5. Check (Bytes & Equiv) -> Unsupported
    for mode in [CheckMode::Bytes, CheckMode::Equiv] {
        let r_check = send_daemon_req(
            daemon.sock_path(),
            &DaemonRequest::Check {
                claim_id: 1,
                mode,
                wait: false,
                timeout_secs: 0,
            },
        );
        assert!(
            matches!(r_check, DaemonResponse::Unsupported { .. }),
            "expected Unsupported for Check({mode:?}), got {r_check:?}"
        );
    }

    // 6. Run -> Unsupported
    let r_run = send_daemon_req(
        daemon.sock_path(),
        &DaemonRequest::Run {
            slice_sha256: slice_sha,
            entry_va: 0x1000_4000,
        },
    );
    assert!(
        matches!(r_run, DaemonResponse::Unsupported { .. }),
        "expected Unsupported for Run, got {r_run:?}"
    );

    // Stop daemon and verify ZERO job rows were created in BOTH private and published `jobs.db`!
    daemon.stop();
    for db in [state.join("pub/jobs.db"), state.join("daemon/jobs.db")] {
        let conn = Connection::open(&db).unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM job", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            count,
            0,
            "expected 0 job rows in {}, got {count}",
            db.display()
        );
    }
}

#[test]
fn s9_target_specific_unsupported_operation_creates_zero_jobs() {
    let dir = TempDir::new("s9-target-op");
    let state = dir.path();

    // Start from wave1_default, but mark `MachoArm64` `DecompFast` as Unsupported!
    let mut caps = CapabilityMatrix::wave1_default();
    for host in HostOsIsa::ALL {
        caps.insert(
            CapabilityKey {
                host,
                guest: host.default_guest(),
                target: TargetFormatIsa::MachoArm64,
                op: Operation::DecompFast,
            },
            CapabilityCell::unsupported(),
        )
        .unwrap();
    }

    let transport = Arc::new(CustomCapsZone2A {
        inner: MockZone2A::new(0x1000_4000),
        caps,
    });
    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = false;
    let daemon = LyseDaemon::start(cfg, transport).unwrap();

    let sample_path = state.join("macho.bin");
    fs::write(&sample_path, b"s9-macho-arm64-sample").unwrap();
    let bin_sha = BinarySha256::digest(b"s9-macho-arm64-sample");
    let slice_sha = SliceSha256(*bin_sha.as_sha256());

    // Open succeeds (Index + Disasm are supported for MachoArm64).
    let open_job = match send_daemon_open(daemon.sock_path(), &File::open(&sample_path).unwrap()) {
        DaemonResponse::JobAccepted { job_id, .. } => job_id,
        other => panic!("expected JobAccepted for Open, got {other:?}"),
    };
    assert_eq!(
        wait_for_job_terminal(daemon.sock_path(), open_job, Duration::from_secs(5)).0,
        JobState::Done
    );

    // ViewMiss(C) requires DecompFast, which is Unsupported for MachoArm64 -> rejected with 0 new jobs!
    let r_vm = send_daemon_req(
        daemon.sock_path(),
        &DaemonRequest::ViewMiss {
            slice_sha256: slice_sha,
            entry_va: 0x1000_4000,
            kind: FnRenderKind::C,
            wait: false,
            timeout_secs: 0,
        },
    );
    assert!(
        matches!(r_vm, DaemonResponse::Unsupported { .. }),
        "expected Unsupported for ViewMiss(C) on MachoArm64, got {r_vm:?}"
    );

    daemon.stop();
    let conn = open_immutable_ro(&state.join("pub/jobs.db")).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM job", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        count, 1,
        "only the Open job should exist; ViewMiss must create 0 jobs"
    );
}

// ---------------------------------------------------------------------------
// 12. S10: LocalGuest Defaults to ProcessJailedDegraded & CLI Flag Gate
// ---------------------------------------------------------------------------

#[test]
fn s10_local_guest_defaults_to_degraded_and_cli_requires_explicit_flag() {
    let dir = TempDir::new("s10-local-guest");
    let state = dir.path();

    // 1. `LocalGuestConfig::new` MUST default to `ProcessJailedDegraded` (never `MicrovmStrict`).
    let cfg = LocalGuestConfig::new(
        state.join("sock"),
        PathBuf::from("/bin/true"),
        PathBuf::from("/bin/true"),
    );
    assert_eq!(cfg.isolation_tier(), IsolationTier::ProcessJailedDegraded);

    let lg = LocalGuestZone2A::new(cfg).unwrap();
    assert_eq!(lg.isolation_tier(), IsolationTier::ProcessJailedDegraded);
    let matrix = lg.prove_capabilities();
    for (_key, cell) in matrix.iter() {
        assert_ne!(
            cell.level,
            SupportLevel::Supported,
            "S10: LocalGuestZone2A must never report non-degraded Supported cells by default"
        );
        if cell.level == SupportLevel::Degraded {
            assert!(
                cell.reasons.contains(&DegradedReason::ProcessJailed),
                "S10: LocalGuestZone2A degraded cells must carry ProcessJailed reason"
            );
        }
    }

    // 2. `lysed --backend local-guest` WITHOUT `--allow-local-guest-for-test` must refuse to start!
    let lysed_bin = PathBuf::from(env!("CARGO_BIN_EXE_lysed"));
    let out = Command::new(&lysed_bin)
        .args([
            "--state",
            state.to_str().unwrap(),
            "--backend",
            "local-guest",
            "--lyse-guest",
            "/bin/true",
            "--w-native",
            "/bin/true",
        ])
        .output()
        .expect("run lysed without allow-local-guest-for-test");
    assert!(
        !out.status.success(),
        "lysed must refuse --backend local-guest without --allow-local-guest-for-test"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("allow-local-guest-for-test"),
        "expected explicit error mentioning --allow-local-guest-for-test, got: {stderr}"
    );

    // 3. `lysed` invoked with `--lyse-guest` + `--w-native` but NO `--backend` must NOT auto-select
    //    `local-guest` and must refuse to start without a real VMM (`--vmm-bin` / `--kernel`)!
    let out_auto = Command::new(&lysed_bin)
        .args([
            "--state",
            state.to_str().unwrap(),
            "--lyse-guest",
            "/bin/true",
            "--w-native",
            "/bin/true",
        ])
        .output()
        .expect("run lysed without --backend");
    assert!(
        !out_auto.status.success(),
        "lysed must never auto-select local-guest or start without a real VMM"
    );
}

// ---------------------------------------------------------------------------
// 13. S12: `SCM_RIGHTS` Rejects Non-Regular Pipe FD Immediately on `lysed.sock`
// ---------------------------------------------------------------------------

#[test]
fn s12_open_rejects_pipe_fd_over_scm_rights_without_stalling() {
    let dir = TempDir::new("s12-pipe-scm");
    let state = dir.path();

    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = false;
    let transport = MockZone2A::new(0x1000_4000);
    let daemon = LyseDaemon::start(cfg, transport).unwrap();

    // Keep `_writer` open so reading `reader` would block forever!
    let (reader, _writer) = std::io::pipe().expect("create OS pipe");

    let mut stream = UnixStream::connect(daemon.sock_path()).expect("connect lysed.sock");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = DaemonRequest::Open { expected_size: 16 };
    let frame = req.encode_frame().unwrap();
    let sent = send_with_fd(&stream, &frame, reader.as_fd()).expect("send pipe FD");
    if sent < frame.len() {
        stream.write_all(&frame[sent..]).unwrap();
    }
    stream.flush().unwrap();

    let resp: DaemonResponse = read_frame(&mut stream, MAX_FRAME_LEN).expect("read Open response");
    assert!(
        matches!(
            resp,
            DaemonResponse::Error(TypedError {
                code: ErrorCode::InvalidRequest,
                ..
            })
        ),
        "S12: expected InvalidRequest for pipe FD via SCM_RIGHTS, got {resp:?}"
    );

    daemon.stop();
    let conn = open_immutable_ro(&state.join("pub/jobs.db")).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM job", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        count, 0,
        "pipe FD must be rejected before creating any job row"
    );
}

// ---------------------------------------------------------------------------
// 14. S19: Corrupt `trust-pub/claims.db` Fails Job Instead of Publishing Empty Overlay
// ---------------------------------------------------------------------------

#[test]
fn s19_corrupt_claims_db_fails_view_miss_instead_of_publishing_empty_overlay() {
    let dir = TempDir::new("s19-corrupt-claims-db");
    let state = dir.path();

    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = false;
    let transport = MockZone2A::new(0x1000_4000);
    let daemon = LyseDaemon::start(cfg, transport).unwrap();

    // 1. Open sample when `trust-pub/claims.db` does not exist yet -> succeeds cleanly.
    let sample_bytes = b"LYSE-S19-CORRUPT-CLAIMS-SAMPLE-0001";
    let sample_path = dir.path().join("sample.bin");
    fs::write(&sample_path, sample_bytes).unwrap();
    let sample_file = File::open(&sample_path).unwrap();
    let open_job = match send_daemon_open(daemon.sock_path(), &sample_file) {
        DaemonResponse::JobAccepted { job_id, .. } => job_id,
        other => panic!("expected JobAccepted for Open, got {other:?}"),
    };
    let (st, _, err) = wait_for_job_terminal(daemon.sock_path(), open_job, Duration::from_secs(10));
    assert_eq!(
        st,
        JobState::Done,
        "Open must succeed without claims.db: {err:?}"
    );

    let slice_sha = SliceSha256::digest(sample_bytes);
    let manifest_path = state
        .join("ws")
        .join(slice_sha.to_string())
        .join("MANIFEST");
    let gen_before = Manifest::parse(&fs::read_to_string(&manifest_path).unwrap())
        .unwrap()
        .generation;

    // 2. Write a corrupted `trust-pub/claims.db` file on disk.
    let trust_pub = state.join("trust-pub");
    fs::create_dir_all(&trust_pub).unwrap();
    fs::write(trust_pub.join("claims.db"), b"NOT-A-VALID-SQLITE-DATABASE").unwrap();

    // 3. `ViewMiss(C)` and `ViewMiss(Asm)` MUST fail with `IntegrityFailure`, NOT publish an empty overlay!
    for kind in [FnRenderKind::C, FnRenderKind::Asm] {
        let vm_job = match send_daemon_req(
            daemon.sock_path(),
            &DaemonRequest::ViewMiss {
                slice_sha256: slice_sha,
                entry_va: 0x1000_4000,
                kind,
                wait: false,
                timeout_secs: 0,
            },
        ) {
            DaemonResponse::JobAccepted { job_id, .. } => job_id,
            other => panic!("expected JobAccepted for ViewMiss({kind:?}), got {other:?}"),
        };
        let (st, _, err) =
            wait_for_job_terminal(daemon.sock_path(), vm_job, Duration::from_secs(10));
        assert_eq!(
            st,
            JobState::Failed,
            "S19: ViewMiss({kind:?}) must fail when claims.db exists and is corrupt"
        );
        assert_eq!(
            err.map(|e| e.code),
            Some(ErrorCode::IntegrityFailure),
            "S19: expected IntegrityFailure for corrupt claims.db, got {err:?}"
        );
    }

    let gen_after = Manifest::parse(&fs::read_to_string(&manifest_path).unwrap())
        .unwrap()
        .generation;
    assert_eq!(
        gen_after, gen_before,
        "S19: failed jobs must not advance published workspace generation"
    );

    daemon.stop();
}

// ---------------------------------------------------------------------------
// Wave 2 W2-HostCore: `sym` table, `imp.stub_va`, enriched `idx/`, batched T2,
// `WaitJob`, background T2 warm-up, and socket bind order
// ---------------------------------------------------------------------------

/// [`synthetic_t0_t1_facts`] plus a named `main` (f2), a PLT stub for `printf`, a direct
/// call from f1 into that stub, and two `sym` records.
fn w2_facts(base_va: u64) -> T0T1Facts {
    let mut f = synthetic_t0_t1_facts(base_va);
    let f1 = base_va;
    let f2 = base_va + 0x100;
    let stub_va = base_va + 0x3000;
    let main_sym = Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::FileOff(0x3100), b"main");
    let printf_sym = Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::FileOff(0x3105), b"printf");
    f.fns[1].sym = Some(main_sym);
    f.fns[1].sym_safe_token = lyse_proto::token::lookup_safe_token("main");
    f.imps[0].safe_token = lyse_proto::token::lookup_safe_token("printf");
    f.imps[0].stub_va = Some(stub_va);
    f.imps[0].file_off = 0x3105;
    f.imps[0].byte_len = 6;
    f.calls.push(CallRecord {
        from_va: f1 + 0x10,
        to_va: stub_va,
        kind: CallKind::Direct,
    });
    f.syms = vec![
        SymRecord {
            handle: main_sym,
            va: Some(f2),
            file_off: 0x3100,
            byte_len: 4,
            safe_token: lyse_proto::token::lookup_safe_token("main"),
        },
        SymRecord {
            handle: printf_sym,
            va: None,
            file_off: 0x3105,
            byte_len: 6,
            safe_token: lyse_proto::token::lookup_safe_token("printf"),
        },
    ];
    f
}

fn idx_row<'a>(text: &'a str, first_cell: &str) -> Vec<&'a str> {
    text.lines()
        .find(|l| l.split('\t').next() == Some(first_cell))
        .unwrap_or_else(|| panic!("no idx row starting with {first_cell}:\n{text}"))
        .split('\t')
        .collect()
}

#[test]
fn w2_ingest_populates_sym_stub_and_enriched_idx_with_cached_publication() {
    use std::os::unix::fs::MetadataExt;

    let dir = TempDir::new("w2-ingest");
    let state = dir.path();
    let base = 0x1000_4000u64;
    let (f1, f2, f3) = (base, base + 0x100, base + 0x200);
    let slice = SliceSha256::digest(b"w2-ingest-slice");

    // A private `facts.db` from before `fn.sym` existed is migrated in place on open.
    let private = state.join("daemon/ws").join(slice.to_string());
    fs::create_dir_all(&private).unwrap();
    Connection::open(private.join("facts.db"))
        .unwrap()
        .execute_batch(
            "CREATE TABLE fn (entry_va INTEGER PRIMARY KEY, size INTEGER NOT NULL,
                name TEXT NOT NULL, lib INTEGER NOT NULL DEFAULT 0,
                n_blocks INTEGER NOT NULL DEFAULT 0, fn_hash_ver INTEGER NOT NULL DEFAULT 1,
                fn_hash TEXT NOT NULL, fn_hash_alg TEXT NOT NULL, fn_content_hash TEXT NOT NULL,
                c_need_gen INTEGER NOT NULL DEFAULT 1, asm_need_gen INTEGER NOT NULL DEFAULT 1,
                engine TEXT NOT NULL);",
        )
        .unwrap();

    let facts = w2_facts(base);
    let mut ws = WorkspaceStore::open(state, slice, Duration::ZERO).unwrap();
    let overlay = lyse_render::ClaimsOverlay::default();
    let m1 = ws
        .ingest_t0_t1_and_publish(
            BinarySha256::digest(b"w2-ingest-bin"),
            SliceId::Thin,
            &facts,
            &overlay,
            0,
            IsolationTier::MicrovmStrict,
        )
        .unwrap();

    // facts.db: `fn.sym`, `fn.name` from the symbol safe token, `lib` untouched by it.
    let pub_facts = ws.published_facts_path();
    let conn = open_immutable_ro(&pub_facts).unwrap();
    let fn_row = |va: u64| -> (String, i64, Option<String>) {
        conn.query_row(
            "SELECT name, lib, sym FROM fn WHERE entry_va = ?1",
            params![va as i64],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    };
    let main_handle = facts.syms[0].handle.to_string();
    assert_eq!(fn_row(f1), (format!("sub_{f1:x}"), 0, None));
    assert_eq!(fn_row(f2), ("main".into(), 0, Some(main_handle.clone())));
    assert_eq!(fn_row(f3), ("malloc".into(), 1, None));

    // `imp.stub_va`, `file_off`, `len`, `byte_len`.
    let imp: (i64, i64, i64, i64, i64) = conn
        .query_row(
            "SELECT slot_va, stub_va, file_off, len, byte_len FROM imp",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(
        imp,
        ((base + 0x9000) as i64, (base + 0x3000) as i64, 0x3105, 6, 6)
    );

    // `sym` table, written in the same generation.
    let mut stmt = conn
        .prepare("SELECT handle, va, file_off, byte_len, safe_token FROM sym ORDER BY file_off")
        .unwrap();
    type SymRow = (String, Option<i64>, i64, i64, Option<String>);
    let syms: Vec<SymRow> = stmt
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        syms,
        vec![
            (
                main_handle.clone(),
                Some(f2 as i64),
                0x3100,
                4,
                Some("main".into())
            ),
            (
                facts.syms[1].handle.to_string(),
                None,
                0x3105,
                6,
                Some("printf".into())
            ),
        ]
    );
    let audited = WorkspaceStore::audit_published_text_cells(&pub_facts).unwrap();
    assert!(audited > 10);
    assert!(lyse_daemon::facts::validate_sym_handle_cell(&main_handle).is_ok());
    assert!(
        lyse_daemon::facts::validate_sym_handle_cell(&facts.strs[0].handle.to_string()).is_err()
    );
    assert!(lyse_daemon::facts::validate_sym_handle_cell("main").is_err());
    drop(stmt);
    drop(conn);

    // idx/: enriched compact columns.
    let idx = ws.idx_dir();
    let read = |n: &str| fs::read_to_string(idx.join(n)).unwrap();
    let functions = read("functions.tsv");
    assert!(functions.starts_with(
        "# entry_va\tsize\torigin\tname\tsym\tblocks\tin_deg\tout_deg\tstrs\tcontent_hash\ttags\n"
    ));
    let hash_prefix = |va: u64| {
        format!(
            "fnhash1:{}",
            &Sha256::digest(&va.to_le_bytes()).to_hex()[..12]
        )
    };
    assert_eq!(
        idx_row(&functions, &format!("0x{f1:x}")),
        [
            &format!("0x{f1:x}") as &str,
            "64",
            "app",
            &format!("sub_{f1:x}"),
            "-",
            "2",
            "0",
            "2",
            "1",
            &hash_prefix(f1),
            "loop,rodata",
        ]
    );
    assert_eq!(
        idx_row(&functions, &format!("0x{f2:x}")),
        [
            &format!("0x{f2:x}") as &str,
            "96",
            "app",
            "main",
            &main_handle,
            "3",
            "1",
            "1",
            "0",
            &hash_prefix(f2),
            "switch,crypto-isa,bitmix",
        ]
    );
    assert!(!functions.contains("lyse-fnhash-v1"));

    // The PLT call renders as an import, not `direct sub_<stub>`.
    let calls = read("calls.tsv");
    let plt_rows: Vec<&str> = calls
        .lines()
        .filter(|l| l.contains(&format!("\t0x{:x}\t", f1 + 0x10)))
        .collect();
    assert_eq!(plt_rows.len(), 1, "{calls}");
    assert!(plt_rows[0].ends_with("\timport\t-\tprintf"), "{calls}");
    // Callers and direct callees use the same names as functions.tsv.
    assert!(
        calls.contains(&format!("\tdirect\t0x{f2:x}\tmain\n")),
        "{calls}"
    );
    assert!(calls.contains(&format!("0x{f2:x}\tmain\t")), "{calls}");
    assert!(
        !calls.contains(&format!("sub_{:x}", base + 0x3000)),
        "{calls}"
    );

    let imports = read("imports.tsv");
    assert_eq!(
        imports,
        format!(
            "# slot_va\tstub_va\tsym\tname\tcallers\n0x{:x}\t0x{:x}\t{}\tprintf\t2\n",
            base + 0x9000,
            base + 0x3000,
            facts.imps[0].handle
        )
    );
    let strings = read("strings.tsv");
    assert_eq!(
        strings,
        format!(
            "# handle\tlen\tencoding\txref_cnt\tfirst_fn\n{}\t5\tutf8\t1\t0x{f1:x}\n",
            facts.strs[0].handle
        )
    );
    let xrefs = read("xrefs.tsv");
    assert_eq!(
        xrefs,
        format!(
            "# from_va\tto_va\tfn_va\tkind\n0x{:x}\t0x{:x}\t0x{f1:x}\taddr\n",
            f1 + 4,
            base + 0x8000
        )
    );
    for f in [
        "functions.tsv",
        "imports.tsv",
        "strings.tsv",
        "calls.tsv",
        "xrefs.tsv",
    ] {
        let text = read(f);
        for w in ["guess", "evidenced", "verified", "human", "hello"] {
            assert!(!text.to_ascii_lowercase().contains(w), "{f} contains {w}");
        }
    }

    // MANIFEST records every idx/ file exactly as published.
    for (name, e) in &m1.idx_files {
        assert_eq!(e.sha256, Sha256::digest(read(name).as_bytes()), "{name}");
    }

    // A generation with unchanged idx/ content rewrites no idx/ file.
    let inodes = |ws: &WorkspaceStore| -> Vec<u64> {
        lyse_render::IDX_FILE_NAMES
            .iter()
            .map(|n| fs::metadata(ws.idx_dir().join(n)).unwrap().ino())
            .collect()
    };
    let before = inodes(&ws);
    let m2 = ws
        .sync_claims_seq_and_publish(&overlay, 0, IsolationTier::MicrovmStrict)
        .unwrap();
    assert_eq!(m2.generation, m1.generation + 1);
    assert_eq!(inodes(&ws), before);
    let on_disk = Manifest::parse(&fs::read_to_string(ws.manifest_path()).unwrap()).unwrap();
    assert_eq!(on_disk, m2);

    // Every fn/*.asm of the open is on disk.
    for va in [f1, f2, f3] {
        assert!(ws.fn_dir().join(format!("0x{va:x}.asm")).is_file());
    }
}

#[test]
fn w2_batch_t2_publication_and_bg_t2_selection() {
    let dir = TempDir::new("w2-batch");
    let state = dir.path();
    let base = 0x1000_4000u64;
    let (f1, f2) = (base, base + 0x100);
    let slice = SliceSha256::digest(b"w2-batch-slice");
    let mut ws = WorkspaceStore::open(state, slice, Duration::ZERO).unwrap();
    let overlay = lyse_render::ClaimsOverlay::default();
    let m0 = ws
        .ingest_t0_t1_and_publish(
            BinarySha256::digest(b"w2-batch-bin"),
            SliceId::Thin,
            &w2_facts(base),
            &overlay,
            0,
            IsolationTier::MicrovmStrict,
        )
        .unwrap();

    // Degree ties (2 each) break on size: f2 (0x60) before f1 (0x40). Library f3 is out.
    assert_eq!(ws.select_top_app_fns_for_bg_t2(48).unwrap(), vec![f2, f1]);
    assert_eq!(ws.select_top_app_fns_for_bg_t2(1).unwrap(), vec![f2]);
    assert!(ws.select_top_app_fns_for_bg_t2(0).unwrap().is_empty());

    // Unknown-only batch publishes nothing.
    let t = sample_c_tokens(0xdead);
    assert!(matches!(
        ws.publish_decompiled_fns_batch(
            RenderEngine::Kuna,
            &[(0xdead, &t)],
            &overlay,
            0,
            IsolationTier::MicrovmStrict,
            false,
            true,
        ),
        Err(lyse_daemon::facts::FactsError::NotFound)
    ));
    assert_eq!(ws.current_generation(), m0.generation);

    // A batch is one generation with every file on disk and unknown VAs skipped.
    let (t1, t2) = (sample_c_tokens(f1), sample_c_tokens(f2));
    let m = ws
        .publish_decompiled_fns_batch(
            RenderEngine::Kuna,
            &[(f1, &t1), (f2, &t2), (0xdead, &t)],
            &overlay,
            0,
            IsolationTier::MicrovmStrict,
            false,
            true,
        )
        .unwrap();
    assert_eq!(m.generation, m0.generation + 1);
    assert_eq!(m.pseudocode_fns, 2);
    for va in [f1, f2] {
        let text = fs::read_to_string(ws.fn_dir().join(format!("0x{va:x}.c"))).unwrap();
        let header = FnFileHeader::parse_line(text.lines().next().unwrap()).unwrap();
        assert_eq!(header.generation, m.generation);
        assert_eq!(header.engine, RenderEngine::Kuna);
    }
    assert!(!ws.fn_dir().join("0xdead.c").exists());
    assert!(ws.select_top_app_fns_for_bg_t2(48).unwrap().is_empty());
}

#[test]
fn w2_wait_job_blocks_until_terminal_and_open_records_its_slice() {
    let dir = TempDir::new("w2-wait");
    let state = dir.path();
    let bin_bytes = b"W2-WAIT-JOB-sample-binary";
    let slice_sha = SliceSha256(*BinarySha256::digest(bin_bytes).as_sha256());
    let src_path = state.join("target.bin");
    fs::write(&src_path, bin_bytes).unwrap();

    let gate = Gate::new(false);
    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = false;
    let transport = MockZone2A::with_decomp_gate(0x1000_4000, Arc::clone(&gate));
    let daemon = LyseDaemon::start(cfg, transport).unwrap();
    let sock = daemon.sock_path().to_path_buf();

    // Unknown job: typed NotFound, no blocking.
    let missing = JobId::from_parts(1, [7; 10]).unwrap();
    assert!(matches!(
        send_daemon_req(
            &sock,
            &DaemonRequest::WaitJob {
                job_id: missing,
                timeout_secs: 30,
            }
        ),
        DaemonResponse::Error(TypedError {
            code: ErrorCode::NotFound,
            ..
        })
    ));

    // Open + WaitJob: terminal answer, and `pub/jobs.db` already names the opened slice.
    let open_job = match send_daemon_open(&sock, &File::open(&src_path).unwrap()) {
        DaemonResponse::JobAccepted { job_id, .. } => job_id,
        other => panic!("expected JobAccepted, got {other:?}"),
    };
    match send_daemon_req(
        &sock,
        &DaemonRequest::WaitJob {
            job_id: open_job,
            timeout_secs: 10,
        },
    ) {
        DaemonResponse::JobStatus {
            job_id,
            kind,
            state: st,
            ..
        } => {
            assert_eq!(
                (job_id, kind, st),
                (open_job, JobKind::Open, JobState::Done)
            );
        }
        other => panic!("unexpected WaitJob response: {other:?}"),
    }
    let jconn = open_immutable_ro(&state.join("pub/jobs.db")).unwrap();
    let (st, slice): (String, Option<String>) = jconn
        .query_row(
            "SELECT state, slice_sha256 FROM job WHERE job_id = ?1",
            params![open_job.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(st, "done");
    assert_eq!(slice, Some(slice_sha.to_string()));
    drop(jconn);

    // A blocked T2 view miss: WaitJob times out non-terminal, then wakes on completion.
    let vm_job = match send_daemon_req(
        &sock,
        &DaemonRequest::ViewMiss {
            slice_sha256: slice_sha,
            entry_va: 0x1000_4000,
            kind: FnRenderKind::C,
            wait: false,
            timeout_secs: 0,
        },
    ) {
        DaemonResponse::JobAccepted { job_id, .. } => job_id,
        other => panic!("expected JobAccepted, got {other:?}"),
    };
    let t0 = Instant::now();
    match send_daemon_req(
        &sock,
        &DaemonRequest::WaitJob {
            job_id: vm_job,
            timeout_secs: 1,
        },
    ) {
        DaemonResponse::JobStatus { state: st, .. } => assert!(!st.is_terminal(), "{st:?}"),
        other => panic!("unexpected WaitJob response: {other:?}"),
    }
    assert!(
        t0.elapsed() >= Duration::from_millis(900),
        "{:?}",
        t0.elapsed()
    );

    let releaser = {
        let gate = Arc::clone(&gate);
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(150));
            gate.release();
        })
    };
    let t1 = Instant::now();
    let waiters: Vec<_> = (0..3)
        .map(|_| {
            let sock = sock.clone();
            thread::spawn(move || {
                send_daemon_req(
                    &sock,
                    &DaemonRequest::WaitJob {
                        job_id: vm_job,
                        timeout_secs: 30,
                    },
                )
            })
        })
        .collect();
    for w in waiters {
        match w.join().unwrap() {
            DaemonResponse::JobStatus { state: st, .. } => assert_eq!(st, JobState::Done),
            other => panic!("unexpected WaitJob response: {other:?}"),
        }
    }
    releaser.join().unwrap();
    // Woken by the terminal transition, not by the 30 s timeout.
    assert!(t1.elapsed() < Duration::from_secs(5), "{:?}", t1.elapsed());
    assert!(
        state
            .join("ws")
            .join(slice_sha.to_string())
            .join("fn/0x10004000.c")
            .is_file()
    );
}

#[test]
fn w2_bg_t2_warms_app_functions_in_batches_after_open() {
    let dir = TempDir::new("w2-bg-t2");
    let state = dir.path();
    let bin_bytes = b"W2-BG-T2-sample-binary";
    let slice_sha = SliceSha256(*BinarySha256::digest(bin_bytes).as_sha256());
    let src_path = state.join("target.bin");
    fs::write(&src_path, bin_bytes).unwrap();

    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = false;
    cfg.bg_t2 = true;
    let transport = MockZone2A::new(0x1000_4000);
    let daemon =
        LyseDaemon::start(cfg, Arc::clone(&transport) as Arc<dyn Zone2ATransport>).unwrap();

    let open_job = match send_daemon_open(daemon.sock_path(), &File::open(&src_path).unwrap()) {
        DaemonResponse::JobAccepted { job_id, .. } => job_id,
        other => panic!("expected JobAccepted, got {other:?}"),
    };
    let (st, _, err) = wait_for_job_terminal(daemon.sock_path(), open_job, Duration::from_secs(5));
    assert_eq!(st, JobState::Done, "{err:?}");

    let fn_dir = state.join("ws").join(slice_sha.to_string()).join("fn");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !(fn_dir.join("0x10004000.c").is_file() && fn_dir.join("0x10004100.c").is_file()) {
        assert!(Instant::now() < deadline, "background T2 never published");
        thread::sleep(Duration::from_millis(10));
    }
    // One batch, app functions only (library 0x10004200 is skipped), no per-function T2.
    assert_eq!(
        *transport.batch_calls.lock().unwrap(),
        vec![vec![0x1000_4100, 0x1000_4000]]
    );
    assert_eq!(transport.decomp_calls.load(Ordering::SeqCst), 0);
    assert!(!fn_dir.join("0x10004200.c").exists());

    // The warm-up job is a background-priority `decomp_t2` job that finishes `done`.
    let (bg_id, priority): (String, i64) = Connection::open(state.join("daemon/jobs.db"))
        .unwrap()
        .query_row(
            "SELECT job_id, priority FROM job WHERE kind = ?1",
            params![JobKind::DecompT2.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(priority, lyse_daemon::jobs::PRIORITY_BACKGROUND_T2);
    let (st, _, err) = wait_for_job_terminal(
        daemon.sock_path(),
        bg_id.parse().unwrap(),
        Duration::from_secs(5),
    );
    assert_eq!(st, JobState::Done, "{err:?}");
}

#[test]
fn w2_lysed_sock_is_not_bound_when_startup_fails_before_caps_and_jobs() {
    let dir = TempDir::new("w2-bind-order");
    let state = dir.path();
    // `pub/` is a regular file, so publishing `pub/caps.tsv` fails.
    fs::write(state.join("pub"), b"not a directory").unwrap();
    let cfg = DaemonConfig::new(state.to_path_buf());
    let sock = cfg.sock_path.clone();
    assert!(LyseDaemon::start(cfg, MockZone2A::new(0x1000_4000)).is_err());
    assert!(!sock.exists(), "lysed.sock bound before startup completed");

    // On success, the socket exists only alongside caps.tsv and jobs.db.
    fs::remove_file(state.join("pub")).unwrap();
    let cfg = DaemonConfig::new(state.to_path_buf());
    let daemon = LyseDaemon::start(cfg, MockZone2A::new(0x1000_4000)).unwrap();
    assert!(daemon.sock_path().exists());
    assert!(state.join("pub/caps.tsv").is_file());
    assert!(state.join("daemon/jobs.db").is_file());
}

#[cfg(target_vendor = "apple")]
#[test]
fn w2_render_apple_o_dsync_matches_libc() {
    assert_eq!(lyse_render::APPLE_O_DSYNC, libc::O_DSYNC);
}

/// V10 Wave 2: `fn_imm`, `fn_algo`, `fn_profile`, and `fn_bounds` publish into
/// `facts.db` as integers plus closed enum labels (INV-DB-5), with `u64` values stored
/// bit-preserving as `i64`, and a re-index replaces them.
#[test]
fn inv_db_5_v10_semantic_tables_publish_integers_and_closed_labels() {
    let dir = TempDir::new("inv-db-v10-semantics");
    let state = dir.path();
    let bin_sha = BinarySha256::digest(b"inv-db-v10-semantics-sample");
    let slice_sha = SliceSha256(*bin_sha.as_sha256());
    let base = 0x1000_4000u64;

    let mut facts = synthetic_t0_t1_facts(base);
    facts.fn_imms = vec![
        FnImmRecord {
            fn_va: base,
            insn_va: base + 4,
            val: 0x9e37_79b9_7f4a_7c15,
            width: 8,
        },
        FnImmRecord {
            fn_va: base,
            insn_va: base + 12,
            val: u64::MAX,
            width: 4,
        },
    ];
    facts.fn_algos = vec![
        FnAlgoRecord {
            fn_va: base,
            tag: AlgoTag::SplitMix64,
            hits: 3,
            total: 3,
        },
        FnAlgoRecord {
            fn_va: base + 0x100,
            tag: AlgoTag::SimdVector,
            hits: 1,
            total: 4,
        },
    ];
    let profile = |fn_va, n_xor| FnProfileRecord {
        fn_va,
        n_loops: 1,
        n_mul: 2,
        n_rot: 3,
        n_xor,
        n_tbl: 5,
        n_simd: u16::MAX,
    };
    // A repeated `fn_va` keeps the last record (`INSERT OR REPLACE`), as for `fn`.
    facts.fn_profiles = vec![profile(base, 1), profile(base, 4)];
    facts.fn_bounds = vec![FnBoundsRecord {
        fn_va: base + 0x100,
        frame_bytes: 0x120,
        buf_slot_off: -0x110,
        buf_slot_bytes: 0x100,
        guard_arg: 2,
        guard_kind: BoundsGuardKind::SignedMaxNoNegCheck,
        guard_lo: 0,
        guard_hi: u64::MAX,
        sink_kind: BoundsSinkKind::InlineCopyLoop,
        verdict: BoundsVerdict::SignedGuardBypass,
    }];
    // The records cross the wire unchanged.
    let frame = WorkerResponse::T0T1Result(Box::new(facts.clone()))
        .encode_frame()
        .unwrap();
    let WorkerResponse::T0T1Result(back) =
        WorkerResponse::decode_frame(&frame, MAX_FRAME_LEN).unwrap()
    else {
        panic!("expected T0T1Result");
    };
    assert_eq!(*back, facts);

    let mut ws = WorkspaceStore::open(state, slice_sha, Duration::from_millis(0)).unwrap();
    let ingest = |ws: &mut WorkspaceStore, facts: &T0T1Facts| {
        ws.ingest_t0_t1_and_publish(
            bin_sha,
            SliceId::Thin,
            facts,
            &lyse_render::ClaimsOverlay::default(),
            0,
            IsolationTier::MicrovmStrict,
        )
        .unwrap();
    };
    ingest(&mut ws, &facts);

    let conn = open_immutable_ro(&ws.published_facts_path()).unwrap();
    let names: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE name LIKE 'idx_fn_%' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for idx in [
        "idx_fn_algo_fn",
        "idx_fn_algo_tag",
        "idx_fn_imm_fn",
        "idx_fn_imm_val",
    ] {
        assert!(names.iter().any(|n| n == idx), "missing index {idx}");
    }

    // Every cell has the declared storage class: TEXT only for closed labels.
    let text_cols = ["tag", "guard_kind", "sink_kind", "verdict"];
    for table in ["fn_imm", "fn_algo", "fn_profile", "fn_bounds"] {
        let cols: Vec<String> = conn
            .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(!cols.is_empty(), "{table} missing");
        for col in cols {
            let want = if text_cols.contains(&col.as_str()) {
                "text"
            } else {
                "integer"
            };
            let bad: i64 = conn
                .query_row(
                    &format!("SELECT count(*) FROM {table} WHERE typeof({col}) != '{want}'"),
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(bad, 0, "{table}.{col} must be {want}");
        }
    }

    let imms: Vec<(u64, u64, u64, u8)> = conn
        .prepare("SELECT fn_va, insn_va, val, width FROM fn_imm ORDER BY insn_va")
        .unwrap()
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, i64>(2)? as u64,
                r.get::<_, i64>(3)? as u8,
            ))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let want: Vec<_> = facts
        .fn_imms
        .iter()
        .map(|r| (r.fn_va, r.insn_va, r.val, r.width))
        .collect();
    assert_eq!(imms, want);
    // Bit-preserving: `u64::MAX` is stored as `-1` and found by the `val` index.
    let hit: i64 = conn
        .query_row(
            "SELECT insn_va FROM fn_imm WHERE val = ?1",
            params![u64::MAX as i64],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(hit as u64, base + 12);

    let algos: Vec<(u64, String, u16, u16)> = conn
        .prepare("SELECT fn_va, tag, hits, total FROM fn_algo ORDER BY fn_va")
        .unwrap()
        .query_map([], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        algos,
        [
            (base, "splitmix64".to_string(), 3, 3),
            (base + 0x100, "simd-vector".to_string(), 1, 4),
        ]
    );

    let prof: (i64, i64, i64, i64) = conn
        .query_row(
            "SELECT count(*), n_xor, n_rot, n_simd FROM fn_profile",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(prof, (1, 4, 3, i64::from(u16::MAX)));

    #[allow(clippy::type_complexity)]
    let b: (i64, i64, i64, i64, i64, String, i64, i64, String, String) = conn
        .query_row(
            "SELECT fn_va, frame_bytes, buf_slot_off, buf_slot_bytes, guard_arg, guard_kind,
                    guard_lo, guard_hi, sink_kind, verdict FROM fn_bounds",
            [],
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
                    r.get(9)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        b,
        (
            (base + 0x100) as i64,
            0x120,
            -0x110,
            0x100,
            2,
            "signed-max-no-neg-check".to_string(),
            0,
            -1,
            "inline-copy".to_string(),
            "signed-guard-bypass".to_string(),
        )
    );
    WorkspaceStore::audit_published_text_cells(&ws.published_facts_path()).unwrap();
    for label in [
        "splitmix64",
        "none",
        "stack-write",
        "unknown",
        "bitmix-loop",
    ] {
        validate_facts_text_cell(label).unwrap();
    }
    drop(conn);

    // Re-indexing without semantic facts empties every table.
    ingest(&mut ws, &synthetic_t0_t1_facts(base));
    let conn = open_immutable_ro(&ws.published_facts_path()).unwrap();
    for table in ["fn_imm", "fn_algo", "fn_profile", "fn_bounds"] {
        let n: i64 = conn
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0, "{table} not cleared on re-index");
    }
}
