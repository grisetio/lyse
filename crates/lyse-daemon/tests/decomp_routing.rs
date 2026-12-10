#![forbid(unsafe_code)]

//! V3-2B decompiler routing over `lysed.sock`:
//! - `ViewDeep`: explicit T3 (`w-ghidra`) of one function, library functions included,
//!   gated on `decomp-deep` and on a provisioned T3 worker, with server-side `wait`
//! - automatic `T2 -> T3` fallback for `ViewMiss --c` when T2 fails, times out, or returns
//!   no tokens, and T3-only routing for rows without `decomp-fast` (RISC-V, MIPS)
//! - the clean T2 error when T3 is unavailable or fails too
//! - opt-in `Preanalyze` (whole-binary T2) while `Open` stays lazy
//! - `ILP32` data model for 32-bit target rows

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lyse_daemon::facts::WorkspaceStore;
use lyse_daemon::{DaemonConfig, LyseDaemon, Zone2ATransport};
use lyse_proto::attest::IsolationTier;
use lyse_proto::caps::{
    CapabilityCell, CapabilityKey, CapabilityMatrix, HostOsIsa, Operation, TargetFormatIsa,
};
use lyse_proto::id::{
    BinarySha256, FnContentHash, FnHashAlg, JobId, JobKind, JobState, Sha256, SliceId, SliceSha256,
};
use lyse_proto::manifest::{FnRenderKind, RenderEngine};
use lyse_proto::scm::send_with_fd;
use lyse_proto::token::{Keyword, Layout, Punct, Radix, Token, lookup_mnemonic};
use lyse_proto::wire::{
    CallKind, CallRecord, DaemonRequest, DaemonResponse, DecompileBatchEntry, ErrorCode, FnRecord,
    FnTokenStream, MAX_FRAME_LEN, SegKind, SegRecord, SliceRecord, T0T1Facts, TypedError,
    WireCodec, WorkerRequest, WorkerResponse, read_frame, write_frame,
};
use rusqlite::{Connection, params};

const BASE: u64 = 0x1000_4000;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let n = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "lyse-decomp-routing-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        make_tree_writable(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_tree_writable(p: &Path) {
    let Ok(meta) = fs::symlink_metadata(p) else {
        return;
    };
    if meta.is_dir() {
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
        if let Ok(entries) = fs::read_dir(p) {
            for e in entries.flatten() {
                make_tree_writable(&e.path());
            }
        }
    } else {
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o600));
    }
}

// ---------------------------------------------------------------------------
// Synthetic facts and tokens
// ---------------------------------------------------------------------------

fn asm_tokens(entry_va: u64) -> Vec<Token> {
    vec![
        Token::Number {
            value: entry_va,
            width: 64,
            radix: Radix::Hex,
        },
        Token::Punct(Punct::Colon),
        Token::Layout(Layout::Space),
        Token::Mnemonic(lookup_mnemonic("ret").unwrap()),
        Token::Layout(Layout::Newline),
    ]
}

fn c_tokens(entry_va: u64) -> Vec<Token> {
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
            value: 7,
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

fn app_va(i: usize) -> u64 {
    BASE + (i as u64) * 0x100
}

/// `n_app` application functions at `BASE + i * 0x100`, then one library function.
fn lib_va(n_app: usize) -> u64 {
    app_va(n_app)
}

fn facts(format: TargetFormatIsa, n_app: usize) -> T0T1Facts {
    let fn_rec = |va: u64, is_lib: bool| FnRecord {
        entry_va: va,
        size: 0x40,
        is_lib,
        lib_safe_token: is_lib.then_some(0),
        fn_content_hash: FnContentHash {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256::digest(&va.to_le_bytes()),
        },
        block_count: 1,
        sym: None,
        sym_safe_token: None,
        flags: 0,
    };
    let mut fns: Vec<FnRecord> = (0..n_app).map(|i| fn_rec(app_va(i), false)).collect();
    fns.push(fn_rec(lib_va(n_app), true));
    let asm_streams = fns
        .iter()
        .map(|f| FnTokenStream {
            entry_va: f.entry_va,
            tokens: asm_tokens(f.entry_va),
        })
        .collect();
    let calls = if n_app >= 2 {
        vec![CallRecord {
            from_va: app_va(0) + 8,
            to_va: app_va(1),
            kind: CallKind::Direct,
        }]
    } else {
        Vec::new()
    };
    T0T1Facts {
        format,
        segs: vec![SegRecord {
            va: BASE,
            size: (n_app as u64 + 1) * 0x100,
            file_off: 0,
            file_size: 0x100,
            perms: 5,
            kind: SegKind::Code,
            slice_offset: 0,
        }],
        fns,
        calls,
        xrefs: Vec::new(),
        strs: Vec::new(),
        imps: Vec::new(),
        syms: Vec::new(),
        asm_streams,
        fn_imms: Vec::new(),
        fn_algos: Vec::new(),
        fn_profiles: Vec::new(),
        fn_bounds: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Configurable Zone 2A mock
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum T2Mode {
    Ok,
    Fail(ErrorCode, u64),
    Empty,
}

struct RoutingZone2A {
    format: TargetFormatIsa,
    n_app: usize,
    t2: T2Mode,
    t3_fails: bool,
    t3_provisioned: Option<bool>,
    caps: CapabilityMatrix,
    t2_calls: Mutex<Vec<u64>>,
    t3_calls: Mutex<Vec<u64>>,
    batch_calls: Mutex<Vec<Vec<u64>>>,
}

impl RoutingZone2A {
    fn new(format: TargetFormatIsa, n_app: usize) -> Self {
        Self {
            format,
            n_app,
            t2: T2Mode::Ok,
            t3_fails: false,
            t3_provisioned: None,
            caps: CapabilityMatrix::wave1_default(),
            t2_calls: Mutex::new(Vec::new()),
            t3_calls: Mutex::new(Vec::new()),
            batch_calls: Mutex::new(Vec::new()),
        }
    }

    fn t2(mut self, mode: T2Mode) -> Self {
        self.t2 = mode;
        self
    }

    fn t3_provisioned(mut self, p: Option<bool>) -> Self {
        self.t3_provisioned = p;
        self
    }

    fn t3_fails(mut self) -> Self {
        self.t3_fails = true;
        self
    }

    fn without_cell(mut self, op: Operation) -> Self {
        let host = host_os_isa();
        let key = CapabilityKey {
            host,
            guest: host.default_guest(),
            target: self.format,
            op,
        };
        self.caps
            .insert(key, CapabilityCell::unsupported())
            .unwrap();
        self
    }

    fn t2_calls(&self) -> Vec<u64> {
        self.t2_calls.lock().unwrap().clone()
    }

    fn t3_calls(&self) -> Vec<u64> {
        self.t3_calls.lock().unwrap().clone()
    }

    fn batch_calls(&self) -> Vec<Vec<u64>> {
        self.batch_calls.lock().unwrap().clone()
    }
}

impl Zone2ATransport for RoutingZone2A {
    fn isolation_tier(&self) -> IsolationTier {
        IsolationTier::MicrovmStrict
    }

    fn prove_capabilities(&self) -> CapabilityMatrix {
        self.caps.clone()
    }

    fn t3_provisioned(&self) -> Option<bool> {
        self.t3_provisioned
    }

    fn send_request(
        &self,
        _binary_sha256: BinarySha256,
        _sample_path: &Path,
        req: &WorkerRequest,
    ) -> Result<WorkerResponse, TypedError> {
        match req {
            WorkerRequest::SliceScan { file_size, .. } => Ok(WorkerResponse::SliceTable {
                format: self.format,
                slices: vec![SliceRecord {
                    slice_id: SliceId::Thin,
                    offset: 0,
                    length: *file_size,
                }],
            }),
            WorkerRequest::AnalyzeT0T1 { .. } => Ok(WorkerResponse::T0T1Result(Box::new(facts(
                self.format,
                self.n_app,
            )))),
            WorkerRequest::DecompileT2 { entry_va, .. } => {
                self.t2_calls.lock().unwrap().push(*entry_va);
                match self.t2 {
                    T2Mode::Ok => Ok(WorkerResponse::DecompileResult {
                        entry_va: *entry_va,
                        engine: RenderEngine::Kuna,
                        tokens: c_tokens(*entry_va),
                    }),
                    T2Mode::Fail(code, detail) => Err(TypedError::new(code, detail)),
                    T2Mode::Empty => Ok(WorkerResponse::DecompileResult {
                        entry_va: *entry_va,
                        engine: RenderEngine::Kuna,
                        tokens: Vec::new(),
                    }),
                }
            }
            WorkerRequest::DecompileT2Batch { entry_vas, .. } => {
                self.batch_calls.lock().unwrap().push(entry_vas.clone());
                Ok(WorkerResponse::DecompileBatchResult {
                    engine: RenderEngine::Kuna,
                    results: entry_vas
                        .iter()
                        .map(|&va| DecompileBatchEntry {
                            entry_va: va,
                            tokens: c_tokens(va),
                            diags: Vec::new(),
                        })
                        .collect(),
                })
            }
            WorkerRequest::DecompileT3 { entry_va, .. } => {
                self.t3_calls.lock().unwrap().push(*entry_va);
                if self.t3_fails {
                    return Err(TypedError::new(ErrorCode::WorkerFailed, 999));
                }
                Ok(WorkerResponse::DecompileResult {
                    entry_va: *entry_va,
                    engine: RenderEngine::Ghidra,
                    tokens: c_tokens(*entry_va),
                })
            }
            _ => Err(TypedError::new(ErrorCode::Unsupported, 0)),
        }
    }
}

fn host_os_isa() -> HostOsIsa {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        HostOsIsa::MacosArm64
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        HostOsIsa::LinuxArm64
    } else {
        HostOsIsa::LinuxX86_64
    }
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

struct Harness {
    _dir: TempDir,
    state: PathBuf,
    daemon: Option<LyseDaemon>,
    transport: Arc<RoutingZone2A>,
    slice: SliceSha256,
}

impl Harness {
    /// Start `lysed` with background T3 and background T2 off (unless `bg_t3`), then
    /// open one sample and wait for the open job.
    fn open(label: &str, transport: RoutingZone2A, bg_t3: bool) -> Self {
        let dir = TempDir::new(label);
        let state = dir.path().to_path_buf();
        let bytes = format!("decomp-routing-sample-{label}");
        let slice = SliceSha256(*BinarySha256::digest(bytes.as_bytes()).as_sha256());
        let src = state.join("target.bin");
        fs::write(&src, bytes.as_bytes()).unwrap();

        let mut cfg = DaemonConfig::new(state.clone());
        cfg.enable_background_t3 = bg_t3;
        cfg.bg_t2 = false;
        let transport = Arc::new(transport);
        let daemon =
            LyseDaemon::start(cfg, Arc::clone(&transport) as Arc<dyn Zone2ATransport>).unwrap();
        let h = Self {
            _dir: dir,
            state,
            daemon: Some(daemon),
            transport,
            slice,
        };
        let job = match h.open_sample(&src) {
            DaemonResponse::JobAccepted { job_id, .. } => job_id,
            other => panic!("expected JobAccepted for Open, got {other:?}"),
        };
        let (st, err) = h.wait(job);
        assert_eq!(st, JobState::Done, "open failed: {err:?}");
        h
    }

    fn sock(&self) -> PathBuf {
        self.daemon.as_ref().unwrap().sock_path().to_path_buf()
    }

    fn connect(&self) -> UnixStream {
        let s = UnixStream::connect(self.sock()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        s
    }

    fn req(&self, req: &DaemonRequest) -> DaemonResponse {
        let mut s = self.connect();
        write_frame(&mut s, req).unwrap();
        read_frame(&mut s, MAX_FRAME_LEN).unwrap()
    }

    fn open_sample(&self, path: &Path) -> DaemonResponse {
        let file = File::open(path).unwrap();
        let req = DaemonRequest::Open {
            expected_size: file.metadata().unwrap().len(),
        };
        let frame = req.encode_frame().unwrap();
        let mut s = self.connect();
        let sent = send_with_fd(&s, &frame, file.as_fd()).unwrap();
        if sent < frame.len() {
            s.write_all(&frame[sent..]).unwrap();
        }
        read_frame(&mut s, MAX_FRAME_LEN).unwrap()
    }

    fn wait(&self, job_id: JobId) -> (JobState, Option<TypedError>) {
        match self.req(&DaemonRequest::WaitJob {
            job_id,
            timeout_secs: 10,
        }) {
            DaemonResponse::JobStatus { state, error, .. } => (state, error),
            other => panic!("unexpected WaitJob response: {other:?}"),
        }
    }

    fn view_miss_c(&self, entry_va: u64) -> DaemonResponse {
        self.req(&DaemonRequest::ViewMiss {
            slice_sha256: self.slice,
            entry_va,
            kind: FnRenderKind::C,
            wait: false,
            timeout_secs: 0,
        })
    }

    fn accepted(resp: DaemonResponse) -> JobId {
        match resp {
            DaemonResponse::JobAccepted { job_id, .. } => job_id,
            other => panic!("expected JobAccepted, got {other:?}"),
        }
    }

    fn fn_c_path(&self, entry_va: u64) -> PathBuf {
        self.state
            .join("ws")
            .join(self.slice.to_string())
            .join("fn")
            .join(format!("0x{entry_va:x}.c"))
    }

    /// `engine=` of the published `fn/0x<va>.c` header line.
    fn c_engine(&self, entry_va: u64) -> Option<String> {
        let f = File::open(self.fn_c_path(entry_va)).ok()?;
        let mut line = String::new();
        BufReader::new(f).read_line(&mut line).ok()?;
        line.split_whitespace()
            .find_map(|w| w.strip_prefix("engine="))
            .map(str::to_string)
    }

    fn job_rows(&self, kind: JobKind) -> Vec<(i64, String)> {
        let conn = Connection::open(self.state.join("daemon/jobs.db")).unwrap();
        let mut stmt = conn
            .prepare("SELECT priority, state FROM job WHERE kind = ?1 ORDER BY created_ms")
            .unwrap();
        stmt.query_map(params![kind.as_str()], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    fn t3_calls_now(&self) -> Vec<u64> {
        self.transport.t3_calls()
    }

    fn stop(&mut self) {
        if let Some(d) = self.daemon.take() {
            d.stop();
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.stop();
    }
}

// ---------------------------------------------------------------------------
// ViewDeep
// ---------------------------------------------------------------------------

#[test]
fn view_deep_runs_t3_on_any_function_and_honors_wait() {
    let h = Harness::open(
        "view-deep",
        RoutingZone2A::new(TargetFormatIsa::MachoArm64, 2),
        false,
    );
    let lib = lib_va(2);

    // `wait = true`: the answer is the terminal `JobStatus` of a `decomp_t3` job.
    let resp = h.req(&DaemonRequest::ViewDeep {
        slice_sha256: h.slice,
        entry_va: lib,
        wait: true,
        timeout_secs: 10,
    });
    match resp {
        DaemonResponse::JobStatus {
            kind, state, error, ..
        } => {
            assert_eq!(
                (kind, state),
                (JobKind::DecompT3, JobState::Done),
                "{error:?}"
            );
        }
        other => panic!("expected JobStatus, got {other:?}"),
    }
    // Explicit T3 decompiles library functions (background T3 never does).
    assert_eq!(h.t3_calls_now(), vec![lib]);
    assert_eq!(h.c_engine(lib).as_deref(), Some("ghidra"));
    assert!(h.transport.t2_calls().is_empty());
    assert_eq!(h.job_rows(JobKind::DecompT3), vec![(0, "done".to_string())]);

    // `wait = false`: `JobAccepted`; a function that already has T3 output is not redone.
    let job = Harness::accepted(h.req(&DaemonRequest::ViewDeep {
        slice_sha256: h.slice,
        entry_va: lib,
        wait: false,
        timeout_secs: 0,
    }));
    assert_eq!(h.wait(job).0, JobState::Done);
    assert_eq!(h.t3_calls_now(), vec![lib]);

    // Unknown function: the job fails `NotFound(entry_va)`.
    let resp = h.req(&DaemonRequest::ViewDeep {
        slice_sha256: h.slice,
        entry_va: 0xdead_0000,
        wait: true,
        timeout_secs: 10,
    });
    match resp {
        DaemonResponse::JobStatus {
            state: JobState::Failed,
            error: Some(err),
            ..
        } => assert_eq!((err.code, err.detail), (ErrorCode::NotFound, 0xdead_0000)),
        other => panic!("expected failed JobStatus, got {other:?}"),
    }
}

#[test]
fn view_deep_is_unsupported_without_decomp_deep_or_w_ghidra() {
    // No `decomp-deep` cell for the row.
    let h = Harness::open(
        "view-deep-nocap",
        RoutingZone2A::new(TargetFormatIsa::MachoArm64, 2).without_cell(Operation::DecompDeep),
        false,
    );
    let resp = h.req(&DaemonRequest::ViewDeep {
        slice_sha256: h.slice,
        entry_va: app_va(0),
        wait: true,
        timeout_secs: 10,
    });
    assert!(
        matches!(resp, DaemonResponse::Unsupported { .. }),
        "{resp:?}"
    );
    assert!(h.job_rows(JobKind::DecompT3).is_empty());
    drop(h);

    // The transport knows `w-ghidra` is absent.
    let h = Harness::open(
        "view-deep-noworker",
        RoutingZone2A::new(TargetFormatIsa::MachoArm64, 2).t3_provisioned(Some(false)),
        true,
    );
    let resp = h.req(&DaemonRequest::ViewDeep {
        slice_sha256: h.slice,
        entry_va: app_va(0),
        wait: false,
        timeout_secs: 0,
    });
    assert!(
        matches!(resp, DaemonResponse::Unsupported { .. }),
        "{resp:?}"
    );
    // Background T3 is not queued for an absent worker either.
    assert!(h.job_rows(JobKind::DecompT3).is_empty());
    assert!(h.t3_calls_now().is_empty());
}

// ---------------------------------------------------------------------------
// Automatic T2 -> T3 fallback
// ---------------------------------------------------------------------------

#[test]
fn view_miss_c_falls_back_to_t3_when_t2_fails_times_out_or_is_empty() {
    for (label, mode) in [
        ("fail", T2Mode::Fail(ErrorCode::WorkerFailed, 77)),
        ("timeout", T2Mode::Fail(ErrorCode::Timeout, 0)),
        ("empty", T2Mode::Empty),
    ] {
        let h = Harness::open(
            &format!("fallback-{label}"),
            RoutingZone2A::new(TargetFormatIsa::MachoArm64, 2)
                .t2(mode)
                .t3_provisioned(Some(true)),
            false,
        );
        let va = app_va(1);
        let job = Harness::accepted(h.view_miss_c(va));
        let (st, err) = h.wait(job);
        assert_eq!(st, JobState::Done, "{label}: {err:?}");
        assert_eq!(h.transport.t2_calls(), vec![va], "{label}");
        assert_eq!(h.t3_calls_now(), vec![va], "{label}");
        assert_eq!(h.c_engine(va).as_deref(), Some("ghidra"), "{label}");
        // The fast path stays a `decomp_t2` job.
        assert_eq!(h.job_rows(JobKind::DecompT2).len(), 1, "{label}");
    }
}

#[test]
fn view_miss_c_keeps_t2_result_when_t3_is_unavailable_or_fails() {
    // T3 not provisioned (`--disable-bg-t3`, transport cannot tell): clean T2 error.
    let h = Harness::open(
        "no-t3",
        RoutingZone2A::new(TargetFormatIsa::MachoArm64, 2)
            .t2(T2Mode::Fail(ErrorCode::WorkerFailed, 77)),
        false,
    );
    let job = Harness::accepted(h.view_miss_c(app_va(0)));
    let (st, err) = h.wait(job);
    assert_eq!(st, JobState::Failed);
    let err = err.unwrap();
    assert_eq!((err.code, err.detail), (ErrorCode::WorkerFailed, 77));
    assert!(h.t3_calls_now().is_empty());
    drop(h);

    // The transport knows `w-ghidra` is absent, even with background T3 enabled.
    let h = Harness::open(
        "no-worker",
        RoutingZone2A::new(TargetFormatIsa::MachoArm64, 2)
            .t2(T2Mode::Fail(ErrorCode::Timeout, 3))
            .t3_provisioned(Some(false)),
        true,
    );
    let job = Harness::accepted(h.view_miss_c(app_va(0)));
    let (st, err) = h.wait(job);
    assert_eq!(st, JobState::Failed);
    let err = err.unwrap();
    assert_eq!((err.code, err.detail), (ErrorCode::Timeout, 3));
    assert!(h.t3_calls_now().is_empty());
    drop(h);

    // T3 is tried but fails too: the T2 error is reported, not the T3 one.
    let h = Harness::open(
        "t3-fails",
        RoutingZone2A::new(TargetFormatIsa::MachoArm64, 2)
            .t2(T2Mode::Fail(ErrorCode::WorkerFailed, 77))
            .t3_provisioned(Some(true))
            .t3_fails(),
        false,
    );
    let job = Harness::accepted(h.view_miss_c(app_va(0)));
    let (st, err) = h.wait(job);
    assert_eq!(st, JobState::Failed);
    let err = err.unwrap();
    assert_eq!((err.code, err.detail), (ErrorCode::WorkerFailed, 77));
    assert_eq!(h.t3_calls_now(), vec![app_va(0)]);
    drop(h);

    // T2 returns no tokens and T3 fails: nothing to publish, a typed worker failure.
    let h = Harness::open(
        "empty-t3-fails",
        RoutingZone2A::new(TargetFormatIsa::MachoArm64, 2)
            .t2(T2Mode::Empty)
            .t3_provisioned(Some(true))
            .t3_fails(),
        false,
    );
    let job = Harness::accepted(h.view_miss_c(app_va(0)));
    let (st, err) = h.wait(job);
    assert_eq!(st, JobState::Failed);
    assert_eq!(err.map(|e| e.code), Some(ErrorCode::WorkerFailed));
    assert_eq!(h.t3_calls_now(), vec![app_va(0)]);
    assert!(!h.fn_c_path(app_va(0)).exists());
}

#[test]
fn view_miss_c_t2_success_never_touches_t3() {
    let h = Harness::open(
        "t2-ok",
        RoutingZone2A::new(TargetFormatIsa::MachoArm64, 2).t3_provisioned(Some(true)),
        false,
    );
    let job = Harness::accepted(h.view_miss_c(app_va(0)));
    assert_eq!(h.wait(job).0, JobState::Done);
    assert_eq!(h.transport.t2_calls(), vec![app_va(0)]);
    assert!(h.t3_calls_now().is_empty());
    assert_eq!(h.c_engine(app_va(0)).as_deref(), Some("kuna"));
}

#[test]
fn view_miss_c_on_rows_without_decomp_fast_routes_to_t3() {
    for format in [
        TargetFormatIsa::ElfRiscv64,
        TargetFormatIsa::ElfRiscv32,
        TargetFormatIsa::ElfMips,
    ] {
        let h = Harness::open(
            &format!("t3-only-{}", format.as_str()),
            RoutingZone2A::new(format, 2).t3_provisioned(Some(true)),
            false,
        );
        let va = app_va(0);
        let job = match h.view_miss_c(va) {
            DaemonResponse::JobAccepted { job_id, .. } => job_id,
            other => panic!("{format:?}: expected JobAccepted, got {other:?}"),
        };
        match h.req(&DaemonRequest::WaitJob {
            job_id: job,
            timeout_secs: 10,
        }) {
            DaemonResponse::JobStatus {
                kind, state, error, ..
            } => assert_eq!(
                (kind, state),
                (JobKind::DecompT3, JobState::Done),
                "{format:?}: {error:?}"
            ),
            other => panic!("unexpected WaitJob response: {other:?}"),
        }
        assert!(h.transport.t2_calls().is_empty(), "{format:?}");
        assert_eq!(h.t3_calls_now(), vec![va], "{format:?}");
        assert_eq!(h.c_engine(va).as_deref(), Some("ghidra"), "{format:?}");

        // No T2 engine covers the row, so whole-binary T2 is unsupported.
        let resp = h.req(&DaemonRequest::Preanalyze {
            slice_sha256: h.slice,
            wait: false,
            timeout_secs: 0,
        });
        assert!(
            matches!(resp, DaemonResponse::Unsupported { .. }),
            "{format:?}: {resp:?}"
        );
    }

    // Without a T3 worker the row stays unsupported and creates no job.
    let h = Harness::open(
        "t3-only-absent",
        RoutingZone2A::new(TargetFormatIsa::ElfRiscv64, 2).t3_provisioned(Some(false)),
        true,
    );
    let resp = h.view_miss_c(app_va(0));
    assert!(
        matches!(resp, DaemonResponse::Unsupported { .. }),
        "{resp:?}"
    );
    assert!(h.job_rows(JobKind::DecompT2).is_empty());
    assert!(h.job_rows(JobKind::DecompT3).is_empty());
}

// ---------------------------------------------------------------------------
// Preanalyze
// ---------------------------------------------------------------------------

#[test]
fn preanalyze_is_opt_in_and_decompiles_every_app_function_in_batches() {
    const N_APP: usize = 40;
    let h = Harness::open(
        "preanalyze",
        RoutingZone2A::new(TargetFormatIsa::ElfX86_64, N_APP),
        false,
    );

    // `Open` alone stays lazy: no decompilation and no C files.
    assert!(h.transport.batch_calls().is_empty());
    assert!(h.transport.t2_calls().is_empty());
    assert!(h.job_rows(JobKind::DecompT2).is_empty());
    assert!(!h.fn_c_path(app_va(0)).exists());

    let resp = h.req(&DaemonRequest::Preanalyze {
        slice_sha256: h.slice,
        wait: true,
        timeout_secs: 30,
    });
    match resp {
        DaemonResponse::JobStatus {
            kind, state, error, ..
        } => assert_eq!(
            (kind, state),
            (JobKind::DecompT2, JobState::Done),
            "{error:?}"
        ),
        other => panic!("expected JobStatus, got {other:?}"),
    }

    let batches = h.transport.batch_calls();
    let sizes: Vec<usize> = batches.iter().map(Vec::len).collect();
    assert_eq!(
        sizes,
        vec![
            lyse_daemon::daemon::PREANALYZE_BATCH,
            N_APP - lyse_daemon::daemon::PREANALYZE_BATCH
        ]
    );
    let mut seen: Vec<u64> = batches.concat();
    seen.sort_unstable();
    assert_eq!(seen, (0..N_APP).map(app_va).collect::<Vec<_>>());
    for i in 0..N_APP {
        assert_eq!(h.c_engine(app_va(i)).as_deref(), Some("kuna"), "fn {i}");
    }
    // Library functions are not decompiled.
    assert!(!h.fn_c_path(lib_va(N_APP)).exists());
    assert_eq!(h.job_rows(JobKind::DecompT2), vec![(0, "done".to_string())]);

    // A second run finds nothing left; `wait = false` answers `JobAccepted`.
    let job = Harness::accepted(h.req(&DaemonRequest::Preanalyze {
        slice_sha256: h.slice,
        wait: false,
        timeout_secs: 0,
    }));
    assert_eq!(h.wait(job).0, JobState::Done);
    assert_eq!(h.transport.batch_calls().len(), 2);
    assert!(h.transport.t2_calls().is_empty());
}

#[test]
fn preanalyze_without_workspace_fails_not_found_and_respects_caps() {
    let h = Harness::open(
        "preanalyze-missing",
        RoutingZone2A::new(TargetFormatIsa::ElfX86_64, 2),
        false,
    );
    let resp = h.req(&DaemonRequest::Preanalyze {
        slice_sha256: SliceSha256::digest(b"no such slice"),
        wait: true,
        timeout_secs: 10,
    });
    match resp {
        DaemonResponse::JobStatus {
            state: JobState::Failed,
            error: Some(err),
            ..
        } => assert_eq!(err.code, ErrorCode::NotFound),
        other => panic!("expected failed JobStatus, got {other:?}"),
    }
    drop(h);

    let h = Harness::open(
        "preanalyze-nocap",
        RoutingZone2A::new(TargetFormatIsa::ElfX86_64, 2).without_cell(Operation::DecompFast),
        false,
    );
    let resp = h.req(&DaemonRequest::Preanalyze {
        slice_sha256: h.slice,
        wait: true,
        timeout_secs: 10,
    });
    assert!(
        matches!(resp, DaemonResponse::Unsupported { .. }),
        "{resp:?}"
    );
    assert!(h.job_rows(JobKind::DecompT2).is_empty());
}

// ---------------------------------------------------------------------------
// ILP32 data model
// ---------------------------------------------------------------------------

#[test]
fn thirty_two_bit_rows_use_ilp32_data_model() {
    use lyse_render::DataModel;

    for (format, want) in [
        (TargetFormatIsa::ElfX86, DataModel::Ilp32),
        (TargetFormatIsa::ElfArm32, DataModel::Ilp32),
        (TargetFormatIsa::PeX86, DataModel::Ilp32),
        (TargetFormatIsa::ElfRiscv32, DataModel::Ilp32),
        (TargetFormatIsa::ElfMips, DataModel::Ilp32),
        (TargetFormatIsa::PeX86_64, DataModel::Llp64),
        (TargetFormatIsa::ElfX86_64, DataModel::Lp64),
        (TargetFormatIsa::ElfRiscv64, DataModel::Lp64),
        (TargetFormatIsa::MachoArm64, DataModel::Lp64),
    ] {
        let dir = TempDir::new(&format!("dm-{}", format.as_str()));
        let slice = SliceSha256::digest(format.as_str().as_bytes());
        let mut ws = WorkspaceStore::open(dir.path(), slice, Duration::from_millis(0)).unwrap();
        ws.ingest_t0_t1_and_publish(
            BinarySha256(*slice.as_sha256()),
            SliceId::Thin,
            &facts(format, 2),
            &lyse_render::ClaimsOverlay::default(),
            0,
            IsolationTier::MicrovmStrict,
        )
        .unwrap();
        assert_eq!(ws.data_model().unwrap(), want, "{format:?}");
    }

    // Through `lysed`: a 32-bit Arm ELF opens and its workspace reads back as ILP32.
    for format in [TargetFormatIsa::ElfX86, TargetFormatIsa::ElfArm32] {
        let mut h = Harness::open(
            &format!("dm-open-{}", format.as_str()),
            RoutingZone2A::new(format, 2),
            false,
        );
        let job = Harness::accepted(h.view_miss_c(app_va(0)));
        assert_eq!(h.wait(job).0, JobState::Done, "{format:?}");
        h.stop();
        let ws = WorkspaceStore::open(&h.state, h.slice, Duration::from_millis(0)).unwrap();
        assert_eq!(ws.data_model().unwrap(), DataModel::Ilp32, "{format:?}");
        assert_eq!(ws.target_format(), Some(format));
    }
}
