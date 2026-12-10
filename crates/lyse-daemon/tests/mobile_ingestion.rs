#![forbid(unsafe_code)]

//! End-to-end mobile static ingestion and Zone 3 integration tests:
//! - `.apk` with embedded native ELF slices (`is_primary` ordering, chunked extraction,
//!   SHA-256 verification, `facts.db` closed `mobile_fact` + `meta`, zero canary leaks)
//! - Pure-DEX `.apk` (zero embedded native slices -> container-only workspace)
//! - Decrypted `.ipa` (`InspectApk` -> `Unsupported` / `SizeLimitExceeded` -> `InspectIpa`,
//!   Mach-O extraction, Apple metadata + `mobile_fact`, zero canary leaks)
//! - FairPlay-encrypted `.ipa` fail-closed (both container-level and `w-native` defense-in-depth)
//!   plus extracted-slice SHA-256 mismatch fail-closed (zero broken workspace)
//! - Mobile Zone 3 trace (`lyse run` on `.apk`, pure-DEX `.apk`, and `.ipa` workspaces,
//!   container sample resolution, `INV-3-1` `Evidenced` cap, blob-only output, VM revert,
//!   and `lyse_trace_dap::LaunchConfig::validate` on launched `guest_program` paths)

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use lyse_daemon::facts::WorkspaceStore;
use lyse_daemon::util::open_immutable_ro;
use lyse_daemon::{DaemonConfig, LyseDaemon, TraceContext, Zone2ATransport, Zone3Service};
use lyse_proto::attest::IsolationTier;
use lyse_proto::caps::{
    CapabilityKey, CapabilityMatrix, HostOsIsa, Operation, SupportLevel, TargetFormatIsa,
};
use lyse_proto::claim::ClaimTier;
use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::id::{
    BinarySha256, FnContentHash, FnHashAlg, JobId, JobState, Sha256, SliceId, SliceSha256,
};
use lyse_proto::manifest::Manifest;
use lyse_proto::scm::send_with_fd;
use lyse_proto::token::{Layout, Punct, Radix, Token, lookup_mnemonic};
use lyse_proto::wire::{
    ContainerKind, DaemonRequest, DaemonResponse, EmbeddedSliceMeta, ErrorCode, FnRecord,
    FnTokenStream, ImpRecord, MAX_FRAME_LEN, MobileContainerFacts, RunTraceResponse, SegKind,
    SegRecord, SliceRecord, StrRecord, T0T1Facts, TraceBackendKind, TraceBreakpoint,
    TraceEndReason, TraceOutputStream, TraceScript, TypedError, WireCodec, WorkerRequest,
    WorkerResponse, Zone3TraceRequest, read_frame, write_frame,
};
use lyse_trace_dap::LaunchConfig;
use lyse_trace_dap::dap::{FrameDecoder, Json, encode_frame, parse_json, parse_u64_text};
use lyse_trace_dap::mock::MOCK_CANARY;
use lyse_vmm::zone3::{
    AndroidDeviceConfig, AndroidDeviceZone3, AndroidEmuEngine, AndroidEmulatorConfig,
    AndroidEmulatorZone3, DapEndpoint, DetonationSpec, DetonationVm, GuestArch, IosDeviceConfig,
    IosDeviceZone3, RevertStep, VphoneConfig, VphoneZone3, Zone3Backend, Zone3Error, Zone3Evidence,
    Zone3Proof, Zone3Refusal, Zone3Target,
};
use lyse_vmm::zone3_mobile::valid_ios_guest_executable_path;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Short temporary directory under `/tmp` so Unix socket paths stay well below macOS's
/// 104-byte `sun_path` limit.
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let n = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = PathBuf::from(format!("/tmp/lmob-{label}-{}-{n}", std::process::id()));
        let _ = make_tree_writable(&p);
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
// Socket Client & Tree Inspection Helpers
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

fn send_run_trace(sock: &Path, req: &Zone3TraceRequest) -> RunTraceResponse {
    let mut stream = UnixStream::connect(sock).expect("connect lysed.sock");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    write_frame(&mut stream, &DaemonRequest::RunTrace(req.clone())).expect("write RunTrace");
    read_frame(&mut stream, MAX_FRAME_LEN).expect("read RunTraceResponse")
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

fn job_slice_from_jobs_db(state_dir: &Path, job_id: JobId) -> Option<SliceSha256> {
    let conn =
        rusqlite::Connection::open(state_dir.join("daemon").join("jobs.db")).expect("open jobs.db");
    let raw: Option<String> = conn
        .query_row(
            "SELECT slice_sha256 FROM job WHERE job_id = ?1",
            rusqlite::params![job_id.to_string()],
            |r| r.get(0),
        )
        .expect("query job row");
    raw.and_then(|s| s.parse::<SliceSha256>().ok())
}

/// Recursively scan every regular file under `dir` and assert `needle` never appears.
fn assert_no_canary_in_tree(dir: &Path, needle: &[u8]) {
    if !dir.exists() {
        return;
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur).expect("read_dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let bytes = match fs::read(&path) {
                    Ok(b) => b,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => panic!("read file for canary audit: {e:?}"),
                };
                assert!(
                    !bytes.windows(needle.len()).any(|w| w == needle),
                    "CANARY LEAKED into {}",
                    path.display()
                );
            }
        }
    }
}

fn current_host_os_isa() -> HostOsIsa {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        HostOsIsa::MacosArm64
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        HostOsIsa::LinuxArm64
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        HostOsIsa::LinuxX86_64
    }
}

fn host_elf_format() -> TargetFormatIsa {
    match GuestArch::host().unwrap_or(GuestArch::Aarch64) {
        GuestArch::Aarch64 => TargetFormatIsa::ElfAarch64,
        GuestArch::X86_64 => TargetFormatIsa::ElfX86_64,
    }
}

fn sample_asm_tokens(entry_va: u64) -> Vec<Token> {
    let ret_idx = lookup_mnemonic("ret").unwrap();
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
        Token::Mnemonic(ret_idx),
        Token::Layout(Layout::Newline),
    ]
}

fn make_native_facts(format: TargetFormatIsa, entry_va: u64, str_seed: &[u8]) -> T0T1Facts {
    let str_handle = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(0x402000), str_seed);
    let imp_handle = Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::Va(0x403000), b"printf");
    T0T1Facts {
        format,
        segs: vec![SegRecord {
            va: 0,
            size: 0x4000,
            file_off: 0,
            file_size: 0x4000,
            perms: 0b101,
            kind: SegKind::Code,
            slice_offset: 0,
        }],
        fns: vec![FnRecord {
            entry_va,
            size: 32,
            is_lib: false,
            lib_safe_token: None,
            fn_content_hash: FnContentHash {
                alg: FnHashAlg::LyseFnHashV1,
                hash: Sha256::digest(str_seed),
            },
            block_count: 1,
            sym: None,
            sym_safe_token: None,
            flags: 0,
        }],
        calls: Vec::new(),
        xrefs: Vec::new(),
        strs: vec![StrRecord {
            handle: str_handle,
            va: Some(0x402000),
            file_off: 0x2000,
            len: str_seed.len() as u32,
        }],
        imps: vec![ImpRecord {
            handle: imp_handle,
            va: 0x403000,
            safe_token: None,
            stub_va: None,
            file_off: 0,
            byte_len: 0,
        }],
        syms: Vec::new(),
        asm_streams: vec![FnTokenStream {
            entry_va,
            tokens: sample_asm_tokens(entry_va),
        }],
        fn_imms: Vec::new(),
        fn_algos: Vec::new(),
        fn_profiles: Vec::new(),
        fn_bounds: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Configurable Mock Mobile Zone 2A Transport
// ---------------------------------------------------------------------------

enum ContainerRoute {
    Apk {
        facts: MobileContainerFacts,
        /// Uncompressed bytes keyed by `entry_index`.
        slices: HashMap<u32, Vec<u8>>,
        /// Max bytes per `SliceChunk` reply to exercise multi-chunk extraction.
        chunk_size: usize,
    },
    Ipa {
        /// Error returned by `InspectApk` before `lysed` falls back to `InspectIpa`.
        apk_error: TypedError,
        inspect_result: Result<MobileContainerFacts, TypedError>,
        slices: HashMap<u32, Vec<u8>>,
        chunk_size: usize,
    },
}

enum NativeRoute {
    Ok {
        format: TargetFormatIsa,
        facts: Box<T0T1Facts>,
    },
    ScanError(TypedError),
}

struct MockMobileZone2A {
    containers: HashMap<BinarySha256, ContainerRoute>,
    natives: HashMap<BinarySha256, NativeRoute>,
    extract_calls: Mutex<usize>,
}

impl MockMobileZone2A {
    fn new() -> Self {
        Self {
            containers: HashMap::new(),
            natives: HashMap::new(),
            extract_calls: Mutex::new(0),
        }
    }
}

impl Zone2ATransport for MockMobileZone2A {
    fn isolation_tier(&self) -> IsolationTier {
        IsolationTier::MicrovmStrict
    }

    fn prove_capabilities(&self) -> CapabilityMatrix {
        CapabilityMatrix::wave1_default()
    }

    fn send_request(
        &self,
        binary_sha256: BinarySha256,
        _sample_path: &Path,
        req: &WorkerRequest,
    ) -> Result<WorkerResponse, TypedError> {
        match req {
            WorkerRequest::SliceScan { file_size, .. } => {
                if self.containers.contains_key(&binary_sha256) {
                    return Ok(WorkerResponse::ZipContainerDetected);
                }
                match self.natives.get(&binary_sha256) {
                    Some(NativeRoute::Ok { format, .. }) => Ok(WorkerResponse::SliceTable {
                        format: *format,
                        slices: vec![SliceRecord {
                            slice_id: SliceId::Thin,
                            offset: 0,
                            length: *file_size,
                        }],
                    }),
                    Some(NativeRoute::ScanError(err)) => Ok(WorkerResponse::Error(*err)),
                    None => Ok(WorkerResponse::Error(TypedError::new(
                        ErrorCode::NotFound,
                        90,
                    ))),
                }
            }
            WorkerRequest::InspectApk { .. } => match self.containers.get(&binary_sha256) {
                Some(ContainerRoute::Apk { facts, .. }) => Ok(
                    WorkerResponse::MobileContainerResult(Box::new(facts.clone())),
                ),
                Some(ContainerRoute::Ipa { apk_error, .. }) => {
                    // `w-dex` returns `Unsupported` (or `SizeLimitExceeded`) for non-APK
                    // ZIP containers, causing `lysed` to fall back to `InspectIpa`.
                    Ok(WorkerResponse::Error(*apk_error))
                }
                None => Ok(WorkerResponse::Error(TypedError::new(
                    ErrorCode::NotFound,
                    91,
                ))),
            },
            WorkerRequest::InspectIpa { .. } => match self.containers.get(&binary_sha256) {
                Some(ContainerRoute::Ipa { inspect_result, .. }) => match inspect_result {
                    Ok(facts) => Ok(WorkerResponse::MobileContainerResult(Box::new(
                        facts.clone(),
                    ))),
                    Err(err) => Ok(WorkerResponse::Error(*err)),
                },
                _ => Ok(WorkerResponse::Error(TypedError::new(
                    ErrorCode::Unsupported,
                    0,
                ))),
            },
            WorkerRequest::ExtractContainerSlice {
                kind,
                entry_index,
                offset,
                max_len,
            } => {
                *self.extract_calls.lock().unwrap() += 1;
                let (slices, chunk_size) = match self.containers.get(&binary_sha256) {
                    Some(ContainerRoute::Apk {
                        slices, chunk_size, ..
                    }) if *kind == ContainerKind::Apk => (slices, *chunk_size),
                    Some(ContainerRoute::Ipa {
                        slices, chunk_size, ..
                    }) if *kind == ContainerKind::Ipa => (slices, *chunk_size),
                    _ => {
                        return Ok(WorkerResponse::Error(TypedError::new(
                            ErrorCode::Unsupported,
                            1,
                        )));
                    }
                };
                let Some(data) = slices.get(entry_index) else {
                    return Ok(WorkerResponse::Error(TypedError::new(
                        ErrorCode::NotFound,
                        *entry_index as u64,
                    )));
                };
                let off = (*offset as usize).min(data.len());
                let cap = (*max_len as usize).min(chunk_size.max(1));
                let end = (off + cap).min(data.len());
                let bytes = data[off..end].to_vec();
                let eof = end >= data.len();
                Ok(WorkerResponse::SliceChunk { bytes, eof })
            }
            WorkerRequest::AnalyzeT0T1 { .. } => match self.natives.get(&binary_sha256) {
                Some(NativeRoute::Ok { facts, .. }) => {
                    Ok(WorkerResponse::T0T1Result(facts.clone()))
                }
                _ => Ok(WorkerResponse::Error(TypedError::new(
                    ErrorCode::NotFound,
                    92,
                ))),
            },
            _ => Ok(WorkerResponse::Error(TypedError::new(
                ErrorCode::Unsupported,
                99,
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// In-test DAP Server Supporting Both `launch` and `attach` (Unix or TCP)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct DapTraceReport {
    commands: Vec<String>,
    launch_program: Option<String>,
    attach_pid: Option<u64>,
    attach_program: Option<String>,
    attach_stop_on_entry: Option<bool>,
    breakpoints_placed: Vec<u64>,
}

fn serve_dap_session<S: Read + Write>(
    mut stream: S,
    program: String,
    load_base: u64,
    mut deferred_module: Option<(String, String)>,
) -> DapTraceReport {
    let mut report = DapTraceReport::default();
    let mut dec = FrameDecoder::new();
    let mut buf = [0u8; 8192];
    let mut seq = 1i64;
    let mut pc = load_base + 0x1000;
    let mut pending_bps: VecDeque<u64> = VecDeque::new();
    let mut pending_start: Option<(i64, &'static str)> = None;
    let mut stop_on_entry = false;
    let mut running = false;
    let mut terminated = false;

    let send = |s: &mut S, seq_ref: &mut i64, mut fields: Vec<(String, Json)>| {
        fields.insert(0, ("seq".into(), Json::int(*seq_ref)));
        *seq_ref += 1;
        let frame = encode_frame(&Json::Obj(fields)).unwrap();
        let _ = s.write_all(&frame);
        let _ = s.flush();
    };

    loop {
        let body = match dec.next_frame() {
            Ok(Some(b)) => b,
            Ok(None) => match stream.read(&mut buf) {
                Ok(0) | Err(_) => return report,
                Ok(n) => {
                    dec.push(&buf[..n]);
                    continue;
                }
            },
            Err(_) => return report,
        };
        let Ok(msg) = parse_json(&body) else {
            return report;
        };
        if msg.get("type").and_then(Json::as_str) == Some("response") {
            continue;
        }
        let req_seq = msg.get("seq").and_then(Json::as_i64).unwrap_or(0);
        let cmd = msg
            .get("command")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();
        let args = msg.get("arguments").cloned().unwrap_or(Json::Null);
        report.commands.push(cmd.clone());

        match cmd.as_str() {
            "initialize" => send(
                &mut stream,
                &mut seq,
                vec![
                    ("type".into(), Json::str("response")),
                    ("request_seq".into(), Json::int(req_seq)),
                    ("command".into(), Json::str("initialize")),
                    ("success".into(), Json::Bool(true)),
                    (
                        "body".into(),
                        Json::obj([
                            ("supportsConfigurationDoneRequest", Json::Bool(true)),
                            ("supportsInstructionBreakpoints", Json::Bool(true)),
                            ("supportsTerminateRequest", Json::Bool(true)),
                        ]),
                    ),
                ],
            ),
            "launch" => {
                report.launch_program =
                    args.get("program").and_then(Json::as_str).map(String::from);
                stop_on_entry = args
                    .get("stopOnEntry")
                    .and_then(Json::as_bool)
                    .unwrap_or(false);
                pending_start = Some((req_seq, "launch"));
                send(
                    &mut stream,
                    &mut seq,
                    vec![
                        ("type".into(), Json::str("event")),
                        ("event".into(), Json::str("initialized")),
                        ("body".into(), Json::obj([])),
                    ],
                );
            }
            "attach" => {
                report.attach_pid = args.get("pid").and_then(Json::as_u64);
                report.attach_program =
                    args.get("program").and_then(Json::as_str).map(String::from);
                report.attach_stop_on_entry = args.get("stopOnEntry").and_then(Json::as_bool);
                assert_eq!(
                    report.attach_stop_on_entry,
                    Some(true),
                    "DAP attach must set stopOnEntry == true"
                );
                assert!(
                    report.attach_program.is_none(),
                    "DAP attach must omit program, got {:?}",
                    report.attach_program
                );
                stop_on_entry = report.attach_stop_on_entry == Some(true);
                pending_start = Some((req_seq, "attach"));
                send(
                    &mut stream,
                    &mut seq,
                    vec![
                        ("type".into(), Json::str("event")),
                        ("event".into(), Json::str("initialized")),
                        ("body".into(), Json::obj([])),
                    ],
                );
            }
            "configurationDone" => {
                send(
                    &mut stream,
                    &mut seq,
                    vec![
                        ("type".into(), Json::str("response")),
                        ("request_seq".into(), Json::int(req_seq)),
                        ("command".into(), Json::str("configurationDone")),
                        ("success".into(), Json::Bool(true)),
                    ],
                );
                if let Some((start_seq, start_cmd)) = pending_start.take() {
                    send(
                        &mut stream,
                        &mut seq,
                        vec![
                            ("type".into(), Json::str("response")),
                            ("request_seq".into(), Json::int(start_seq)),
                            ("command".into(), Json::str(start_cmd)),
                            ("success".into(), Json::Bool(true)),
                        ],
                    );
                }
                if deferred_module.is_some() {
                    // Emit an unrelated process image first; traced JNI `.so` loads later.
                    send(
                        &mut stream,
                        &mut seq,
                        vec![
                            ("type".into(), Json::str("event")),
                            ("event".into(), Json::str("module")),
                            (
                                "body".into(),
                                Json::obj([
                                    ("reason", Json::str("new")),
                                    (
                                        "module",
                                        Json::obj([
                                            ("id", Json::str("1")),
                                            ("name", Json::str("app_process64")),
                                            ("path", Json::str("/system/bin/app_process64")),
                                            ("addressRange", Json::str("0x70000000")),
                                        ]),
                                    ),
                                ]),
                            ),
                        ],
                    );
                } else {
                    let mod_name = program
                        .rsplit('/')
                        .next()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("target");
                    send(
                        &mut stream,
                        &mut seq,
                        vec![
                            ("type".into(), Json::str("event")),
                            ("event".into(), Json::str("module")),
                            (
                                "body".into(),
                                Json::obj([
                                    ("reason", Json::str("new")),
                                    (
                                        "module",
                                        Json::obj([
                                            ("id", Json::str("1")),
                                            ("name", Json::str(mod_name)),
                                            ("path", Json::str(program.clone())),
                                            ("addressRange", Json::str(format!("0x{load_base:x}"))),
                                        ]),
                                    ),
                                ]),
                            ),
                        ],
                    );
                }
                if stop_on_entry {
                    send(
                        &mut stream,
                        &mut seq,
                        vec![
                            ("type".into(), Json::str("event")),
                            ("event".into(), Json::str("stopped")),
                            (
                                "body".into(),
                                Json::obj([
                                    ("reason", Json::str("entry")),
                                    ("threadId", Json::int(1)),
                                    ("description", Json::str(MOCK_CANARY)),
                                ]),
                            ),
                        ],
                    );
                }
            }
            "setInstructionBreakpoints" => {
                let bps = args
                    .get("breakpoints")
                    .and_then(Json::as_array)
                    .map(<[Json]>::to_vec)
                    .unwrap_or_default();
                let mut addrs: Vec<u64> = bps
                    .iter()
                    .filter_map(|b| {
                        b.get("instructionReference")
                            .and_then(Json::as_str)
                            .and_then(parse_u64_text)
                    })
                    .collect();
                addrs.sort_unstable();
                addrs.dedup();
                report.breakpoints_placed = addrs.clone();
                pending_bps = addrs.into();
                let verified = bps
                    .iter()
                    .enumerate()
                    .map(|(i, _)| {
                        Json::obj([
                            ("id", Json::int(i as i64 + 1)),
                            ("verified", Json::Bool(true)),
                        ])
                    })
                    .collect();
                send(
                    &mut stream,
                    &mut seq,
                    vec![
                        ("type".into(), Json::str("response")),
                        ("request_seq".into(), Json::int(req_seq)),
                        ("command".into(), Json::str("setInstructionBreakpoints")),
                        ("success".into(), Json::Bool(true)),
                        (
                            "body".into(),
                            Json::obj([("breakpoints", Json::Arr(verified))]),
                        ),
                    ],
                );
                if running && let Some(next) = pending_bps.pop_front() {
                    pc = next;
                    running = false;
                    send(
                        &mut stream,
                        &mut seq,
                        vec![
                            ("type".into(), Json::str("event")),
                            ("event".into(), Json::str("stopped")),
                            (
                                "body".into(),
                                Json::obj([
                                    ("reason", Json::str("instruction breakpoint")),
                                    ("threadId", Json::int(1)),
                                ]),
                            ),
                        ],
                    );
                }
            }
            "continue" => {
                send(
                    &mut stream,
                    &mut seq,
                    vec![
                        ("type".into(), Json::str("response")),
                        ("request_seq".into(), Json::int(req_seq)),
                        ("command".into(), Json::str("continue")),
                        ("success".into(), Json::Bool(true)),
                        (
                            "body".into(),
                            Json::obj([("allThreadsContinued", Json::Bool(true))]),
                        ),
                    ],
                );
                if let Some((mod_name, mod_path)) = deferred_module.take() {
                    running = true;
                    send(
                        &mut stream,
                        &mut seq,
                        vec![
                            ("type".into(), Json::str("event")),
                            ("event".into(), Json::str("module")),
                            (
                                "body".into(),
                                Json::obj([
                                    ("reason", Json::str("new")),
                                    (
                                        "module",
                                        Json::obj([
                                            ("id", Json::str("2")),
                                            ("name", Json::str(mod_name)),
                                            ("path", Json::str(mod_path)),
                                            ("addressRange", Json::str(format!("0x{load_base:x}"))),
                                        ]),
                                    ),
                                ]),
                            ),
                        ],
                    );
                } else if let Some(next) = pending_bps.pop_front() {
                    pc = next;
                    running = false;
                    send(
                        &mut stream,
                        &mut seq,
                        vec![
                            ("type".into(), Json::str("event")),
                            ("event".into(), Json::str("stopped")),
                            (
                                "body".into(),
                                Json::obj([
                                    ("reason", Json::str("instruction breakpoint")),
                                    ("threadId", Json::int(1)),
                                ]),
                            ),
                        ],
                    );
                } else {
                    running = false;
                    send(
                        &mut stream,
                        &mut seq,
                        vec![
                            ("type".into(), Json::str("event")),
                            ("event".into(), Json::str("output")),
                            (
                                "body".into(),
                                Json::obj([
                                    ("category", Json::str("stdout")),
                                    (
                                        "output",
                                        Json::str(format!("{MOCK_CANARY} mobile stdout\n")),
                                    ),
                                ]),
                            ),
                        ],
                    );
                    send(
                        &mut stream,
                        &mut seq,
                        vec![
                            ("type".into(), Json::str("event")),
                            ("event".into(), Json::str("output")),
                            (
                                "body".into(),
                                Json::obj([
                                    ("category", Json::str("stderr")),
                                    (
                                        "output",
                                        Json::str(format!("{MOCK_CANARY} mobile stderr\n")),
                                    ),
                                ]),
                            ),
                        ],
                    );
                    send(
                        &mut stream,
                        &mut seq,
                        vec![
                            ("type".into(), Json::str("event")),
                            ("event".into(), Json::str("exited")),
                            ("body".into(), Json::obj([("exitCode", Json::int(0))])),
                        ],
                    );
                    send(
                        &mut stream,
                        &mut seq,
                        vec![
                            ("type".into(), Json::str("event")),
                            ("event".into(), Json::str("terminated")),
                            ("body".into(), Json::obj([])),
                        ],
                    );
                    terminated = true;
                }
            }
            "stackTrace" => send(
                &mut stream,
                &mut seq,
                vec![
                    ("type".into(), Json::str("response")),
                    ("request_seq".into(), Json::int(req_seq)),
                    ("command".into(), Json::str("stackTrace")),
                    ("success".into(), Json::Bool(true)),
                    (
                        "body".into(),
                        Json::obj([(
                            "stackFrames",
                            Json::Arr(vec![Json::obj([
                                ("id", Json::int(1000)),
                                ("name", Json::str(format!("evil_fn {MOCK_CANARY}"))),
                                (
                                    "instructionPointerReference",
                                    Json::str(format!("0x{pc:x}")),
                                ),
                                ("line", Json::int(0)),
                                ("column", Json::int(0)),
                            ])]),
                        )]),
                    ),
                ],
            ),
            "scopes" => send(
                &mut stream,
                &mut seq,
                vec![
                    ("type".into(), Json::str("response")),
                    ("request_seq".into(), Json::int(req_seq)),
                    ("command".into(), Json::str("scopes")),
                    ("success".into(), Json::Bool(true)),
                    (
                        "body".into(),
                        Json::obj([("scopes", Json::Arr(Vec::new()))]),
                    ),
                ],
            ),
            "terminate" => {
                send(
                    &mut stream,
                    &mut seq,
                    vec![
                        ("type".into(), Json::str("response")),
                        ("request_seq".into(), Json::int(req_seq)),
                        ("command".into(), Json::str("terminate")),
                        ("success".into(), Json::Bool(true)),
                    ],
                );
                if !terminated {
                    send(
                        &mut stream,
                        &mut seq,
                        vec![
                            ("type".into(), Json::str("event")),
                            ("event".into(), Json::str("terminated")),
                            ("body".into(), Json::obj([])),
                        ],
                    );
                    terminated = true;
                }
            }
            "disconnect" => {
                send(
                    &mut stream,
                    &mut seq,
                    vec![
                        ("type".into(), Json::str("response")),
                        ("request_seq".into(), Json::int(req_seq)),
                        ("command".into(), Json::str("disconnect")),
                        ("success".into(), Json::Bool(true)),
                    ],
                );
                return report;
            }
            other => send(
                &mut stream,
                &mut seq,
                vec![
                    ("type".into(), Json::str("response")),
                    ("request_seq".into(), Json::int(req_seq)),
                    ("command".into(), Json::str(other)),
                    ("success".into(), Json::Bool(false)),
                ],
            ),
        }
    }
}

fn spawn_dap_unix(
    listener: UnixListener,
    program: String,
    load_base: u64,
    deferred_module: Option<(String, String)>,
) -> thread::JoinHandle<DapTraceReport> {
    thread::spawn(move || match listener.accept() {
        Ok((s, _)) => serve_dap_session(s, program, load_base, deferred_module),
        Err(_) => DapTraceReport::default(),
    })
}

fn spawn_dap_tcp(
    listener: TcpListener,
    program: String,
    load_base: u64,
    deferred_module: Option<(String, String)>,
) -> thread::JoinHandle<DapTraceReport> {
    thread::spawn(move || match listener.accept() {
        Ok((s, _)) => serve_dap_session(s, program, load_base, deferred_module),
        Err(_) => DapTraceReport::default(),
    })
}

fn serve_mock_jdwp<S: Read + Write>(mut stream: S) {
    let mut hs = [0u8; 14];
    stream.read_exact(&mut hs).unwrap();
    assert_eq!(&hs, b"JDWP-Handshake");
    stream.write_all(b"JDWP-Handshake").unwrap();
    stream.flush().unwrap();

    let mut cmd1 = [0u8; 11];
    stream.read_exact(&mut cmd1).unwrap();
    assert_eq!(cmd1, [0, 0, 0, 11, 0, 0, 0, 1, 0x00, 1, 9]);
    stream
        .write_all(&[0, 0, 0, 11, 0, 0, 0, 1, 0x80, 0, 0])
        .unwrap();
    stream.flush().unwrap();

    let mut cmd2 = [0u8; 11];
    stream.read_exact(&mut cmd2).unwrap();
    assert_eq!(cmd2, [0, 0, 0, 11, 0, 0, 0, 2, 0x00, 1, 6]);
    stream
        .write_all(&[0, 0, 0, 11, 0, 0, 0, 2, 0x80, 0, 0])
        .unwrap();
    stream.flush().unwrap();
}

/// Pure-Rust mock JDWP responder synchronized with a stub `adb` script via `target_file` /
/// `ready_file`. Supports both `tcp:<port>` and `localfilesystem:<path>`.
fn spawn_mock_jdwp_server(
    target_file: PathBuf,
    ready_file: PathBuf,
    resumed: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let spec_str = loop {
            if let Ok(s) = fs::read_to_string(&target_file)
                && !s.is_empty()
            {
                break s;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for JDWP forward target at {}",
                target_file.display()
            );
            thread::sleep(Duration::from_millis(10));
        };
        if let Some(port_s) = spec_str.strip_prefix("tcp:") {
            let port: u16 = port_s.trim().parse().unwrap();
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
            fs::write(&ready_file, b"ok").unwrap();
            let (stream, _) = listener.accept().unwrap();
            serve_mock_jdwp(stream);
        } else if let Some(sock_s) = spec_str.strip_prefix("localfilesystem:") {
            let listener = UnixListener::bind(sock_s.trim()).unwrap();
            fs::write(&ready_file, b"ok").unwrap();
            let (stream, _) = listener.accept().unwrap();
            serve_mock_jdwp(stream);
        } else {
            panic!("unexpected JDWP target spec: {spec_str:?}");
        }
        resumed.store(true, Ordering::SeqCst);
    })
}

// ---------------------------------------------------------------------------
// Mock Mobile Zone 3 Backend (used for daemon container dispatch tests)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct MockMobileZone3Backend {
    kind: TraceBackendKind,
    root: PathBuf,
    guest_program: String,
    attach_pid: Option<u32>,
    deferred_module: Option<(String, String)>,
    recorded_specs: Mutex<Vec<DetonationSpec>>,
    launched_dirs: Mutex<Vec<PathBuf>>,
    dap_handles: Mutex<Vec<thread::JoinHandle<DapTraceReport>>>,
}

impl MockMobileZone3Backend {
    fn new(
        kind: TraceBackendKind,
        root: PathBuf,
        guest_program: impl Into<String>,
        attach_pid: Option<u32>,
        deferred_module: Option<(String, String)>,
    ) -> Self {
        Self {
            kind,
            root,
            guest_program: guest_program.into(),
            attach_pid,
            deferred_module,
            recorded_specs: Mutex::new(Vec::new()),
            launched_dirs: Mutex::new(Vec::new()),
            dap_handles: Mutex::new(Vec::new()),
        }
    }

    fn collect_reports(&self) -> Vec<DapTraceReport> {
        let handles = std::mem::take(&mut *self.dap_handles.lock().unwrap());
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    }
}

impl Zone3Backend for MockMobileZone3Backend {
    fn kind(&self) -> TraceBackendKind {
        self.kind
    }

    fn supports(&self, target: Zone3Target) -> bool {
        match self.kind {
            TraceBackendKind::AndroidEmulator | TraceBackendKind::AndroidDevice => {
                matches!(target, Zone3Target::AndroidApk(_))
            }
            TraceBackendKind::Vphone | TraceBackendKind::IosDevice => {
                matches!(target, Zone3Target::IosApp(GuestArch::Aarch64))
            }
            _ => false,
        }
    }

    fn max_concurrency(&self) -> usize {
        1
    }

    fn probe(&self) -> Result<Zone3Proof, Zone3Refusal> {
        Ok(Zone3Proof {
            backend: self.kind,
            tool: PathBuf::from("/mock-mobile-tool"),
            evidence: Zone3Evidence::new(),
        })
    }

    fn launch(&self, spec: &DetonationSpec) -> Result<DetonationVm, Zone3Error> {
        spec.validate()?;
        if !self.supports(spec.target) {
            return Err(Zone3Refusal::BackendMismatch.into());
        }
        let run_dir = self.root.join(&spec.run_id[..8]);
        fs::create_dir_all(&run_dir).unwrap();
        fs::write(run_dir.join("mobile-vm-state"), b"dirty").unwrap();
        let sock = run_dir.join("dap.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let h = spawn_dap_unix(
            listener,
            self.guest_program.clone(),
            0x5555_0000,
            self.deferred_module.clone(),
        );
        self.dap_handles.lock().unwrap().push(h);
        self.recorded_specs.lock().unwrap().push(spec.clone());
        self.launched_dirs.lock().unwrap().push(run_dir.clone());
        let mut vm = DetonationVm::new(
            self.kind,
            DapEndpoint::Unix(sock),
            self.guest_program.clone(),
        )
        .with_revert(RevertStep::RemoveDir(run_dir));
        if let Some(pid) = self.attach_pid {
            vm = vm.with_attach_pid(pid);
        }
        Ok(vm)
    }
}

// ---------------------------------------------------------------------------
// Integration Tests
// ---------------------------------------------------------------------------

#[test]
fn apk_with_embedded_native_slices_indexes_primary_and_leaks_zero_canaries() {
    let tmp = TempDir::new("apk");
    let state = tmp.path();

    let canary = "CANARY_MOBILE_APK_882211";
    // Synthetic APK bytes embedding the canary string in manifest/DEX/entry metadata.
    let apk_bytes =
        format!("PK\x03\x04AndroidManifest.xml {canary} classes.dex lib/arm64-v8a/libprimary.so")
            .into_bytes();
    let apk_sha = BinarySha256::digest(&apk_bytes);
    let apk_file_path = state.join("input.apk");
    fs::write(&apk_file_path, &apk_bytes).unwrap();

    // Two embedded native slices: secondary at entry_index=2, primary at entry_index=4.
    let secondary_so = b"\x7fELF-secondary-helper-library-bytes-0123456789".to_vec();
    let primary_so =
        format!("\x7fELF-primary-app-library-{canary}-payload-9876543210").into_bytes();
    let secondary_sha = Sha256::digest(&secondary_so);
    let primary_sha = Sha256::digest(&primary_so);

    let secondary_slice_sha = SliceSha256(secondary_sha);
    let primary_slice_sha = SliceSha256(primary_sha);

    let primary_pkg_sha = Sha256::digest(b"com.example.primary");
    let primary_basename_sha = Sha256::digest(format!("libprimary_{canary}.so").as_bytes());
    let secondary_basename_sha = Sha256::digest(format!("libsecondary_{canary}.so").as_bytes());
    let elf_fmt = host_elf_format();
    let apk_facts = MobileContainerFacts {
        kind: ContainerKind::Apk,
        entry_count: 8,
        badpack_flags: 0x03,
        signing_scheme_mask: 0x06,
        dex_count: 2,
        dex_class_count: 55,
        dex_method_count: 410,
        axml_permission_count: 4,
        axml_component_count: 7,
        arsc_entry_count: 99,
        info_plist_present: false,
        entitlements_count: 0,
        objc_class_count: 0,
        objc_method_count: 0,
        swift_type_count: 0,
        code_sig_flags: 0,
        fact_handles: vec![
            Handle::from_raw_bytes(
                HandleKind::Str,
                HandleLoc::FileOff(0x10),
                format!("android.permission.{canary}").as_bytes(),
            ),
            Handle::from_raw_bytes(
                HandleKind::Sym,
                HandleLoc::FileOff(0x80),
                format!("Lcom/example/{canary};").as_bytes(),
            ),
        ],
        package_name_sha256: Some(primary_pkg_sha),
        embedded_slices: vec![
            EmbeddedSliceMeta {
                entry_index: 2,
                name_handle: Handle::from_raw_bytes(
                    HandleKind::Str,
                    HandleLoc::FileOff(0x200),
                    format!("lib/arm64-v8a/libsecondary_{canary}.so").as_bytes(),
                ),
                format: elf_fmt,
                uncompressed_size: secondary_so.len() as u64,
                sha256: secondary_sha,
                is_primary: false,
                basename_sha256: secondary_basename_sha,
            },
            EmbeddedSliceMeta {
                entry_index: 4,
                name_handle: Handle::from_raw_bytes(
                    HandleKind::Str,
                    HandleLoc::FileOff(0x300),
                    format!("lib/arm64-v8a/libprimary_{canary}.so").as_bytes(),
                ),
                format: elf_fmt,
                uncompressed_size: primary_so.len() as u64,
                sha256: primary_sha,
                is_primary: true,
                basename_sha256: primary_basename_sha,
            },
        ],
    };

    let mut mock = MockMobileZone2A::new();
    mock.containers.insert(
        apk_sha,
        ContainerRoute::Apk {
            facts: apk_facts.clone(),
            slices: HashMap::from([(2, secondary_so.clone()), (4, primary_so.clone())]),
            // Small chunk size forces multiple `ExtractContainerSlice` round-trips.
            chunk_size: 16,
        },
    );
    mock.natives.insert(
        BinarySha256(primary_sha),
        NativeRoute::Ok {
            format: elf_fmt,
            facts: Box::new(make_native_facts(elf_fmt, 0x1100, canary.as_bytes())),
        },
    );
    mock.natives.insert(
        BinarySha256(secondary_sha),
        NativeRoute::Ok {
            format: elf_fmt,
            facts: Box::new(make_native_facts(elf_fmt, 0x2200, b"secondary-string")),
        },
    );
    let transport = Arc::new(mock);

    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = false;
    let daemon = LyseDaemon::start(cfg, transport.clone()).unwrap();

    let file = File::open(&apk_file_path).unwrap();
    let DaemonResponse::JobAccepted { job_id, .. } = send_daemon_open(daemon.sock_path(), &file)
    else {
        panic!("expected JobAccepted for APK open");
    };
    let (job_state, _, err) =
        wait_for_job_terminal(daemon.sock_path(), job_id, Duration::from_secs(10));
    assert_eq!(job_state, JobState::Done, "APK open failed: {err:?}");

    // Multi-chunk extraction ran more than once per slice.
    assert!(*transport.extract_calls.lock().unwrap() > 2);

    // Job slice MUST point to the primary native `.so` slice even though secondary had a lower entry_index.
    assert_eq!(
        job_slice_from_jobs_db(state, job_id),
        Some(primary_slice_sha)
    );

    // Both extracted `.so` slices are stored immutably at `samples/<slice_sha256>` with mode 0444.
    for (slice_sha, expected_bytes) in [
        (primary_slice_sha, &primary_so),
        (secondary_slice_sha, &secondary_so),
    ] {
        let sample_path = state.join("samples").join(slice_sha.to_string());
        assert_eq!(fs::read(&sample_path).unwrap(), *expected_bytes);
        assert_eq!(
            fs::metadata(&sample_path).unwrap().permissions().mode() & 0o777,
            0o444
        );
    }

    // Verify published primary workspace: MANIFEST, facts.db (INV-DB-5), native + mobile rows.
    let ws_pub = state.join("ws").join(primary_slice_sha.to_string());
    let manifest_text = fs::read_to_string(ws_pub.join("MANIFEST")).unwrap();
    let manifest = Manifest::parse(&manifest_text).unwrap();
    assert_eq!(manifest.slice_sha256, primary_slice_sha);
    assert_eq!(manifest.app_fns, 1);

    let facts_db_path = ws_pub.join("facts.db");
    let checked = WorkspaceStore::audit_published_text_cells(&facts_db_path).unwrap();
    assert!(checked > 20, "expected audited TEXT cells, got {checked}");

    let conn = open_immutable_ro(&facts_db_path).unwrap();
    let meta_val = |k: &str| -> String {
        conn.query_row("SELECT value FROM meta WHERE key = ?1", [k], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(meta_val("format"), elf_fmt.as_str());
    assert_eq!(meta_val("container_kind"), "apk");
    assert_eq!(meta_val("container_sha256"), apk_sha.to_string());
    assert_eq!(meta_val("container_entries"), "8");
    assert_eq!(meta_val("container_badpack_flags"), "3");
    assert_eq!(meta_val("container_signing_mask"), "6");
    assert_eq!(meta_val("dex_count"), "2");
    assert_eq!(meta_val("dex_classes"), "55");
    assert_eq!(meta_val("dex_methods"), "410");
    assert_eq!(meta_val("axml_permissions"), "4");
    assert_eq!(meta_val("axml_components"), "7");
    assert_eq!(meta_val("arsc_entries"), "99");
    assert_eq!(meta_val("embedded_slice_count"), "2");
    assert_eq!(
        meta_val("container_package_sha256"),
        primary_pkg_sha.to_hex()
    );
    assert_eq!(
        meta_val("slice_basename_sha256"),
        primary_basename_sha.to_hex()
    );

    let fn_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM fn", [], |r| r.get(0))
        .unwrap();
    assert_eq!(fn_count, 1);

    let mobile_rows: Vec<(String, String)> = {
        let mut stmt = conn
            .prepare("SELECT kind, handle FROM mobile_fact ORDER BY idx ASC")
            .unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    };
    assert_eq!(mobile_rows.len(), 4);
    assert_eq!(mobile_rows[0].0, "mobile_handle");
    assert_eq!(mobile_rows[1].0, "mobile_handle");
    assert_eq!(mobile_rows[2].0, "embedded_slice");
    assert_eq!(mobile_rows[3].0, "embedded_slice");
    drop(conn);

    // `WorkspaceStore::container_info` + S24 hash accessors resolve back to the original `.apk`.
    let ws_store = WorkspaceStore::open(state, primary_slice_sha, Duration::ZERO).unwrap();
    assert_eq!(
        ws_store.container_info().unwrap(),
        Some((ContainerKind::Apk, apk_sha))
    );
    assert_eq!(
        ws_store.container_package_sha256().unwrap(),
        Some(primary_pkg_sha)
    );
    assert_eq!(
        ws_store.slice_basename_sha256().unwrap(),
        Some(primary_basename_sha)
    );

    // INV-RED-1..7 & INV-DB-5: zero canary bytes anywhere in `ws/` or `pub/`.
    assert_no_canary_in_tree(&state.join("ws"), canary.as_bytes());
    assert_no_canary_in_tree(&state.join("pub"), canary.as_bytes());

    daemon.stop();
}

#[test]
fn pure_dex_apk_creates_container_only_workspace() {
    let tmp = TempDir::new("pure-dex");
    let state = tmp.path();

    let canary = "CANARY_PURE_DEX_994411";
    let apk_bytes = format!("PK\x03\x04AndroidManifest.xml classes.dex {canary}").into_bytes();
    let apk_sha = BinarySha256::digest(&apk_bytes);
    let container_slice = SliceSha256(*apk_sha.as_sha256());
    let apk_path = state.join("pure.apk");
    fs::write(&apk_path, &apk_bytes).unwrap();

    let pure_facts = MobileContainerFacts {
        kind: ContainerKind::Apk,
        entry_count: 5,
        badpack_flags: 0,
        signing_scheme_mask: 0x02,
        dex_count: 3,
        dex_class_count: 120,
        dex_method_count: 900,
        axml_permission_count: 2,
        axml_component_count: 3,
        arsc_entry_count: 40,
        info_plist_present: false,
        entitlements_count: 0,
        objc_class_count: 0,
        objc_method_count: 0,
        swift_type_count: 0,
        code_sig_flags: 0,
        fact_handles: vec![Handle::from_raw_bytes(
            HandleKind::Str,
            HandleLoc::FileOff(0x40),
            canary.as_bytes(),
        )],
        package_name_sha256: None,
        embedded_slices: Vec::new(),
    };

    let mut mock = MockMobileZone2A::new();
    mock.containers.insert(
        apk_sha,
        ContainerRoute::Apk {
            facts: pure_facts,
            slices: HashMap::new(),
            chunk_size: 4096,
        },
    );

    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = false;
    let daemon = LyseDaemon::start(cfg, Arc::new(mock)).unwrap();

    let file = File::open(&apk_path).unwrap();
    let DaemonResponse::JobAccepted { job_id, .. } = send_daemon_open(daemon.sock_path(), &file)
    else {
        panic!("expected JobAccepted");
    };
    let (job_state, _, err) =
        wait_for_job_terminal(daemon.sock_path(), job_id, Duration::from_secs(10));
    assert_eq!(
        job_state,
        JobState::Done,
        "pure-DEX APK open failed: {err:?}"
    );
    assert_eq!(job_slice_from_jobs_db(state, job_id), Some(container_slice));

    let ws_pub = state.join("ws").join(container_slice.to_string());
    let manifest = Manifest::parse(&fs::read_to_string(ws_pub.join("MANIFEST")).unwrap()).unwrap();
    assert_eq!(manifest.slice_sha256, container_slice);
    assert_eq!(manifest.app_fns, 0);
    assert!(!manifest.idx_files.is_empty());

    let facts_db = ws_pub.join("facts.db");
    WorkspaceStore::audit_published_text_cells(&facts_db).unwrap();

    let conn = open_immutable_ro(&facts_db).unwrap();
    let meta_val = |k: &str| -> String {
        conn.query_row("SELECT value FROM meta WHERE key = ?1", [k], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(meta_val("format"), "android-apk");
    assert_eq!(meta_val("container_kind"), "apk");
    assert_eq!(meta_val("container_sha256"), apk_sha.to_string());
    assert_eq!(meta_val("dex_count"), "3");
    assert_eq!(meta_val("dex_classes"), "120");
    assert_eq!(meta_val("embedded_slice_count"), "0");

    for table in ["seg", "fn", "call", "xref", "str", "imp"] {
        let count: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0, "table {table} must be empty for pure-DEX APK");
    }
    let mobile_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM mobile_fact", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mobile_count, 1);

    assert_no_canary_in_tree(&state.join("ws"), canary.as_bytes());
    assert_no_canary_in_tree(&state.join("pub"), canary.as_bytes());

    daemon.stop();
}

#[test]
fn decrypted_ipa_extracts_macho_and_records_apple_facts() {
    let tmp = TempDir::new("ipa");
    let state = tmp.path();

    let canary = "CANARY_MOBILE_IPA_773311";
    let ipa_bytes = format!("PK\x03\x04Payload/App.app/Info.plist {canary}").into_bytes();
    let ipa_sha = BinarySha256::digest(&ipa_bytes);
    let ipa_path = state.join("app.ipa");
    fs::write(&ipa_path, &ipa_bytes).unwrap();

    let macho_bytes = format!("\u{cf}\u{fa}\u{ed}\u{fe}macho-arm64-{canary}").into_bytes();
    let macho_sha = Sha256::digest(&macho_bytes);
    let macho_slice_sha = SliceSha256(macho_sha);

    let ipa_facts = MobileContainerFacts {
        kind: ContainerKind::Ipa,
        entry_count: 6,
        badpack_flags: 0,
        signing_scheme_mask: 0,
        dex_count: 0,
        dex_class_count: 0,
        dex_method_count: 0,
        axml_permission_count: 0,
        axml_component_count: 0,
        arsc_entry_count: 0,
        info_plist_present: true,
        entitlements_count: 5,
        objc_class_count: 17,
        objc_method_count: 84,
        swift_type_count: 12,
        code_sig_flags: 0x20000,
        fact_handles: vec![Handle::from_raw_bytes(
            HandleKind::Str,
            HandleLoc::FileOff(0x20),
            format!("com.example.{canary}").as_bytes(),
        )],
        package_name_sha256: None,
        embedded_slices: vec![EmbeddedSliceMeta {
            entry_index: 3,
            name_handle: Handle::from_raw_bytes(
                HandleKind::Str,
                HandleLoc::FileOff(0x100),
                format!("Payload/{canary}.app/App").as_bytes(),
            ),
            format: TargetFormatIsa::MachoArm64,
            uncompressed_size: macho_bytes.len() as u64,
            sha256: macho_sha,
            is_primary: true,
            basename_sha256: Sha256([0; 32]),
        }],
    };

    let mut mock = MockMobileZone2A::new();
    mock.containers.insert(
        ipa_sha,
        ContainerRoute::Ipa {
            apk_error: TypedError::new(ErrorCode::Unsupported, 0),
            inspect_result: Ok(ipa_facts),
            slices: HashMap::from([(3, macho_bytes.clone())]),
            chunk_size: 12,
        },
    );
    mock.natives.insert(
        BinarySha256(macho_sha),
        NativeRoute::Ok {
            format: TargetFormatIsa::MachoArm64,
            facts: Box::new(make_native_facts(
                TargetFormatIsa::MachoArm64,
                0x100004000,
                canary.as_bytes(),
            )),
        },
    );

    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = false;
    let daemon = LyseDaemon::start(cfg, Arc::new(mock)).unwrap();

    let file = File::open(&ipa_path).unwrap();
    let DaemonResponse::JobAccepted { job_id, .. } = send_daemon_open(daemon.sock_path(), &file)
    else {
        panic!("expected JobAccepted");
    };
    let (job_state, _, err) =
        wait_for_job_terminal(daemon.sock_path(), job_id, Duration::from_secs(10));
    assert_eq!(job_state, JobState::Done, "IPA open failed: {err:?}");
    assert_eq!(job_slice_from_jobs_db(state, job_id), Some(macho_slice_sha));

    let facts_db = state
        .join("ws")
        .join(macho_slice_sha.to_string())
        .join("facts.db");
    WorkspaceStore::audit_published_text_cells(&facts_db).unwrap();

    let conn = open_immutable_ro(&facts_db).unwrap();
    let meta_val = |k: &str| -> String {
        conn.query_row("SELECT value FROM meta WHERE key = ?1", [k], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(meta_val("format"), "macho-arm64");
    assert_eq!(meta_val("container_kind"), "ipa");
    assert_eq!(meta_val("container_sha256"), ipa_sha.to_string());
    assert_eq!(meta_val("info_plist_present"), "1");
    assert_eq!(meta_val("entitlements_count"), "5");
    assert_eq!(meta_val("objc_classes"), "17");
    assert_eq!(meta_val("objc_methods"), "84");
    assert_eq!(meta_val("swift_types"), "12");
    assert_eq!(meta_val("code_sig_flags"), "131072");

    let mobile_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM mobile_fact", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mobile_count, 2);

    assert_no_canary_in_tree(&state.join("ws"), canary.as_bytes());
    assert_no_canary_in_tree(&state.join("pub"), canary.as_bytes());

    daemon.stop();
}

#[test]
fn fairplay_encrypted_ipa_and_corrupted_slice_fail_closed_with_zero_workspace() {
    // Subtest A: `InspectIpa` reports FairPlay encryption (`ErrorCode::FairplayEncrypted`).
    {
        let tmp = TempDir::new("fp-ipa");
        let state = tmp.path();
        let ipa_bytes = b"PK\x03\x04Payload/Locked.app/Locked-FairPlay".to_vec();
        let ipa_sha = BinarySha256::digest(&ipa_bytes);
        let ipa_path = state.join("locked.ipa");
        fs::write(&ipa_path, &ipa_bytes).unwrap();

        let mut mock = MockMobileZone2A::new();
        mock.containers.insert(
            ipa_sha,
            ContainerRoute::Ipa {
                apk_error: TypedError::new(ErrorCode::Unsupported, 0),
                inspect_result: Err(TypedError::new(ErrorCode::FairplayEncrypted, 1)),
                slices: HashMap::new(),
                chunk_size: 4096,
            },
        );

        let mut cfg = DaemonConfig::new(state.to_path_buf());
        cfg.enable_background_t3 = false;
        let daemon = LyseDaemon::start(cfg, Arc::new(mock)).unwrap();

        let file = File::open(&ipa_path).unwrap();
        let DaemonResponse::JobAccepted { job_id, .. } =
            send_daemon_open(daemon.sock_path(), &file)
        else {
            panic!("expected JobAccepted");
        };
        let (job_state, _, err) =
            wait_for_job_terminal(daemon.sock_path(), job_id, Duration::from_secs(10));
        assert_eq!(job_state, JobState::Failed);
        assert_eq!(err, Some(TypedError::new(ErrorCode::FairplayEncrypted, 1)));

        // Zero broken workspaces or disassembly under `ws/`.
        let ws_entries: Vec<_> = fs::read_dir(state.join("ws")).unwrap().collect();
        assert!(
            ws_entries.is_empty(),
            "expected zero workspaces for FairPlay IPA, found {ws_entries:?}"
        );
        daemon.stop();
    }

    // Subtest B: defense-in-depth — `w-native` `SliceScan` detects FairPlay on extracted Mach-O.
    {
        let tmp = TempDir::new("fp-native");
        let state = tmp.path();
        let ipa_bytes = b"PK\x03\x04Payload/Locked2.app/Locked2".to_vec();
        let ipa_sha = BinarySha256::digest(&ipa_bytes);
        let ipa_path = state.join("locked2.ipa");
        fs::write(&ipa_path, &ipa_bytes).unwrap();

        let macho_bytes = b"\xcf\xfa\xed\xfefairplay-cryptid-1".to_vec();
        let macho_sha = Sha256::digest(&macho_bytes);

        let ipa_facts = MobileContainerFacts {
            kind: ContainerKind::Ipa,
            entry_count: 2,
            badpack_flags: 0,
            signing_scheme_mask: 0,
            dex_count: 0,
            dex_class_count: 0,
            dex_method_count: 0,
            axml_permission_count: 0,
            axml_component_count: 0,
            arsc_entry_count: 0,
            info_plist_present: true,
            entitlements_count: 0,
            objc_class_count: 0,
            objc_method_count: 0,
            swift_type_count: 0,
            code_sig_flags: 0,
            fact_handles: Vec::new(),
            package_name_sha256: None,
            embedded_slices: vec![EmbeddedSliceMeta {
                entry_index: 1,
                name_handle: Handle::from_raw_bytes(
                    HandleKind::Str,
                    HandleLoc::FileOff(0),
                    b"Locked2",
                ),
                format: TargetFormatIsa::MachoArm64,
                uncompressed_size: macho_bytes.len() as u64,
                sha256: macho_sha,
                is_primary: true,
                basename_sha256: Sha256([0; 32]),
            }],
        };

        let mut mock = MockMobileZone2A::new();
        mock.containers.insert(
            ipa_sha,
            ContainerRoute::Ipa {
                apk_error: TypedError::new(ErrorCode::Unsupported, 0),
                inspect_result: Ok(ipa_facts),
                slices: HashMap::from([(1, macho_bytes)]),
                chunk_size: 4096,
            },
        );
        mock.natives.insert(
            BinarySha256(macho_sha),
            NativeRoute::ScanError(TypedError::new(ErrorCode::FairplayEncrypted, 2)),
        );

        let mut cfg = DaemonConfig::new(state.to_path_buf());
        cfg.enable_background_t3 = false;
        let daemon = LyseDaemon::start(cfg, Arc::new(mock)).unwrap();

        let file = File::open(&ipa_path).unwrap();
        let DaemonResponse::JobAccepted { job_id, .. } =
            send_daemon_open(daemon.sock_path(), &file)
        else {
            panic!("expected JobAccepted");
        };
        let (job_state, _, err) =
            wait_for_job_terminal(daemon.sock_path(), job_id, Duration::from_secs(10));
        assert_eq!(job_state, JobState::Failed);
        assert_eq!(err, Some(TypedError::new(ErrorCode::FairplayEncrypted, 2)));
        assert!(fs::read_dir(state.join("ws")).unwrap().next().is_none());
        daemon.stop();
    }

    // Subtest C: extracted slice SHA-256 mismatch fails closed with `SampleHashMismatch`.
    {
        let tmp = TempDir::new("hash-bad");
        let state = tmp.path();
        let apk_bytes = b"PK\x03\x04corrupted-slice.apk".to_vec();
        let apk_sha = BinarySha256::digest(&apk_bytes);
        let apk_path = state.join("bad.apk");
        fs::write(&apk_path, &apk_bytes).unwrap();

        let tampered_bytes = b"\x7fELF-tampered-bytes".to_vec();
        let declared_sha = Sha256::digest(b"\x7fELF-original-bytes");

        let apk_facts = MobileContainerFacts {
            kind: ContainerKind::Apk,
            entry_count: 2,
            badpack_flags: 0,
            signing_scheme_mask: 0,
            dex_count: 1,
            dex_class_count: 1,
            dex_method_count: 1,
            axml_permission_count: 0,
            axml_component_count: 0,
            arsc_entry_count: 0,
            info_plist_present: false,
            entitlements_count: 0,
            objc_class_count: 0,
            objc_method_count: 0,
            swift_type_count: 0,
            code_sig_flags: 0,
            fact_handles: Vec::new(),
            package_name_sha256: None,
            embedded_slices: vec![EmbeddedSliceMeta {
                entry_index: 1,
                name_handle: Handle::from_raw_bytes(
                    HandleKind::Str,
                    HandleLoc::FileOff(0),
                    b"libbad.so",
                ),
                format: host_elf_format(),
                uncompressed_size: tampered_bytes.len() as u64,
                sha256: declared_sha,
                is_primary: true,
                basename_sha256: Sha256([0; 32]),
            }],
        };

        let mut mock = MockMobileZone2A::new();
        mock.containers.insert(
            apk_sha,
            ContainerRoute::Apk {
                facts: apk_facts,
                slices: HashMap::from([(1, tampered_bytes)]),
                chunk_size: 4096,
            },
        );

        let mut cfg = DaemonConfig::new(state.to_path_buf());
        cfg.enable_background_t3 = false;
        let daemon = LyseDaemon::start(cfg, Arc::new(mock)).unwrap();

        let file = File::open(&apk_path).unwrap();
        let DaemonResponse::JobAccepted { job_id, .. } =
            send_daemon_open(daemon.sock_path(), &file)
        else {
            panic!("expected JobAccepted");
        };
        let (job_state, _, err) =
            wait_for_job_terminal(daemon.sock_path(), job_id, Duration::from_secs(10));
        assert_eq!(job_state, JobState::Failed);
        assert_eq!(err.map(|e| e.code), Some(ErrorCode::SampleHashMismatch));
        assert!(fs::read_dir(state.join("ws")).unwrap().next().is_none());
        daemon.stop();
    }
}

#[test]
fn mobile_zone3_trace_resolves_container_enforces_inv_3_1_and_reverts() {
    let tmp = TempDir::new("z3-mob");
    let state = tmp.path();

    // 1. Prepare both an APK (with embedded native ELF slice) and a decrypted IPA.
    let apk_bytes = b"PK\x03\x04zone3-android-container.apk".to_vec();
    let apk_sha = BinarySha256::digest(&apk_bytes);
    let apk_path = state.join("app.apk");
    fs::write(&apk_path, &apk_bytes).unwrap();

    let so_bytes = b"\x7fELF-android-native-slice".to_vec();
    let so_sha = Sha256::digest(&so_bytes);
    let so_slice_sha = SliceSha256(so_sha);
    let elf_fmt = host_elf_format();

    let ipa_bytes = b"PK\x03\x04zone3-ios-container.ipa".to_vec();
    let ipa_sha = BinarySha256::digest(&ipa_bytes);
    let ipa_path = state.join("app.ipa");
    fs::write(&ipa_path, &ipa_bytes).unwrap();

    let macho_bytes = b"\xcf\xfa\xed\xfe-ios-macho-slice".to_vec();
    let macho_sha = Sha256::digest(&macho_bytes);
    let macho_slice_sha = SliceSha256(macho_sha);

    let mut mock2a = MockMobileZone2A::new();
    mock2a.containers.insert(
        apk_sha,
        ContainerRoute::Apk {
            facts: MobileContainerFacts {
                kind: ContainerKind::Apk,
                entry_count: 3,
                badpack_flags: 0,
                signing_scheme_mask: 2,
                dex_count: 1,
                dex_class_count: 10,
                dex_method_count: 25,
                axml_permission_count: 1,
                axml_component_count: 1,
                arsc_entry_count: 5,
                info_plist_present: false,
                entitlements_count: 0,
                objc_class_count: 0,
                objc_method_count: 0,
                swift_type_count: 0,
                code_sig_flags: 0,
                fact_handles: Vec::new(),
                package_name_sha256: Some(Sha256::digest(b"com.example.android")),
                embedded_slices: vec![EmbeddedSliceMeta {
                    entry_index: 2,
                    name_handle: Handle::from_raw_bytes(
                        HandleKind::Str,
                        HandleLoc::FileOff(0),
                        b"libapp.so",
                    ),
                    format: elf_fmt,
                    uncompressed_size: so_bytes.len() as u64,
                    sha256: so_sha,
                    is_primary: true,
                    basename_sha256: Sha256::digest(b"libapp.so"),
                }],
            },
            slices: HashMap::from([(2, so_bytes)]),
            chunk_size: 4096,
        },
    );
    mock2a.natives.insert(
        BinarySha256(so_sha),
        NativeRoute::Ok {
            format: elf_fmt,
            facts: Box::new(make_native_facts(elf_fmt, 0x1100, b"android-fn")),
        },
    );

    mock2a.containers.insert(
        ipa_sha,
        ContainerRoute::Ipa {
            apk_error: TypedError::new(ErrorCode::Unsupported, 0),
            inspect_result: Ok(MobileContainerFacts {
                kind: ContainerKind::Ipa,
                entry_count: 3,
                badpack_flags: 0,
                signing_scheme_mask: 0,
                dex_count: 0,
                dex_class_count: 0,
                dex_method_count: 0,
                axml_permission_count: 0,
                axml_component_count: 0,
                arsc_entry_count: 0,
                info_plist_present: true,
                entitlements_count: 2,
                objc_class_count: 4,
                objc_method_count: 9,
                swift_type_count: 3,
                code_sig_flags: 0,
                fact_handles: Vec::new(),
                package_name_sha256: None,
                embedded_slices: vec![EmbeddedSliceMeta {
                    entry_index: 2,
                    name_handle: Handle::from_raw_bytes(
                        HandleKind::Str,
                        HandleLoc::FileOff(0),
                        b"Payload/App.app/App",
                    ),
                    format: TargetFormatIsa::MachoArm64,
                    uncompressed_size: macho_bytes.len() as u64,
                    sha256: macho_sha,
                    is_primary: true,
                    basename_sha256: Sha256::digest(b"App"),
                }],
            }),
            slices: HashMap::from([(2, macho_bytes)]),
            chunk_size: 4096,
        },
    );
    mock2a.natives.insert(
        BinarySha256(macho_sha),
        NativeRoute::Ok {
            format: TargetFormatIsa::MachoArm64,
            facts: Box::new(make_native_facts(
                TargetFormatIsa::MachoArm64,
                0x1200,
                b"ios-fn",
            )),
        },
    );

    let empty_ipa_bytes = b"PK\x03\x04zone3-ios-container-only.ipa".to_vec();
    let empty_ipa_sha = BinarySha256::digest(&empty_ipa_bytes);
    let empty_ipa_slice_sha = SliceSha256(*empty_ipa_sha.as_sha256());
    let empty_ipa_path = state.join("empty.ipa");
    fs::write(&empty_ipa_path, &empty_ipa_bytes).unwrap();

    mock2a.containers.insert(
        empty_ipa_sha,
        ContainerRoute::Ipa {
            apk_error: TypedError::new(ErrorCode::Unsupported, 0),
            inspect_result: Ok(MobileContainerFacts {
                kind: ContainerKind::Ipa,
                entry_count: 1,
                badpack_flags: 0,
                signing_scheme_mask: 0,
                dex_count: 0,
                dex_class_count: 0,
                dex_method_count: 0,
                axml_permission_count: 0,
                axml_component_count: 0,
                arsc_entry_count: 0,
                info_plist_present: true,
                entitlements_count: 0,
                objc_class_count: 0,
                objc_method_count: 0,
                swift_type_count: 0,
                code_sig_flags: 0,
                fact_handles: Vec::new(),
                package_name_sha256: None,
                embedded_slices: Vec::new(),
            }),
            slices: HashMap::new(),
            chunk_size: 4096,
        },
    );

    let android_backend = Arc::new(MockMobileZone3Backend::new(
        TraceBackendKind::AndroidEmulator,
        state.join("z3-android"),
        "",
        Some(4242),
        Some((
            "libapp.so".to_string(),
            "/data/app/com.example.android/lib/arm64/libapp.so".to_string(),
        )),
    ));
    let vphone_installed_exec =
        "/var/containers/Bundle/Application/11111111-2222-3333-4444-555555555555/App.app/App";
    let vphone_backend = Arc::new(MockMobileZone3Backend::new(
        TraceBackendKind::Vphone,
        state.join("z3-vphone"),
        vphone_installed_exec,
        None,
        None,
    ));

    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = false;
    cfg.zone3 = Some(Arc::new(Zone3Service::new(vec![
        android_backend.clone(),
        vphone_backend.clone(),
    ])));
    let daemon = LyseDaemon::start(cfg, Arc::new(mock2a)).unwrap();

    // Verify published `pub/caps.tsv` marks both mobile container `run` cells `supported`,
    // and leaves native ELF/Mach-O `run` cells `unsupported` (S8).
    let caps = CapabilityMatrix::from_tsv(&fs::read_to_string(state.join("pub/caps.tsv")).unwrap())
        .unwrap();
    let host = current_host_os_isa();
    let apk_run = caps.lookup(CapabilityKey {
        host,
        guest: host.default_guest(),
        target: TargetFormatIsa::AndroidApk,
        op: Operation::Run,
    });
    assert_eq!(apk_run.level, SupportLevel::Supported);
    assert_eq!(
        apk_run.conformance_test.as_deref(),
        Some("conformance::zone3::android_emu")
    );

    let ipa_run = caps.lookup(CapabilityKey {
        host,
        guest: host.default_guest(),
        target: TargetFormatIsa::IosIpa,
        op: Operation::Run,
    });
    assert_eq!(ipa_run.level, SupportLevel::Supported);
    assert_eq!(
        ipa_run.conformance_test.as_deref(),
        Some("conformance::zone3::vphone")
    );

    for native_target in [
        TargetFormatIsa::ElfX86_64,
        TargetFormatIsa::ElfAarch64,
        TargetFormatIsa::MachoArm64,
    ] {
        let native_run = caps.lookup(CapabilityKey {
            host,
            guest: host.default_guest(),
            target: native_target,
            op: Operation::Run,
        });
        assert_eq!(
            native_run.level,
            SupportLevel::Unsupported,
            "mobile-only provisioning must not mark {native_target:?} Run supported"
        );
    }

    // Open APK, IPA (with Mach-O slice), and container-only IPA via `lysed.sock`.
    for path in [&apk_path, &ipa_path, &empty_ipa_path] {
        let f = File::open(path).unwrap();
        let DaemonResponse::JobAccepted { job_id, .. } = send_daemon_open(daemon.sock_path(), &f)
        else {
            panic!("expected JobAccepted");
        };
        let (st, _, err) =
            wait_for_job_terminal(daemon.sock_path(), job_id, Duration::from_secs(10));
        assert_eq!(
            st,
            JobState::Done,
            "open failed for {}: {err:?}",
            path.display()
        );
    }

    // Trace APK workspace with explicit `--backend android-emu` AND with `--backend auto`.
    for backend_req in [TraceBackendKind::AndroidEmulator, TraceBackendKind::Auto] {
        let req = Zone3TraceRequest {
            slice_sha256: so_slice_sha,
            backend: backend_req,
            script: TraceScript {
                stop_on_entry: true,
                breakpoints: vec![TraceBreakpoint { va: 0x1100 }],
                max_stops: 4,
                max_wall_ms: 5_000,
                mem_probes: Vec::new(),
                max_reg_snapshots: 1,
            },
            wait: true,
        };
        let resp = send_run_trace(daemon.sock_path(), &req);
        let RunTraceResponse::TraceCompleted(done) = resp else {
            panic!("expected TraceCompleted for APK ({backend_req:?}), got {resp:?}");
        };
        assert_eq!(done.slice_sha256, so_slice_sha);
        assert_eq!(done.summary.backend, TraceBackendKind::AndroidEmulator);
        assert_eq!(done.summary.end, TraceEndReason::Exited);
        // INV-3-1: capped at Evidenced, zone 3.
        assert_eq!(done.summary.evidence_zone, 3);
        assert_eq!(
            done.summary.max_tier.into_claim_tier(),
            ClaimTier::Evidenced
        );

        // Zero raw canary leakage on the wire or in TraceSummary.
        let wire_bytes = RunTraceResponse::TraceCompleted(done.clone())
            .encode_frame()
            .unwrap();
        assert!(
            !wire_bytes
                .windows(MOCK_CANARY.len())
                .any(|w| w == MOCK_CANARY.as_bytes())
        );
        assert!(!format!("{done:?}").contains(MOCK_CANARY));

        // Stdout/stderr captured strictly as 0444 content-addressed blobs.
        let blob_dir = state.join("ws").join(so_slice_sha.to_string()).join("blob");
        assert!(
            done.summary
                .outputs
                .iter()
                .any(|o| o.stream == TraceOutputStream::Stdout)
        );
        assert!(
            done.summary
                .outputs
                .iter()
                .any(|o| o.stream == TraceOutputStream::Stderr)
        );
        for o in &done.summary.outputs {
            let p = blob_dir.join(o.sha256.to_hex());
            let bytes = fs::read(&p).unwrap();
            assert_eq!(Sha256::digest(&bytes), o.sha256);
            assert_eq!(
                fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o444
            );
        }
    }

    // Confirm the Android Zone 3 backend received the original `.apk` container sample
    // + expected_package_sha256 (S24/S28), drove DAP `attach` with `pid = 4242`,
    // `stopOnEntry == true`, omitted `program` (S22), deferred breakpoint placement until
    // `libapp.so` loaded, and reverted every per-run directory.
    {
        let specs = android_backend.recorded_specs.lock().unwrap();
        assert_eq!(specs.len(), 2);
        for spec in specs.iter() {
            assert_eq!(spec.sample, state.join("samples").join(apk_sha.to_string()));
            assert_eq!(spec.sample_sha256, *apk_sha.as_sha256());
            assert_eq!(
                spec.expected_package_sha256,
                Some(Sha256::digest(b"com.example.android"))
            );
            assert!(matches!(spec.target, Zone3Target::AndroidApk(_)));
        }
        let dirs = android_backend.launched_dirs.lock().unwrap();
        assert_eq!(dirs.len(), 2);
        assert!(
            dirs.iter().all(|d| !d.exists()),
            "VM run dir was not reverted"
        );
        let reports = android_backend.collect_reports();
        assert_eq!(reports.len(), 2);
        for rep in &reports {
            assert_eq!(rep.attach_pid, Some(4242));
            assert_eq!(rep.attach_program, None);
            assert_eq!(rep.attach_stop_on_entry, Some(true));
            assert_eq!(rep.breakpoints_placed, vec![0x5555_1100]);
            assert!(
                rep.commands.iter().any(|c| c == "attach"),
                "expected DAP attach for Android APK, got {:?}",
                rep.commands
            );
            assert!(
                !rep.commands.iter().any(|c| c == "launch"),
                "Android APK trace must not send DAP launch: {:?}",
                rep.commands
            );
        }
    }

    // Trace IPA workspace with `--backend vphone`: S25 passes the FULL `.ipa` container
    // (`samples/<ipa_sha>`) so `VphoneZone3` installs the complete `.app` bundle (with
    // `Frameworks/` and `Info.plist`) and launches the installed bundle executable.
    let ipa_req = Zone3TraceRequest {
        slice_sha256: macho_slice_sha,
        backend: TraceBackendKind::Vphone,
        script: TraceScript {
            stop_on_entry: true,
            breakpoints: vec![TraceBreakpoint { va: 0x1200 }],
            max_stops: 4,
            max_wall_ms: 5_000,
            mem_probes: Vec::new(),
            max_reg_snapshots: 1,
        },
        wait: true,
    };
    let ipa_resp = send_run_trace(daemon.sock_path(), &ipa_req);
    let RunTraceResponse::TraceCompleted(ipa_done) = ipa_resp else {
        panic!("expected TraceCompleted for IPA, got {ipa_resp:?}");
    };
    assert_eq!(ipa_done.summary.backend, TraceBackendKind::Vphone);
    assert_eq!(ipa_done.summary.evidence_zone, 3);
    assert_eq!(
        ipa_done.summary.max_tier.into_claim_tier(),
        ClaimTier::Evidenced
    );
    assert!(!format!("{ipa_done:?}").contains(MOCK_CANARY));

    {
        let specs = vphone_backend.recorded_specs.lock().unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(
            specs[0].sample,
            state.join("samples").join(ipa_sha.to_string()),
            "S25: IPA trace with native slice must pass the full `.ipa` container for bundle install"
        );
        assert_eq!(specs[0].sample_sha256, *ipa_sha.as_sha256());
        assert_eq!(specs[0].target, Zone3Target::IosApp(GuestArch::Aarch64));
        let dirs = vphone_backend.launched_dirs.lock().unwrap();
        assert_eq!(dirs.len(), 1);
        assert!(!dirs[0].exists(), "vphone run dir was not reverted");
        let reports = vphone_backend.collect_reports();
        assert_eq!(reports.len(), 1);
        assert!(reports[0].commands.iter().any(|c| c == "launch"));
        assert!(!reports[0].commands.iter().any(|c| c == "attach"));
        assert_eq!(
            reports[0].launch_program.as_deref(),
            Some(vphone_installed_exec)
        );
        assert_eq!(reports[0].breakpoints_placed, vec![0x5555_1200]);
    }

    // S15: Container-only IPA workspace (no extracted Mach-O slice) MUST be refused so a
    // raw `.ipa` ZIP is never handed to `lldb-dap`.
    let empty_ipa_req = Zone3TraceRequest {
        slice_sha256: empty_ipa_slice_sha,
        backend: TraceBackendKind::Vphone,
        script: TraceScript {
            stop_on_entry: true,
            ..TraceScript::default()
        },
        wait: true,
    };
    let empty_ipa_resp = send_run_trace(daemon.sock_path(), &empty_ipa_req);
    assert_eq!(
        empty_ipa_resp,
        RunTraceResponse::Error(TypedError::new(
            ErrorCode::Unsupported,
            Zone3Refusal::UnsupportedTarget.code(),
        ))
    );
    assert_eq!(vphone_backend.recorded_specs.lock().unwrap().len(), 1);

    daemon.stop();
}

#[test]
fn inspect_apk_size_limit_exceeded_falls_back_to_inspect_ipa() {
    let tmp = TempDir::new("ipa-sz");
    let state = tmp.path();

    let ipa_bytes = b"PK\x03\x04Payload/Large.app/Info.plist".to_vec();
    let ipa_sha = BinarySha256::digest(&ipa_bytes);
    let ipa_path = state.join("large.ipa");
    fs::write(&ipa_path, &ipa_bytes).unwrap();

    let macho_bytes = b"\xcf\xfa\xed\xfelarge-ipa-macho-arm64".to_vec();
    let macho_sha = Sha256::digest(&macho_bytes);
    let macho_slice_sha = SliceSha256(macho_sha);

    let ipa_facts = MobileContainerFacts {
        kind: ContainerKind::Ipa,
        entry_count: 4,
        badpack_flags: 0,
        signing_scheme_mask: 0,
        dex_count: 0,
        dex_class_count: 0,
        dex_method_count: 0,
        axml_permission_count: 0,
        axml_component_count: 0,
        arsc_entry_count: 0,
        info_plist_present: true,
        entitlements_count: 1,
        objc_class_count: 3,
        objc_method_count: 7,
        swift_type_count: 2,
        code_sig_flags: 0,
        fact_handles: Vec::new(),
        package_name_sha256: None,
        embedded_slices: vec![EmbeddedSliceMeta {
            entry_index: 1,
            name_handle: Handle::from_raw_bytes(
                HandleKind::Str,
                HandleLoc::FileOff(0),
                b"Payload/Large.app/Large",
            ),
            format: TargetFormatIsa::MachoArm64,
            uncompressed_size: macho_bytes.len() as u64,
            sha256: macho_sha,
            is_primary: true,
            basename_sha256: Sha256([0; 32]),
        }],
    };

    let mut mock = MockMobileZone2A::new();
    mock.containers.insert(
        ipa_sha,
        ContainerRoute::Ipa {
            apk_error: TypedError::new(ErrorCode::SizeLimitExceeded, 4096),
            inspect_result: Ok(ipa_facts),
            slices: HashMap::from([(1, macho_bytes)]),
            chunk_size: 4096,
        },
    );
    mock.natives.insert(
        BinarySha256(macho_sha),
        NativeRoute::Ok {
            format: TargetFormatIsa::MachoArm64,
            facts: Box::new(make_native_facts(
                TargetFormatIsa::MachoArm64,
                0x100004000,
                b"large-ipa",
            )),
        },
    );

    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = false;
    let daemon = LyseDaemon::start(cfg, Arc::new(mock)).unwrap();

    let file = File::open(&ipa_path).unwrap();
    let DaemonResponse::JobAccepted { job_id, .. } = send_daemon_open(daemon.sock_path(), &file)
    else {
        panic!("expected JobAccepted");
    };
    let (job_state, _, err) =
        wait_for_job_terminal(daemon.sock_path(), job_id, Duration::from_secs(10));
    assert_eq!(
        job_state,
        JobState::Done,
        "IPA fallback after SizeLimitExceeded failed: {err:?}"
    );
    assert_eq!(job_slice_from_jobs_db(state, job_id), Some(macho_slice_sha));
    daemon.stop();
}

#[test]
fn mobile_zone3_launched_guest_programs_pass_dap_launch_config_validate() {
    let tmp = TempDir::new("dap-val");
    let root = tmp.path();

    let write_exec = |name: &str, body: &str| {
        let p = root.join(name);
        {
            let mut f = File::create(&p).unwrap();
            f.write_all(body.as_bytes()).unwrap();
            f.sync_all().unwrap();
        }
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    };

    let make_adb_script = |name: &str,
                           pkg: &str,
                           pid: u32,
                           flag_name: &str,
                           jdwp_target: &Path,
                           jdwp_ready: &Path| {
        let flag = root.join(flag_name);
        write_exec(
            name,
            &format!(
                "#!/bin/sh\n\
                 if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"getprop\" ]; then\n\
                   echo \"1\"\n\
                   exit 0\n\
                 fi\n\
                 if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"pm\" ] && [ \"$5\" = \"list\" ]; then\n\
                   echo \"package:com.android.system\"\n\
                   if [ -f \"{}\" ]; then echo \"package:{pkg}\"; fi\n\
                   exit 0\n\
                 fi\n\
                 if [ \"$3\" = \"install\" ]; then touch \"{}\"; exit 0; fi\n\
                 if [ \"$3\" = \"uninstall\" ] || [ \"$3\" = \"emu\" ]; then rm -f \"{}\"; exit 0; fi\n\
                 if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"cmd\" ]; then\n\
                   echo \"{pkg}/.MainActivity\"\n\
                   exit 0\n\
                 fi\n\
                 if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"pidof\" ]; then\n\
                   echo \"{pid}\"\n\
                   exit 0\n\
                 fi\n\
                 if [ \"$3\" = \"forward\" ] && [ \"$5\" = \"jdwp:{pid}\" ]; then\n\
                   printf '%s' \"$4\" > \"{}.tmp\"\n\
                   mv \"{}.tmp\" \"{}\"\n\
                   i=0\n\
                   while [ ! -f \"{}\" ] && [ \"$i\" -lt 100 ]; do sleep 0.02; i=$((i+1)); done\n\
                   exit 0\n\
                 fi\n\
                 exit 0\n",
                flag.display(),
                flag.display(),
                flag.display(),
                jdwp_target.display(),
                jdwp_target.display(),
                jdwp_target.display(),
                jdwp_ready.display(),
            ),
        )
    };

    let installed_ios_exec =
        "/var/containers/Bundle/Application/11111111-2222-3333-4444-555555555555/Demo.app/Demo";
    let iproxy_bin = write_exec("iproxy", "#!/bin/sh\nsleep 30\n");
    let deploy_bin = write_exec(
        "ios-deploy",
        &format!(
            "#!/bin/sh\nif [ \"$3\" = \"--install\" ]; then echo \"{installed_ios_exec}\"; fi\nexit 0\n"
        ),
    );
    let emu_bin = write_exec("emulator", "#!/bin/sh\nsleep 30\n");
    let cvd_bin = write_exec("cvd", "#!/bin/sh\nexit 0\n");
    let vphone_bin = write_exec("vphone-cli", "#!/bin/sh\nexit 0\n");
    let sandbox_bin = write_exec(
        "sandbox-exec",
        "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"--\" ]; then shift; break; fi\n  shift\ndone\nexec \"$@\"\n",
    );
    let ip_bin = write_exec(
        "ip",
        "#!/bin/sh\n\
         if [ \"$1\" = \"netns\" ] && [ \"$2\" = \"exec\" ]; then\n\
           shift 3\n\
           case \"$*\" in\n\
             *\"-o link show\"*) echo '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536'; exit 0 ;;\n\
             *\"-6 -o route show\"*) echo '::1 dev lo proto kernel metric 256'; exit 0 ;;\n\
             *\"-o route show\"*) echo '127.0.0.0/8 dev lo proto kernel'; exit 0 ;;\n\
           esac\n\
           exec \"$@\"\n\
         fi\n\
         exit 1\n",
    );
    let sb_profile = root.join("android-emu.sb");
    fs::write(
        &sb_profile,
        "(version 1)\n(deny default)\n(allow network-bind (local ip \"127.0.0.1:*\"))\n(allow network-inbound (local ip \"127.0.0.1:*\"))\n",
    )
    .unwrap();

    let apk_path = root.join("sample.apk");
    let apk_bytes = b"PK\x03\x04apk-sample";
    fs::write(&apk_path, apk_bytes).unwrap();
    let apk_sha = Sha256::digest(apk_bytes);

    let ipa_path = root.join("sample.ipa");
    let ipa_bytes = b"PK\x03\x04Payload/Demo.app/Demo";
    fs::write(&ipa_path, ipa_bytes).unwrap();
    let ipa_sha = Sha256::digest(ipa_bytes);

    let and_spec = DetonationSpec {
        sample: apk_path.clone(),
        sample_sha256: apk_sha,
        target: Zone3Target::from_format(TargetFormatIsa::AndroidApk).unwrap(),
        run_id: "0123456789abcdef".into(),
        expected_package_sha256: Some(Sha256::digest(b"com.example.demo")),
    };
    let ios_spec = DetonationSpec {
        sample: ipa_path.clone(),
        sample_sha256: ipa_sha,
        target: Zone3Target::from_format(TargetFormatIsa::IosIpa).unwrap(),
        run_id: "fedcba9876543210".into(),
        expected_package_sha256: None,
    };

    // 1. Real `AndroidDeviceZone3`: launch validates LaunchConfig (empty program + attach_pid)
    // AND runs end-to-end through `Zone3Service::run` verifying real DAP `attach { pid, stopOnEntry: true }`
    // + real JDWP handshake/resume release.
    let and_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let and_port = and_listener.local_addr().unwrap().port();
    let and_jdwp_target = root.join("and-jdwp.target");
    let and_jdwp_ready = root.join("and-jdwp.ready");
    let and_adb = make_adb_script(
        "adb-dev",
        "com.example.demo",
        6101,
        "anddev.flag",
        &and_jdwp_target,
        &and_jdwp_ready,
    );
    let android_dev = Arc::new(AndroidDeviceZone3::new(
        AndroidDeviceConfig::new("R3CN30ABCDE", and_port, root.join("runs-anddev"))
            .with_operator_opt_in(true)
            .with_package_name("com.example.demo")
            .with_arch(GuestArch::Aarch64)
            .with_adb_binary(and_adb),
    ));
    let and_vm = android_dev.launch(&and_spec).unwrap();
    assert_eq!(and_vm.guest_program(), "");
    assert_eq!(and_vm.attach_pid(), Some(6101));
    assert!(
        LaunchConfig::attach(and_vm.attach_pid().unwrap())
            .validate()
            .is_ok()
    );
    drop(and_vm);

    let and_jdwp_resumed = Arc::new(AtomicBool::new(false));
    let and_jdwp_handle = spawn_mock_jdwp_server(
        and_jdwp_target,
        and_jdwp_ready,
        Arc::clone(&and_jdwp_resumed),
    );
    let and_dap_handle = spawn_dap_tcp(and_listener, String::new(), 0x5555_0000, None);
    let and_svc = Zone3Service::new(vec![android_dev.clone() as Arc<dyn Zone3Backend>])
        .with_dap_connect_timeout(Duration::from_secs(5));
    let and_resp = and_svc
        .run(
            &TraceContext {
                sample_path: apk_path.clone(),
                sample_sha256: apk_sha,
                target: TargetFormatIsa::AndroidApk,
                image_base: None,
                blob_dir: root.join("blobs-anddev"),
                module_basename_sha256: None,
                expected_package_sha256: Some(Sha256::digest(b"com.example.demo")),
            },
            &Zone3TraceRequest {
                slice_sha256: SliceSha256(apk_sha),
                backend: TraceBackendKind::AndroidDevice,
                script: TraceScript {
                    stop_on_entry: true,
                    max_wall_ms: 5_000,
                    ..TraceScript::default()
                },
                wait: true,
            },
        )
        .unwrap();
    assert_eq!(and_resp.summary.backend, TraceBackendKind::AndroidDevice);
    assert_eq!(and_resp.summary.end, TraceEndReason::Exited);
    and_jdwp_handle.join().unwrap();
    assert!(and_jdwp_resumed.load(Ordering::SeqCst));
    let and_rep = and_dap_handle.join().unwrap();
    assert_eq!(and_rep.attach_pid, Some(6101));
    assert_eq!(and_rep.attach_program, None);
    assert_eq!(and_rep.attach_stop_on_entry, Some(true));
    assert!(and_rep.commands.iter().any(|c| c == "attach"));
    assert!(!and_rep.commands.iter().any(|c| c == "launch"));

    // 2. Real `IosDeviceZone3`: launch validates installed bundle executable path AND runs
    // end-to-end through `Zone3Service::run` verifying real DAP `launch`.
    let ios_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let ios_port = ios_listener.local_addr().unwrap().port();
    let ios_dev = Arc::new(IosDeviceZone3::new(
        IosDeviceConfig::new(
            "00008110-001234567890001E",
            ios_port,
            4711,
            root.join("runs-iosdev"),
        )
        .with_operator_opt_in(true)
        .with_iproxy_binary(iproxy_bin)
        .with_deploy_binary(deploy_bin),
    ));
    let ios_vm = ios_dev.launch(&ios_spec).unwrap();
    assert_eq!(ios_vm.guest_program(), installed_ios_exec);
    assert_eq!(ios_vm.attach_pid(), None);
    assert!(LaunchConfig::new(ios_vm.guest_program()).validate().is_ok());
    drop(ios_vm);

    let ios_dap_handle = spawn_dap_tcp(
        ios_listener,
        installed_ios_exec.to_string(),
        0x1_0000_0000,
        None,
    );
    let ios_svc = Zone3Service::new(vec![ios_dev.clone() as Arc<dyn Zone3Backend>])
        .with_dap_connect_timeout(Duration::from_secs(5));
    let ios_resp = ios_svc
        .run(
            &TraceContext {
                sample_path: ipa_path.clone(),
                sample_sha256: ipa_sha,
                target: TargetFormatIsa::IosIpa,
                image_base: None,
                blob_dir: root.join("blobs-iosdev"),
                module_basename_sha256: Some(Sha256::digest(b"Demo")),
                expected_package_sha256: None,
            },
            &Zone3TraceRequest {
                slice_sha256: SliceSha256(ipa_sha),
                backend: TraceBackendKind::IosDevice,
                script: TraceScript {
                    stop_on_entry: true,
                    max_wall_ms: 5_000,
                    ..TraceScript::default()
                },
                wait: true,
            },
        )
        .unwrap();
    assert_eq!(ios_resp.summary.backend, TraceBackendKind::IosDevice);
    assert_eq!(ios_resp.summary.end, TraceEndReason::Exited);
    let ios_rep = ios_dap_handle.join().unwrap();
    assert!(ios_rep.commands.iter().any(|c| c == "launch"));
    assert!(!ios_rep.commands.iter().any(|c| c == "attach"));
    assert_eq!(ios_rep.launch_program.as_deref(), Some(installed_ios_exec));

    // 3. Real `AndroidEmulatorZone3` (AVD): runs natively with Seatbelt `-p` on macOS or
    // `ip netns exec` on Linux (no mock shortcut).
    let free_console_port = (5554..=5682)
        .step_by(2)
        .find(|&p| {
            TcpListener::bind((Ipv4Addr::LOCALHOST, p))
                .and_then(|l1| TcpListener::bind((Ipv4Addr::LOCALHOST, p + 1)).map(|l2| (l1, l2)))
                .is_ok()
        })
        .expect("free even AVD console port");
    let avd_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let avd_dap_port = avd_listener.local_addr().unwrap().port();
    let avd_jdwp_target = root.join("avd-jdwp.target");
    let avd_jdwp_ready = root.join("avd-jdwp.ready");
    let avd_adb = make_adb_script(
        "adb-avd",
        "com.example.avd",
        6202,
        "avd.flag",
        &avd_jdwp_target,
        &avd_jdwp_ready,
    );
    let avd_backend = Arc::new(AndroidEmulatorZone3::new(
        AndroidEmulatorConfig::new(
            AndroidEmuEngine::Avd {
                emulator_binary: Some(emu_bin),
                adb_binary: Some(avd_adb),
                avd_name: "Pixel_8_API_35".into(),
                snapshot_name: None,
                adb_serial: format!("emulator-{free_console_port}"),
                dap_port: avd_dap_port,
            },
            root.join("runs-avd"),
        )
        .with_seatbelt_profile(sb_profile.clone())
        .with_sandbox_exec_binary(sandbox_bin.clone())
        .with_netns("lyse-test-ns")
        .with_ip_binary(ip_bin.clone()),
    ));
    let avd_vm = avd_backend.launch(&and_spec).unwrap();
    assert_eq!(avd_vm.guest_program(), "");
    assert_eq!(avd_vm.attach_pid(), Some(6202));
    assert!(
        LaunchConfig::attach(avd_vm.attach_pid().unwrap())
            .validate()
            .is_ok()
    );
    if cfg!(target_os = "linux") {
        assert!(matches!(avd_vm.endpoint(), DapEndpoint::Unix(_)));
    } else {
        assert_eq!(
            avd_vm.endpoint(),
            &DapEndpoint::Tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, avd_dap_port)))
        );
    }
    drop(avd_vm);

    if cfg!(target_os = "macos") {
        // End-to-end `Zone3Service::run` with real `AndroidEmulatorZone3` (AVD + Seatbelt -p)
        // -> DAP attach + real JDWP handshake/resume.
        let avd_jdwp_resumed = Arc::new(AtomicBool::new(false));
        let avd_jdwp_handle = spawn_mock_jdwp_server(
            avd_jdwp_target,
            avd_jdwp_ready,
            Arc::clone(&avd_jdwp_resumed),
        );
        let avd_dap_handle = spawn_dap_tcp(avd_listener, String::new(), 0x5555_0000, None);
        let avd_svc = Zone3Service::new(vec![avd_backend.clone() as Arc<dyn Zone3Backend>])
            .with_dap_connect_timeout(Duration::from_secs(5));
        let avd_resp = avd_svc
            .run(
                &TraceContext {
                    sample_path: apk_path.clone(),
                    sample_sha256: apk_sha,
                    target: TargetFormatIsa::AndroidApk,
                    image_base: None,
                    blob_dir: root.join("blobs-avd"),
                    module_basename_sha256: None,
                    expected_package_sha256: None,
                },
                &Zone3TraceRequest {
                    slice_sha256: SliceSha256(apk_sha),
                    backend: TraceBackendKind::AndroidEmulator,
                    script: TraceScript {
                        stop_on_entry: true,
                        max_wall_ms: 5_000,
                        ..TraceScript::default()
                    },
                    wait: true,
                },
            )
            .unwrap();
        assert_eq!(avd_resp.summary.backend, TraceBackendKind::AndroidEmulator);
        assert_eq!(avd_resp.summary.end, TraceEndReason::Exited);
        avd_jdwp_handle.join().unwrap();
        assert!(avd_jdwp_resumed.load(Ordering::SeqCst));
        let avd_rep = avd_dap_handle.join().unwrap();
        assert_eq!(avd_rep.attach_pid, Some(6202));
        assert_eq!(avd_rep.attach_program, None);
        assert_eq!(avd_rep.attach_stop_on_entry, Some(true));
        assert!(avd_rep.commands.iter().any(|c| c == "attach"));
        assert!(!avd_rep.commands.iter().any(|c| c == "launch"));
    } else {
        drop(avd_listener);
    }

    // 4. Real `AndroidEmulatorZone3` (Cuttlefish): Linux-only; real netns launch on Linux,
    // fail-closed `UnsupportedPlatform` on macOS.
    let cvd_home = root.join("cvd-home");
    fs::create_dir_all(&cvd_home).unwrap();
    let cf_jdwp_target = root.join("cf-jdwp.target");
    let cf_jdwp_ready = root.join("cf-jdwp.ready");
    let cf_adb = make_adb_script(
        "adb-cf",
        "com.example.cf",
        6303,
        "cf.flag",
        &cf_jdwp_target,
        &cf_jdwp_ready,
    );
    let cf_backend = AndroidEmulatorZone3::new(
        AndroidEmulatorConfig::new(
            AndroidEmuEngine::Cuttlefish {
                cvd_binary: Some(cvd_bin),
                adb_binary: Some(cf_adb),
                home_dir: cvd_home,
                instance_num: 1,
                adb_serial: "127.0.0.1:6520".into(),
                dap_port: 18713,
            },
            root.join("runs-cf"),
        )
        .with_seatbelt_profile(sb_profile)
        .with_sandbox_exec_binary(sandbox_bin)
        .with_netns("lyse-test-ns")
        .with_ip_binary(ip_bin),
    );
    if cfg!(target_os = "linux") {
        let cf_vm = cf_backend.launch(&and_spec).unwrap();
        assert_eq!(cf_vm.guest_program(), "");
        assert_eq!(cf_vm.attach_pid(), Some(6303));
        assert_eq!(
            cf_vm.endpoint(),
            &DapEndpoint::Unix(root.join("runs-cf").join(&and_spec.run_id).join("dap.sock"))
        );
        assert!(
            LaunchConfig::attach(cf_vm.attach_pid().unwrap())
                .validate()
                .is_ok()
        );
        drop(cf_vm);
    } else {
        assert_eq!(
            cf_backend.probe().unwrap_err(),
            Zone3Refusal::UnsupportedPlatform
        );
    }

    // 5. Real `VphoneZone3`: verify installed bundle executable path validates under
    // `valid_ios_guest_executable_path` + `LaunchConfig::validate`, and real `probe()`
    // fails closed without a live `pf` anchor (or on non-Apple-Silicon hosts).
    let vphone_vm_dir = root.join("vphone-vm");
    fs::create_dir_all(&vphone_vm_dir).unwrap();
    let vphone_backend = VphoneZone3::new(
        VphoneConfig::new(
            vphone_vm_dir,
            "clean-ios",
            "192.168.64.20:4711".parse().unwrap(),
            root.join("runs-vphone"),
        )
        .with_binary(vphone_bin)
        .with_pf_anchor("com.lyse/zone3-vphone-test"),
    );
    assert!(valid_ios_guest_executable_path(installed_ios_exec));
    assert!(LaunchConfig::new(installed_ios_exec).validate().is_ok());
    let expected_vphone_refusal = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Zone3Refusal::NetworkNotIsolated
    } else {
        Zone3Refusal::UnsupportedPlatform
    };
    assert_eq!(vphone_backend.probe().unwrap_err(), expected_vphone_refusal);
}

#[test]
fn mobile_zone3_e2e_deferred_so_jdwp_and_full_ipa_bundle() {
    let tmp = TempDir::new("e2e-r3");
    let state = tmp.path();

    let write_exec = |name: &str, body: &str| {
        let p = state.join(name);
        {
            let mut f = File::create(&p).unwrap();
            f.write_all(body.as_bytes()).unwrap();
            f.sync_all().unwrap();
        }
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    };

    // --- Prepare Android APK with embedded JNI `.so` and manifest package hash ---
    let apk_bytes = b"PK\x03\x04e2e-deferred-so-android.apk".to_vec();
    let apk_sha = BinarySha256::digest(&apk_bytes);
    let apk_path = state.join("deferred.apk");
    fs::write(&apk_path, &apk_bytes).unwrap();

    let so_bytes = b"\x7fELF-deferred-jni-module-bytes".to_vec();
    let so_sha = Sha256::digest(&so_bytes);
    let so_slice_sha = SliceSha256(so_sha);
    let elf_fmt = host_elf_format();
    let pkg_name = "com.example.deferred";
    let pkg_sha = Sha256::digest(pkg_name.as_bytes());
    let so_basename = "libnative_e2e.so";
    let so_basename_sha = Sha256::digest(so_basename.as_bytes());

    // --- Prepare iOS IPA with embedded Mach-O slice ---
    let ipa_bytes = b"PK\x03\x04Payload/BundleDemo.app/Info.plist+Frameworks+MachO".to_vec();
    let ipa_sha = BinarySha256::digest(&ipa_bytes);
    let ipa_path = state.join("bundle.ipa");
    fs::write(&ipa_path, &ipa_bytes).unwrap();

    let macho_bytes = b"\xcf\xfa\xed\xfebundle-demo-macho-arm64".to_vec();
    let macho_sha = Sha256::digest(&macho_bytes);
    let macho_slice_sha = SliceSha256(macho_sha);
    let ipa_basename_sha = Sha256::digest(b"BundleDemo");

    let mut mock2a = MockMobileZone2A::new();
    mock2a.containers.insert(
        apk_sha,
        ContainerRoute::Apk {
            facts: MobileContainerFacts {
                kind: ContainerKind::Apk,
                entry_count: 3,
                badpack_flags: 0,
                signing_scheme_mask: 2,
                dex_count: 1,
                dex_class_count: 4,
                dex_method_count: 12,
                axml_permission_count: 1,
                axml_component_count: 1,
                arsc_entry_count: 2,
                info_plist_present: false,
                entitlements_count: 0,
                objc_class_count: 0,
                objc_method_count: 0,
                swift_type_count: 0,
                code_sig_flags: 0,
                fact_handles: Vec::new(),
                package_name_sha256: Some(pkg_sha),
                embedded_slices: vec![EmbeddedSliceMeta {
                    entry_index: 2,
                    name_handle: Handle::from_raw_bytes(
                        HandleKind::Str,
                        HandleLoc::FileOff(0),
                        b"lib/arm64-v8a/libnative_e2e.so",
                    ),
                    format: elf_fmt,
                    uncompressed_size: so_bytes.len() as u64,
                    sha256: so_sha,
                    is_primary: true,
                    basename_sha256: so_basename_sha,
                }],
            },
            slices: HashMap::from([(2, so_bytes)]),
            chunk_size: 4096,
        },
    );
    mock2a.natives.insert(
        BinarySha256(so_sha),
        NativeRoute::Ok {
            format: elf_fmt,
            facts: Box::new(make_native_facts(elf_fmt, 0x1100, b"deferred-jni-fn")),
        },
    );

    mock2a.containers.insert(
        ipa_sha,
        ContainerRoute::Ipa {
            apk_error: TypedError::new(ErrorCode::Unsupported, 0),
            inspect_result: Ok(MobileContainerFacts {
                kind: ContainerKind::Ipa,
                entry_count: 4,
                badpack_flags: 0,
                signing_scheme_mask: 0,
                dex_count: 0,
                dex_class_count: 0,
                dex_method_count: 0,
                axml_permission_count: 0,
                axml_component_count: 0,
                arsc_entry_count: 0,
                info_plist_present: true,
                entitlements_count: 1,
                objc_class_count: 2,
                objc_method_count: 5,
                swift_type_count: 1,
                code_sig_flags: 0,
                fact_handles: Vec::new(),
                package_name_sha256: None,
                embedded_slices: vec![EmbeddedSliceMeta {
                    entry_index: 2,
                    name_handle: Handle::from_raw_bytes(
                        HandleKind::Str,
                        HandleLoc::FileOff(0),
                        b"Payload/BundleDemo.app/BundleDemo",
                    ),
                    format: TargetFormatIsa::MachoArm64,
                    uncompressed_size: macho_bytes.len() as u64,
                    sha256: macho_sha,
                    is_primary: true,
                    basename_sha256: ipa_basename_sha,
                }],
            }),
            slices: HashMap::from([(2, macho_bytes)]),
            chunk_size: 4096,
        },
    );
    mock2a.natives.insert(
        BinarySha256(macho_sha),
        NativeRoute::Ok {
            format: TargetFormatIsa::MachoArm64,
            facts: Box::new(make_native_facts(
                TargetFormatIsa::MachoArm64,
                0x1200,
                b"bundle-demo-fn",
            )),
        },
    );

    // --- Real `AndroidDeviceZone3` with stub `adb` + real JDWP handshake/resume ---
    let and_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let and_dap_port = and_listener.local_addr().unwrap().port();
    let and_flag = state.join("e2e-and.flag");
    let and_adb_log = state.join("e2e-adb.log");
    let jdwp_target = state.join("e2e-jdwp.target");
    let jdwp_ready = state.join("e2e-jdwp.ready");
    let adb_bin = write_exec(
        "e2e-adb",
        &format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> \"{}\"\n\
             if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"pm\" ] && [ \"$5\" = \"list\" ]; then\n\
               echo \"package:com.android.system\"\n\
               if [ -f \"{}\" ]; then echo \"package:{pkg_name}\"; fi\n\
               exit 0\n\
             fi\n\
             if [ \"$3\" = \"install\" ]; then touch \"{}\"; exit 0; fi\n\
             if [ \"$3\" = \"uninstall\" ]; then rm -f \"{}\"; exit 0; fi\n\
             if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"cmd\" ]; then echo \"{pkg_name}/.MainActivity\"; exit 0; fi\n\
             if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"pidof\" ]; then echo \"9091\"; exit 0; fi\n\
             if [ \"$3\" = \"forward\" ] && [ \"$5\" = \"jdwp:9091\" ]; then\n\
               printf '%s' \"$4\" > \"{}.tmp\"\n\
               mv \"{}.tmp\" \"{}\"\n\
               i=0\n\
               while [ ! -f \"{}\" ] && [ \"$i\" -lt 100 ]; do sleep 0.02; i=$((i+1)); done\n\
               exit 0\n\
             fi\n\
             exit 0\n",
            and_adb_log.display(),
            and_flag.display(),
            and_flag.display(),
            and_flag.display(),
            jdwp_target.display(),
            jdwp_target.display(),
            jdwp_target.display(),
            jdwp_ready.display(),
        ),
    );
    let android_backend = Arc::new(AndroidDeviceZone3::new(
        AndroidDeviceConfig::new("R3CN30E2E", and_dap_port, state.join("runs-e2e-and"))
            .with_operator_opt_in(true)
            .with_package_name(pkg_name)
            .with_arch(GuestArch::Aarch64)
            .with_adb_binary(adb_bin),
    ));

    // --- Real `IosDeviceZone3` verifying full `.ipa` staged bytes & bundle exec launch ---
    let ios_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let ios_dap_port = ios_listener.local_addr().unwrap().port();
    let installed_bundle_exec = "/var/containers/Bundle/Application/DEADBEEF-1111-2222-3333-444455556666/BundleDemo.app/BundleDemo";
    let deploy_log = state.join("e2e-deploy.log");
    let captured_ipa_copy = state.join("captured-installed.ipa");
    let iproxy_bin = write_exec("e2e-iproxy", "#!/bin/sh\nsleep 30\n");
    let deploy_bin = write_exec(
        "e2e-ios-deploy",
        &format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> \"{}\"\n\
             if [ \"$3\" = \"--install\" ]; then\n\
               cp \"$4\" \"{}\"\n\
               echo \"{installed_bundle_exec}\"\n\
             fi\n\
             exit 0\n",
            deploy_log.display(),
            captured_ipa_copy.display(),
        ),
    );
    let ios_backend = Arc::new(IosDeviceZone3::new(
        IosDeviceConfig::new(
            "00008110-001234567890E2EE",
            ios_dap_port,
            4711,
            state.join("runs-e2e-ios"),
        )
        .with_operator_opt_in(true)
        .with_iproxy_binary(iproxy_bin)
        .with_deploy_binary(deploy_bin),
    ));

    let mut cfg = DaemonConfig::new(state.to_path_buf());
    cfg.enable_background_t3 = false;
    cfg.zone3 = Some(Arc::new(Zone3Service::new(vec![
        android_backend,
        ios_backend,
    ])));
    let daemon = LyseDaemon::start(cfg, Arc::new(mock2a)).unwrap();

    // Open both containers via `lysed.sock`.
    for path in [&apk_path, &ipa_path] {
        let f = File::open(path).unwrap();
        let DaemonResponse::JobAccepted { job_id, .. } = send_daemon_open(daemon.sock_path(), &f)
        else {
            panic!("expected JobAccepted");
        };
        let (st, _, err) =
            wait_for_job_terminal(daemon.sock_path(), job_id, Duration::from_secs(10));
        assert_eq!(st, JobState::Done, "open failed: {err:?}");
    }

    // --- Part A: Android APK trace with deferred `.so` load + real JDWP resume ---
    let jdwp_resumed = Arc::new(AtomicBool::new(false));
    let jdwp_handle = spawn_mock_jdwp_server(jdwp_target, jdwp_ready, Arc::clone(&jdwp_resumed));
    let and_dap_handle = spawn_dap_tcp(
        and_listener,
        String::new(),
        0x7f10_0000,
        Some((
            so_basename.to_string(),
            format!("/data/app/{pkg_name}/lib/arm64/{so_basename}"),
        )),
    );
    let and_resp = send_run_trace(
        daemon.sock_path(),
        &Zone3TraceRequest {
            slice_sha256: so_slice_sha,
            backend: TraceBackendKind::AndroidDevice,
            script: TraceScript {
                stop_on_entry: true,
                breakpoints: vec![TraceBreakpoint { va: 0x1100 }],
                max_stops: 4,
                max_wall_ms: 5_000,
                mem_probes: Vec::new(),
                max_reg_snapshots: 0,
            },
            wait: true,
        },
    );
    let RunTraceResponse::TraceCompleted(and_done) = and_resp else {
        panic!("expected TraceCompleted for Android E2E, got {and_resp:?}");
    };
    jdwp_handle.join().unwrap();
    assert!(
        jdwp_resumed.load(Ordering::SeqCst),
        "real JDWP handshake + Resume + Dispose must run on attach"
    );
    let and_rep = and_dap_handle.join().unwrap();
    assert_eq!(and_rep.attach_pid, Some(9091));
    assert_eq!(and_rep.attach_program, None);
    assert_eq!(and_rep.attach_stop_on_entry, Some(true));
    assert_eq!(and_rep.breakpoints_placed, vec![0x7f10_1100]);
    let cont_pos = and_rep
        .commands
        .iter()
        .position(|c| c == "continue")
        .expect("continue command");
    let bp_pos = and_rep
        .commands
        .iter()
        .position(|c| c == "setInstructionBreakpoints")
        .expect("deferred setInstructionBreakpoints command");
    assert!(
        cont_pos < bp_pos,
        "breakpoint placement must be deferred until after resume + ModuleLoaded: {:?}",
        and_rep.commands
    );
    assert!(
        and_done
            .summary
            .stops
            .iter()
            .any(|s| s.pc == 0x7f10_1100 && s.va == Some(0x1100)),
        "expected rebased breakpoint stop at va=0x1100, got {:?}",
        and_done.summary.stops
    );
    let adb_log_text = fs::read_to_string(&and_adb_log).unwrap();
    assert!(
        adb_log_text.contains(&format!(
            "-s R3CN30E2E shell am start -D -n {pkg_name}/.MainActivity"
        )),
        "expected `am start -D` without `-W`, got:\n{adb_log_text}"
    );
    assert!(
        !adb_log_text.contains(" -W "),
        "am start must NOT pass -W:\n{adb_log_text}"
    );

    // --- Part B: iOS IPA trace verifying full `.ipa` install + bundle executable launch ---
    let ios_dap_handle = spawn_dap_tcp(
        ios_listener,
        installed_bundle_exec.to_string(),
        0x1_0400_0000,
        None,
    );
    let ios_resp = send_run_trace(
        daemon.sock_path(),
        &Zone3TraceRequest {
            slice_sha256: macho_slice_sha,
            backend: TraceBackendKind::IosDevice,
            script: TraceScript {
                stop_on_entry: true,
                breakpoints: vec![TraceBreakpoint { va: 0x1200 }],
                max_stops: 4,
                max_wall_ms: 5_000,
                mem_probes: Vec::new(),
                max_reg_snapshots: 0,
            },
            wait: true,
        },
    );
    let RunTraceResponse::TraceCompleted(ios_done) = ios_resp else {
        panic!("expected TraceCompleted for iOS E2E, got {ios_resp:?}");
    };
    let ios_rep = ios_dap_handle.join().unwrap();
    assert_eq!(
        ios_rep.launch_program.as_deref(),
        Some(installed_bundle_exec)
    );
    assert_eq!(ios_rep.breakpoints_placed, vec![0x1_0400_1200]);
    assert!(
        ios_done
            .summary
            .stops
            .iter()
            .any(|s| s.pc == 0x1_0400_1200 && s.va == Some(0x1200)),
        "expected rebased iOS breakpoint stop at va=0x1200, got {:?}",
        ios_done.summary.stops
    );
    // Verify the exact full `.ipa` bundle bytes (not the raw Mach-O slice) were passed to `--install`.
    assert_eq!(fs::read(&captured_ipa_copy).unwrap(), ipa_bytes);
    let deploy_lines: Vec<String> = fs::read_to_string(&deploy_log)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(deploy_lines.len(), 2, "deploy lines: {deploy_lines:?}");
    assert!(deploy_lines[0].contains(" --install ") && deploy_lines[0].contains(" --run-id "));
    assert!(deploy_lines[1].contains(" --uninstall-run "));

    daemon.stop();
}
