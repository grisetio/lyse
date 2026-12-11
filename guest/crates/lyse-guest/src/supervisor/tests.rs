//! End-to-end supervisor tests over `UnixStream::pair()` with `/bin/sh` mock
//! workers. Each mock gets its own directory as `$1`; it can record the
//! request it read (`req.bin`) and replay a prepared response (`resp.bin`).

use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use lyse_proto::attest::{
    BlockCoverage, CheckMode, DataModel, TargetArchAbi, TargetTriple, Verdict,
};
use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::claim::{ClaimKind, ClaimValue, DomainParamType, ImplClaimValue, InputParamDomain};
use lyse_proto::id::{BinarySha256, FnContentHash, FnHashAlg, FnId, Sha256, SliceId, SliceSha256};
use lyse_proto::manifest::RenderEngine;
use lyse_proto::token::{Keyword, Token};
use lyse_proto::wire::{
    ContainerKind, ErrorCode, EvalArg, EvalFnRequest, EvalFnResult, EvalMode, EvalStatus,
    MAX_FRAME_LEN, MechCheckResult, MobileContainerFacts, SliceRecord, SolveGoal, SolveInputSpec,
    SolveMode, SolveStatus, SolveTransformRequest, SolveTransformResult, SolveUnknownReason,
    SolvedArg, T0T1Facts, TypedError, TypedVerdict, WireCodec, WorkerRequest, WorkerResponse,
    write_frame,
};

use super::*;
use crate::config::{Config, JailConfig, Launch, WorkerCmd, WorkerKind, Zone};
use crate::testutil::TempDir;
use crate::worker::detail;

/// Unique marker every mock worker writes to stderr (INV-RED-5).
const CANARY: &str = "LYSE_CANARY_b4c7e19a3f";

/// Prepended to every mock: `read_req <file>` reads exactly one request
/// frame from stdin into `<file>` and fails at end of input. Mocks must not
/// read to end of stream, because a resident worker's stdin stays open.
const PRELUDE: &str = r#"read_req() {
  dd bs=1 count=4 of="$1.len" 2>/dev/null
  if [ "$(wc -c < "$1.len" | tr -d ' ')" != 4 ]; then rm -f "$1.len"; return 1; fi
  n=$(od -An -tu4 "$1.len" | tr -d ' \n')
  { cat "$1.len"; dd bs=1 count="$n" 2>/dev/null; } > "$1.part"
  rm -f "$1.len"
  mv "$1.part" "$1"
}
"#;

const ECHO: &str = r#"read_req "$1/req.bin"
printf '%s\n' LYSE_CANARY_b4c7e19a3f >&2
head -c 300000 /dev/zero >&2
cat "$1/resp.bin"
"#;

// ---------------------------------------------------------------- fixtures

fn sha() -> SliceSha256 {
    SliceSha256::digest(b"slice")
}

fn fn_hash() -> FnContentHash {
    FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::digest(b"fn"),
    }
}

fn slice_scan() -> WorkerRequest {
    WorkerRequest::SliceScan {
        binary_sha256: BinarySha256::digest(b"bin"),
        file_size: 4096,
    }
}

fn analyze() -> WorkerRequest {
    WorkerRequest::AnalyzeT0T1 {
        slice_sha256: sha(),
        slice_id: SliceId::Thin,
        slice_offset: 0,
        slice_len: 4096,
    }
}

fn t2(entry_va: u64) -> WorkerRequest {
    WorkerRequest::DecompileT2 {
        slice_sha256: sha(),
        entry_va,
    }
}

fn t3(entry_va: u64) -> WorkerRequest {
    WorkerRequest::DecompileT3 {
        slice_sha256: sha(),
        entry_va,
    }
}

fn mech() -> WorkerRequest {
    WorkerRequest::MechCheck {
        slice_sha256: sha(),
        entry_va: 0x401000,
        claim_kind: ClaimKind::Name,
        value: ClaimValue::Name("decode_packet".to_string()),
    }
}

fn verify(nonce: [u8; 32]) -> WorkerRequest {
    WorkerRequest::VerifyCheck {
        nonce,
        seed: [0x77; 32],
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(b"bin"),
            slice_id: SliceId::Thin,
            entry_va: 0x401000,
        },
        expected_fn_hash: fn_hash(),
        mode: CheckMode::Equiv,
        claim_value: ClaimValue::Impl(ImplClaimValue {
            source: "int f(int x) { return x + 1; }".to_string(),
            stub_spec: vec![],
            input_domain: vec![InputParamDomain {
                param_index: 0,
                param_type: DomainParamType::I32,
                min_val: -10,
                max_val: 10,
                allow_null: false,
                boundary_values: vec![-10, 0, 10],
            }],
        }),
        min_block_coverage_bps: 9000,
        max_cases: 1024,
    }
}

fn inspect_apk() -> WorkerRequest {
    WorkerRequest::InspectApk {
        binary_sha256: BinarySha256::digest(b"apk"),
        file_size: 8192,
    }
}

fn inspect_ipa() -> WorkerRequest {
    WorkerRequest::InspectIpa {
        binary_sha256: BinarySha256::digest(b"ipa"),
        file_size: 8192,
    }
}

fn extract(kind: ContainerKind, max_len: u32) -> WorkerRequest {
    WorkerRequest::ExtractContainerSlice {
        kind,
        entry_index: 2,
        offset: 0,
        max_len,
    }
}

fn mobile(kind: ContainerKind) -> WorkerResponse {
    WorkerResponse::MobileContainerResult(Box::new(MobileContainerFacts {
        kind,
        entry_count: 3,
        badpack_flags: 0,
        signing_scheme_mask: 0,
        dex_count: u32::from(kind == ContainerKind::Apk),
        dex_class_count: 0,
        dex_method_count: 0,
        axml_permission_count: 0,
        axml_component_count: 0,
        arsc_entry_count: 0,
        info_plist_present: kind == ContainerKind::Ipa,
        entitlements_count: 0,
        objc_class_count: 0,
        objc_method_count: 0,
        swift_type_count: 0,
        code_sig_flags: 0,
        fact_handles: vec![],
        package_name_sha256: None,
        embedded_slices: vec![],
    }))
}

fn chunk(len: usize, eof: bool) -> WorkerResponse {
    WorkerResponse::SliceChunk {
        bytes: vec![0x5a; len],
        eof,
    }
}

fn slice_table() -> WorkerResponse {
    WorkerResponse::SliceTable {
        format: TargetFormatIsa::ElfX86_64,
        slices: vec![SliceRecord {
            slice_id: SliceId::Thin,
            offset: 0,
            length: 4096,
        }],
    }
}

fn t0t1() -> WorkerResponse {
    WorkerResponse::T0T1Result(Box::new(T0T1Facts {
        format: TargetFormatIsa::ElfX86_64,
        segs: vec![],
        fns: vec![],
        calls: vec![],
        xrefs: vec![],
        strs: vec![],
        imps: vec![],
        syms: vec![],
        asm_streams: vec![],
        fn_imms: Vec::new(),
        fn_algos: Vec::new(),
        fn_profiles: Vec::new(),
        fn_bounds: Vec::new(),
    }))
}

fn decompiled(entry_va: u64, engine: RenderEngine) -> WorkerResponse {
    WorkerResponse::DecompileResult {
        entry_va,
        engine,
        tokens: vec![Token::Keyword(Keyword::If)],
    }
}

fn mech_result() -> WorkerResponse {
    WorkerResponse::MechCheckResult(MechCheckResult {
        passed: true,
        reason_code: 0,
        checked_items: 1,
    })
}

fn verdict(nonce: [u8; 32]) -> WorkerResponse {
    WorkerResponse::TypedVerdict(TypedVerdict {
        nonce,
        slice_sha256: sha(),
        fn_content_hash: fn_hash(),
        target_arch_abi: TargetArchAbi {
            triple: TargetTriple::X86_64LinuxGnu,
            data_model: DataModel::Lp64,
        },
        coverage: BlockCoverage {
            hit_blocks: 10,
            total_blocks: 10,
        },
        cases_run: 1024,
        unsupported_insns: 0,
        fp_simd_insns: 0,
        unstubbed_calls: 0,
        budget_exhausted: false,
        assumptions: vec![],
        verdict: Verdict::Pass,
        fail_feedback: None,
    })
}

fn wf(kind: u64, value: u64) -> WorkerResponse {
    WorkerResponse::Error(TypedError::new(
        ErrorCode::WorkerFailed,
        detail::pack(kind, value),
    ))
}

fn err(code: ErrorCode, d: u64) -> WorkerResponse {
    WorkerResponse::Error(TypedError::new(code, d))
}

// ---------------------------------------------------------------- mocks

/// A mock worker: `/bin/sh <dir>/w.sh <dir>`.
struct Mock {
    dir: PathBuf,
}

impl Mock {
    fn new(root: &Path, name: &str, body: &str) -> Mock {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("w.sh"), format!("{PRELUDE}{body}")).unwrap();
        Mock { dir }
    }

    fn cmd(&self) -> WorkerCmd {
        WorkerCmd {
            program: PathBuf::from("/bin/sh"),
            args: vec![self.dir.join("w.sh").into(), self.dir.clone().into()],
            env: path_env(),
        }
    }

    fn respond(&self, resp: &WorkerResponse) {
        std::fs::write(self.dir.join("resp.bin"), resp.encode_frame().unwrap()).unwrap();
    }

    fn respond_raw(&self, bytes: &[u8]) {
        std::fs::write(self.dir.join("resp.bin"), bytes).unwrap();
    }

    /// The request this worker last read, decoded with the closed schema.
    fn take_request(&self) -> Option<WorkerRequest> {
        let p = self.dir.join("req.bin");
        let bytes = std::fs::read(&p).ok()?;
        std::fs::remove_file(&p).unwrap();
        Some(WorkerRequest::decode_frame(&bytes, MAX_FRAME_LEN).unwrap())
    }
}

/// Workers get an empty environment; the mocks need `PATH` for `cat`.
fn path_env() -> Vec<(OsString, OsString)> {
    vec![(
        "PATH".into(),
        std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()),
    )]
}

fn config(zone: Zone, scratch: &Path) -> Config {
    let mut c = Config::new(zone, Launch::DirectForTest);
    c.scratch = scratch.to_path_buf();
    c.timeout = Duration::from_secs(20);
    c
}

// ---------------------------------------------------------------- host side

struct Host {
    sock: UnixStream,
    /// Every byte the guest sent, for the leak check.
    seen: Vec<u8>,
    serve: Option<JoinHandle<ServeEnd>>,
}

impl Host {
    fn start(cfg: Config) -> Host {
        let (host, mut guest) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let sup = Supervisor::new(cfg);
        let serve = std::thread::spawn(move || sup.serve(&mut guest));
        Host {
            sock: host,
            seen: Vec::new(),
            serve: Some(serve),
        }
    }

    fn send_raw(&mut self, bytes: &[u8]) {
        self.sock.write_all(bytes).unwrap();
    }

    fn send(&mut self, req: &WorkerRequest) {
        write_frame(&mut self.sock, req).unwrap();
    }

    /// Read one response frame, or `None` when the guest closed the channel.
    fn recv(&mut self) -> Option<WorkerResponse> {
        let mut len = [0u8; 4];
        if self.sock.read_exact(&mut len).is_err() {
            return None;
        }
        let n = u32::from_le_bytes(len) as usize;
        let mut payload = vec![0u8; n];
        self.sock.read_exact(&mut payload).unwrap();
        let mut frame = len.to_vec();
        frame.extend(&payload);
        self.seen.extend(&frame);
        Some(WorkerResponse::decode_frame(&frame, MAX_FRAME_LEN).unwrap())
    }

    fn call(&mut self, req: &WorkerRequest) -> WorkerResponse {
        self.send(req);
        self.recv().expect("guest answered")
    }

    fn finish(mut self) -> (ServeEnd, Vec<u8>) {
        let _ = self.sock.shutdown(std::net::Shutdown::Write);
        let end = self.serve.take().unwrap().join().unwrap();
        // The guest end is dropped: nothing more arrives.
        let mut rest = Vec::new();
        let _ = self.sock.read_to_end(&mut rest);
        self.seen.extend(&rest);
        assert!(rest.is_empty(), "no bytes after the session ends");
        (end, self.seen)
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn assert_no_canary(bytes: &[u8]) {
    assert!(!contains(bytes, CANARY.as_bytes()), "canary leaked (UTF-8)");
    let utf16: Vec<u8> = CANARY.encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert!(!contains(bytes, &utf16), "canary leaked (UTF-16LE)");
}

// ---------------------------------------------------------------- tests

#[test]
fn zone_2a_dispatches_each_kind_to_its_worker() {
    let tmp = TempDir::new("disp");
    let native = Mock::new(tmp.path(), "native", ECHO);
    let kuna = Mock::new(tmp.path(), "kuna", ECHO);
    let ghidra = Mock::new(tmp.path(), "ghidra", ECHO);
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Native, native.cmd());
    cfg.set_worker(WorkerKind::Kuna, kuna.cmd());
    cfg.set_worker(WorkerKind::Ghidra, ghidra.cmd());
    kuna.respond(&decompiled(0x401000, RenderEngine::Kuna));
    ghidra.respond(&decompiled(0x402000, RenderEngine::Ghidra));
    let mut host = Host::start(cfg);

    // T0/T1 and the other w-native kinds.
    for (req, resp) in [
        (slice_scan(), slice_table()),
        (analyze(), t0t1()),
        (mech(), mech_result()),
    ] {
        native.respond(&resp);
        assert_eq!(host.call(&req), resp);
        assert_eq!(native.take_request(), Some(req));
    }
    // T2 to w-kuna.
    assert_eq!(
        host.call(&t2(0x401000)),
        decompiled(0x401000, RenderEngine::Kuna)
    );
    assert_eq!(kuna.take_request(), Some(t2(0x401000)));
    // T3 to w-ghidra.
    assert_eq!(
        host.call(&t3(0x402000)),
        decompiled(0x402000, RenderEngine::Ghidra)
    );
    assert_eq!(ghidra.take_request(), Some(t3(0x402000)));
    // Nothing crossed over.
    assert_eq!(native.take_request(), None);
    assert_eq!(kuna.take_request(), None);

    let (end, seen) = host.finish();
    assert_eq!(end, ServeEnd::HostClosed);
    assert_no_canary(&seen);
}

#[test]
fn zone_2a_rejects_verify_check_without_running_a_worker() {
    let tmp = TempDir::new("2a-v");
    let verify_w = Mock::new(tmp.path(), "verify", ECHO);
    let kuna = Mock::new(tmp.path(), "kuna", ECHO);
    verify_w.respond(&verdict([1; 32]));
    kuna.respond(&decompiled(7, RenderEngine::Kuna));
    let mut cfg = config(Zone::Analysis, tmp.path());
    // Even a configured w-verify is never reached from Zone 2A.
    cfg.set_worker(WorkerKind::Verify, verify_w.cmd());
    cfg.set_worker(WorkerKind::Kuna, kuna.cmd());
    let mut host = Host::start(cfg);

    assert_eq!(host.call(&verify([1; 32])), err(ErrorCode::Unauthorized, 6));
    assert_eq!(verify_w.take_request(), None);
    // The session goes on.
    assert_eq!(host.call(&t2(7)), decompiled(7, RenderEngine::Kuna));
    assert_eq!(host.finish().0, ServeEnd::HostClosed);
}

#[test]
fn zone_2b_serves_one_verify_check_then_exits() {
    let tmp = TempDir::new("2b");
    let w = Mock::new(tmp.path(), "verify", ECHO);
    let nonce = [0x99; 32];
    w.respond(&verdict(nonce));
    let mut cfg = config(Zone::Verifier, tmp.path());
    cfg.set_worker(WorkerKind::Verify, w.cmd());
    let mut host = Host::start(cfg);

    // Two requests are queued; only the first is answered (INV-2B-1).
    host.send(&verify(nonce));
    host.send(&verify(nonce));
    assert_eq!(host.recv(), Some(verdict(nonce)));
    assert_eq!(w.take_request(), Some(verify(nonce)));
    assert_eq!(host.recv(), None, "guest closed after one check");
    let end = host.serve.take().unwrap().join().unwrap();
    assert_eq!(end, ServeEnd::SingleShotDone);
    assert_eq!(w.take_request(), None, "the second check never ran");
}

#[test]
fn zone_2b_rejects_every_analysis_request_and_exits() {
    let tmp = TempDir::new("2b-a");
    let native = Mock::new(tmp.path(), "native", ECHO);
    native.respond(&slice_table());
    for req in [slice_scan(), analyze(), t2(1), t3(1), mech()] {
        let mut cfg = config(Zone::Verifier, tmp.path());
        // Even configured analysis workers are never reached from Zone 2B.
        cfg.set_worker(WorkerKind::Native, native.cmd());
        cfg.set_worker(WorkerKind::Kuna, native.cmd());
        cfg.set_worker(WorkerKind::Ghidra, native.cmd());
        let mut host = Host::start(cfg);
        let tag = crate::config::request_tag(&req);
        assert_eq!(host.call(&req), err(ErrorCode::Unauthorized, tag));
        assert_eq!(host.finish().0, ServeEnd::SingleShotDone);
        assert_eq!(native.take_request(), None);
    }
}

#[test]
fn zone_2b_rejects_a_verdict_with_the_wrong_nonce() {
    let tmp = TempDir::new("2b-n");
    let w = Mock::new(tmp.path(), "verify", ECHO);
    w.respond(&verdict([0x11; 32]));
    let mut cfg = config(Zone::Verifier, tmp.path());
    cfg.set_worker(WorkerKind::Verify, w.cmd());
    let mut host = Host::start(cfg);
    assert_eq!(
        host.call(&verify([0x22; 32])),
        wf(detail::MISMATCH, mismatch::NONCE)
    );
    assert_eq!(host.finish().0, ServeEnd::SingleShotDone);
}

#[test]
fn worker_stderr_and_bad_stdout_never_reach_the_host() {
    let tmp = TempDir::new("leak");
    let ok = Mock::new(tmp.path(), "ok", ECHO);
    ok.respond(&decompiled(1, RenderEngine::Kuna));
    let crash = Mock::new(
        tmp.path(),
        "crash",
        r#"cat >/dev/null
printf '%s\n' LYSE_CANARY_b4c7e19a3f
printf '%s\n' LYSE_CANARY_b4c7e19a3f >&2
exit 1
"#,
    );
    // Resident w-native: reads one frame only, since its stdin stays open.
    let garbage = Mock::new(
        tmp.path(),
        "garbage",
        r#"read_req "$1/skip.bin"
printf '%s\n' LYSE_CANARY_b4c7e19a3f >&2
printf '\024\000\000\000LYSE_CANARY_b4c7e19a3f'
"#,
    );
    let slow = Mock::new(
        tmp.path(),
        "slow",
        r#"printf '%s\n' LYSE_CANARY_b4c7e19a3f >&2
exec sleep 30
"#,
    );
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Kuna, ok.cmd());
    cfg.set_worker(WorkerKind::Ghidra, crash.cmd());
    cfg.set_worker(WorkerKind::Native, garbage.cmd());
    let mut host = Host::start(cfg.clone());
    assert_eq!(host.call(&t2(1)), decompiled(1, RenderEngine::Kuna));
    assert_eq!(host.call(&t3(1)), wf(detail::EXIT, 1));
    let WorkerResponse::Error(e) = host.call(&slice_scan()) else {
        panic!("expected an error")
    };
    assert_eq!(e.code, ErrorCode::WorkerFailed);
    assert_eq!(e.detail >> 32, detail::MALFORMED);
    let (_, mut seen) = host.finish();

    cfg.set_worker(WorkerKind::Kuna, slow.cmd());
    cfg.timeout = Duration::from_millis(300);
    let mut host = Host::start(cfg);
    assert_eq!(host.call(&t2(1)), err(ErrorCode::Timeout, 300));
    seen.extend(host.finish().1);

    assert_no_canary(&seen);
}

/// Run one request against a single mock serving every Zone 2A worker kind.
fn one_shot(body: &str, resp: Option<&WorkerResponse>, req: &WorkerRequest) -> WorkerResponse {
    let tmp = TempDir::new("one");
    let m = Mock::new(tmp.path(), "w", body);
    if let Some(r) = resp {
        m.respond(r);
    }
    let mut cfg = config(Zone::Analysis, tmp.path());
    for kind in WorkerKind::ALL {
        if kind.zone() == Zone::Analysis {
            cfg.set_worker(kind, m.cmd());
        }
    }
    Supervisor::new(cfg).handle(req)
}

#[test]
fn worker_failures_are_typed() {
    // One-shot worker (w-ghidra): the whole output and the exit status count.
    let t3_resp = decompiled(1, RenderEngine::Ghidra);
    let mt = Some(&t3_resp);
    assert_eq!(
        one_shot("cat >/dev/null; exit 3", mt, &t3(1)),
        wf(detail::EXIT, 3)
    );
    assert_eq!(
        one_shot("cat >/dev/null; kill -9 $$", mt, &t3(1)),
        wf(detail::SIGNAL, 9)
    );
    // Empty output, exit 0.
    assert_eq!(
        one_shot("cat >/dev/null", mt, &t3(1)),
        wf(detail::MALFORMED, 1)
    );
    // One valid frame followed by a stray byte.
    assert_eq!(
        one_shot(r#"cat >/dev/null; cat "$1/resp.bin"; printf x"#, mt, &t3(1)),
        wf(detail::MALFORMED, 2)
    );
    // Resident worker (w-native): a fresh worker that ends before it answers
    // is typed the same way. Its stdin stays open, so it must not read to EOF.
    let mt = Some(&slice_table());
    assert_eq!(
        one_shot(r#"read_req "$1/skip.bin"; exit 3"#, mt, &slice_scan()),
        wf(detail::EXIT, 3)
    );
    assert_eq!(
        one_shot(r#"read_req "$1/skip.bin"; kill -9 $$"#, mt, &slice_scan()),
        wf(detail::SIGNAL, 9)
    );
    // An unknown response tag.
    let tmp = TempDir::new("tag");
    let m = Mock::new(tmp.path(), "w", ECHO);
    m.respond_raw(&[1, 0, 0, 0, 0xee]);
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Native, m.cmd());
    cfg.set_worker(WorkerKind::Ghidra, m.cmd());
    let sup = Supervisor::new(cfg);
    assert_eq!(sup.handle(&slice_scan()), wf(detail::MALFORMED, 0x3ee));
    assert_eq!(sup.handle(&t3(1)), wf(detail::MALFORMED, 0x3ee));
    // A valid response that does not answer the request.
    assert_eq!(
        one_shot(ECHO, Some(&mech_result()), &t2(5)),
        wf(detail::MISMATCH, mismatch::KIND)
    );
    assert_eq!(
        one_shot(ECHO, Some(&decompiled(6, RenderEngine::Kuna)), &t2(5)),
        wf(detail::MISMATCH, mismatch::ENTRY_VA)
    );
    assert_eq!(
        one_shot(ECHO, Some(&decompiled(5, RenderEngine::Kuna)), &t3(5)),
        wf(detail::MISMATCH, mismatch::ENGINE)
    );
    // A worker's own typed error passes through even with a failing status.
    let typed = err(ErrorCode::NotFound, 7);
    assert_eq!(
        one_shot(
            r#"read_req "$1/skip.bin"; cat "$1/resp.bin"; exit 1"#,
            Some(&typed),
            &t2(5)
        ),
        typed
    );
    // A worker that never reads stdin still answers.
    assert_eq!(
        one_shot(r#"cat "$1/resp.bin""#, mt, &slice_scan()),
        slice_table()
    );
}

// ---------------------------------------------------------------- mobile containers

/// A mock that leaves `ran` in its directory as its first action, so a test
/// can tell that it was never started.
const MARK_ECHO: &str = r#": > "$1/ran"
read_req "$1/req.bin"
printf '%s\n' LYSE_CANARY_b4c7e19a3f >&2
cat "$1/resp.bin"
"#;

#[test]
fn slice_scan_may_answer_zip_container_detected() {
    let zip = WorkerResponse::ZipContainerDetected;
    assert_eq!(one_shot(ECHO, Some(&zip), &slice_scan()), zip);
    assert_eq!(
        check_response(&slice_scan(), &WorkerResponse::ZipContainerDetected),
        Ok(())
    );
    // Only SliceScan may answer that a sample is a ZIP container.
    for req in [
        analyze(),
        inspect_apk(),
        inspect_ipa(),
        extract(ContainerKind::Apk, 16),
    ] {
        assert_eq!(
            one_shot(ECHO, Some(&zip), &req),
            wf(detail::MISMATCH, mismatch::KIND)
        );
    }
}

#[test]
fn zone_2a_routes_apk_to_w_dex_and_ipa_to_w_apple() {
    let tmp = TempDir::new("mob");
    let native = Mock::new(tmp.path(), "native", ECHO);
    let dex = Mock::new(tmp.path(), "dex", ECHO);
    let apple = Mock::new(tmp.path(), "apple", ECHO);
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Native, native.cmd());
    cfg.set_worker(WorkerKind::Dex, dex.cmd());
    cfg.set_worker(WorkerKind::Apple, apple.cmd());
    native.respond(&WorkerResponse::ZipContainerDetected);
    let mut host = Host::start(cfg);

    // w-native only detects the ZIP; it never parses it.
    assert_eq!(
        host.call(&slice_scan()),
        WorkerResponse::ZipContainerDetected
    );
    assert_eq!(native.take_request(), Some(slice_scan()));

    let cases = [
        (&dex, inspect_apk(), mobile(ContainerKind::Apk)),
        (&dex, extract(ContainerKind::Apk, 64), chunk(64, false)),
        (&dex, extract(ContainerKind::Apk, 64), chunk(0, true)),
        (&apple, inspect_ipa(), mobile(ContainerKind::Ipa)),
        (&apple, extract(ContainerKind::Ipa, 64), chunk(10, true)),
    ];
    for (worker, req, resp) in cases {
        worker.respond(&resp);
        assert_eq!(host.call(&req), resp);
        assert_eq!(worker.take_request(), Some(req));
        // Nothing crossed over.
        assert_eq!(native.take_request(), None);
        assert_eq!(dex.take_request(), None);
        assert_eq!(apple.take_request(), None);
    }

    let (end, seen) = host.finish();
    assert_eq!(end, ServeEnd::HostClosed);
    assert_no_canary(&seen);
}

#[test]
fn unconfigured_container_workers_are_unsupported() {
    let tmp = TempDir::new("mob-miss");
    let m = Mock::new(tmp.path(), "w", MARK_ECHO);
    m.respond(&mobile(ContainerKind::Apk));
    // A complete Zone 2A image without the container workers: no other
    // worker stands in for them.
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Native, m.cmd());
    cfg.set_worker(WorkerKind::Kuna, m.cmd());
    cfg.set_worker(WorkerKind::Ghidra, m.cmd());
    let sup = Supervisor::new(cfg.clone());
    for (req, tag) in [
        (inspect_apk(), 7),
        (inspect_ipa(), 8),
        (extract(ContainerKind::Apk, 16), 9),
        (extract(ContainerKind::Ipa, 16), 9),
    ] {
        assert_eq!(sup.handle(&req), err(ErrorCode::Unsupported, tag));
    }
    assert!(!m.dir.join("ran").exists(), "no worker was started");

    // w-dex never serves an IPA, and w-apple never serves an APK.
    let mut only_dex = cfg.clone();
    only_dex.set_worker(WorkerKind::Dex, m.cmd());
    let sup = Supervisor::new(only_dex);
    assert_eq!(sup.handle(&inspect_ipa()), err(ErrorCode::Unsupported, 8));
    assert_eq!(
        sup.handle(&extract(ContainerKind::Ipa, 16)),
        err(ErrorCode::Unsupported, 9)
    );
    assert!(!m.dir.join("ran").exists());
    assert_eq!(sup.handle(&inspect_apk()), mobile(ContainerKind::Apk));
    assert!(m.dir.join("ran").exists());
    std::fs::remove_file(m.dir.join("ran")).unwrap();

    let mut only_apple = cfg;
    only_apple.set_worker(WorkerKind::Apple, m.cmd());
    m.respond(&mobile(ContainerKind::Ipa));
    let sup = Supervisor::new(only_apple);
    assert_eq!(sup.handle(&inspect_apk()), err(ErrorCode::Unsupported, 7));
    assert_eq!(
        sup.handle(&extract(ContainerKind::Apk, 16)),
        err(ErrorCode::Unsupported, 9)
    );
    assert!(!m.dir.join("ran").exists());
    assert_eq!(sup.handle(&inspect_ipa()), mobile(ContainerKind::Ipa));
}

#[test]
fn container_responses_must_answer_the_request() {
    let mm = |why| wf(detail::MISMATCH, why);
    // The container kind in the facts must be the one that was asked for.
    assert_eq!(
        one_shot(ECHO, Some(&mobile(ContainerKind::Ipa)), &inspect_apk()),
        mm(mismatch::CONTAINER_KIND)
    );
    assert_eq!(
        one_shot(ECHO, Some(&mobile(ContainerKind::Apk)), &inspect_ipa()),
        mm(mismatch::CONTAINER_KIND)
    );
    // A chunk may not be longer than the request's max_len.
    for kind in ContainerKind::ALL {
        assert_eq!(
            one_shot(ECHO, Some(&chunk(17, false)), &extract(kind, 16)),
            mm(mismatch::CHUNK_LEN)
        );
        assert_eq!(
            one_shot(ECHO, Some(&chunk(16, true)), &extract(kind, 16)),
            chunk(16, true)
        );
    }
    // A response variant that answers a different request kind.
    let other = [
        (inspect_apk(), chunk(1, true)),
        (inspect_ipa(), slice_table()),
        (extract(ContainerKind::Apk, 16), mobile(ContainerKind::Apk)),
        (extract(ContainerKind::Ipa, 16), t0t1()),
        (slice_scan(), mobile(ContainerKind::Apk)),
        (analyze(), chunk(1, true)),
    ];
    for (req, resp) in other {
        assert_eq!(one_shot(ECHO, Some(&resp), &req), mm(mismatch::KIND));
    }
    // The worker's own typed error passes through.
    let typed = err(ErrorCode::NotFound, 3);
    assert_eq!(
        one_shot(ECHO, Some(&typed), &extract(ContainerKind::Ipa, 16)),
        typed
    );
}

#[test]
fn zone_2b_refuses_container_requests_without_starting_a_worker() {
    let tmp = TempDir::new("2b-mob");
    let m = Mock::new(tmp.path(), "w", MARK_ECHO);
    m.respond(&mobile(ContainerKind::Apk));
    for req in [
        inspect_apk(),
        inspect_ipa(),
        extract(ContainerKind::Apk, 16),
        extract(ContainerKind::Ipa, 16),
    ] {
        let mut cfg = config(Zone::Verifier, tmp.path());
        // Even configured container workers are never reached from Zone 2B.
        for kind in WorkerKind::ALL {
            cfg.set_worker(kind, m.cmd());
        }
        let mut host = Host::start(cfg);
        let tag = crate::config::request_tag(&req);
        assert_eq!(host.call(&req), err(ErrorCode::Unauthorized, tag));
        assert_eq!(host.finish().0, ServeEnd::SingleShotDone);
        assert!(!m.dir.join("ran").exists(), "no worker was started");
    }
}

#[test]
fn oversized_worker_output_is_cut_off() {
    let tmp = TempDir::new("big");
    let m = Mock::new(tmp.path(), "w", "cat >/dev/null; head -c 2000000 /dev/zero");
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.max_response_bytes = 64;
    cfg.set_worker(WorkerKind::Ghidra, m.cmd());
    assert_eq!(
        Supervisor::new(cfg).handle(&t3(1)),
        wf(detail::OUTPUT_TOO_LARGE, 64)
    );
    // A resident worker is cut off at a length prefix above the cap.
    let r = Mock::new(
        tmp.path(),
        "r",
        r#"read_req "$1/skip.bin"; printf '\377\377\000\000'; head -c 2000000 /dev/zero"#,
    );
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.max_response_bytes = 64;
    cfg.set_worker(WorkerKind::Native, r.cmd());
    assert_eq!(
        Supervisor::new(cfg).handle(&slice_scan()),
        wf(detail::OUTPUT_TOO_LARGE, 64)
    );
}

#[test]
fn missing_or_unconfigured_workers() {
    let tmp = TempDir::new("miss");
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Native, WorkerCmd::new("/nonexistent/w-native"));
    let sup = Supervisor::new(cfg);
    assert_eq!(
        sup.handle(&slice_scan()),
        wf(detail::SPAWN, libc::ENOENT as u64)
    );
    assert_eq!(sup.handle(&t3(1)), err(ErrorCode::Unsupported, 4));

    // `w-ghidra` is optional: configured but not installed (or not executable) is
    // `Unsupported`, never a spawn failure.
    let not_exec = tmp.path().join("w-ghidra-noexec");
    std::fs::write(&not_exec, b"#!/bin/sh\n").unwrap();
    for program in [PathBuf::from("/nonexistent/w-ghidra"), not_exec] {
        let mut cfg = config(Zone::Analysis, tmp.path());
        cfg.set_worker(WorkerKind::Ghidra, WorkerCmd::new(program));
        assert_eq!(
            Supervisor::new(cfg).handle(&t3(1)),
            err(ErrorCode::Unsupported, 4)
        );
    }
}

fn is_gone(pid: i32) -> bool {
    // SAFETY: signal 0 only checks for existence.
    if unsafe { libc::kill(pid, 0) } != 0 {
        return true;
    }
    // A killed orphan may linger as a zombie under a non-reaping parent.
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| {
            s.rsplit(')')
                .next()
                .map(|r| r.trim_start().starts_with('Z'))
        })
        .unwrap_or(false)
}

#[test]
fn timeout_kills_the_whole_worker_tree() {
    let tmp = TempDir::new("tmo");
    let m = Mock::new(
        tmp.path(),
        "w",
        r#"read_req "$1/skip.bin"
sleep 30 &
echo $! > "$1/bg.pid"
sleep 30
"#,
    );
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.timeout = Duration::from_millis(500);
    cfg.set_worker(WorkerKind::Native, m.cmd());
    let sup = Supervisor::new(cfg);
    let t = Instant::now();
    assert_eq!(sup.handle(&slice_scan()), err(ErrorCode::Timeout, 500));
    assert!(t.elapsed() < Duration::from_secs(10));
    let bg: i32 = std::fs::read_to_string(m.dir.join("bg.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let t = Instant::now();
    while !is_gone(bg) {
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "background child survived"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn worker_environment_is_cleared() {
    let tmp = TempDir::new("env");
    let m = Mock::new(
        tmp.path(),
        "w",
        r#"read_req "$1/skip.bin"; env > "$1/env"; cat "$1/resp.bin""#,
    );
    m.respond(&slice_table());
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Native, m.cmd());
    assert_eq!(Supervisor::new(cfg).handle(&slice_scan()), slice_table());
    let env = std::fs::read_to_string(m.dir.join("env")).unwrap();
    for line in env.lines() {
        let key = line.split('=').next().unwrap();
        // `sh` itself may add PWD, SHLVL, and `_`.
        assert!(
            matches!(key, "PATH" | "PWD" | "SHLVL" | "_" | "OLDPWD"),
            "unexpected variable {key}"
        );
    }
}

#[test]
fn host_frames_are_checked() {
    let tmp = TempDir::new("frm");
    let m = Mock::new(tmp.path(), "w", ECHO);
    m.respond(&slice_table());
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.max_request_bytes = 4096;
    cfg.set_worker(WorkerKind::Native, m.cmd());

    // Malformed frames are answered and the session continues.
    let mut host = Host::start(cfg.clone());
    host.send_raw(&[1, 0, 0, 0, 0x7f]);
    assert_eq!(host.recv(), Some(err(ErrorCode::InvalidRequest, 0x37f)));
    host.send_raw(&[0, 0, 0, 0]);
    assert_eq!(host.recv(), Some(err(ErrorCode::InvalidRequest, 1)));
    let mut trailing = slice_scan().encode_frame().unwrap();
    trailing.push(0);
    let l = (trailing.len() - 4) as u32;
    trailing[..4].copy_from_slice(&l.to_le_bytes());
    host.send_raw(&trailing);
    assert_eq!(host.recv(), Some(err(ErrorCode::InvalidRequest, 2)));
    // An out-of-range enum inside a valid frame: MechCheck claim kind 0xff.
    let mut bad_enum = mech().encode_frame().unwrap();
    bad_enum[4 + 1 + 32 + 8] = 0xff;
    host.send_raw(&bad_enum);
    assert_eq!(host.recv(), Some(err(ErrorCode::InvalidRequest, 4)));
    assert_eq!(
        m.take_request(),
        None,
        "no malformed frame reached a worker"
    );
    assert_eq!(host.call(&slice_scan()), slice_table());
    assert_eq!(host.finish().0, ServeEnd::HostClosed);

    // An oversized frame is refused before its payload is read, and the
    // channel is closed because it cannot be resynchronized.
    let mut host = Host::start(cfg.clone());
    host.send_raw(&5000u32.to_le_bytes());
    assert_eq!(host.recv(), Some(err(ErrorCode::SizeLimitExceeded, 5000)));
    assert_eq!(host.recv(), None);
    assert_eq!(
        host.serve.take().unwrap().join().unwrap(),
        ServeEnd::ProtocolError
    );

    // A torn frame ends the session without a reply.
    let mut host = Host::start(cfg);
    let full = slice_scan().encode_frame().unwrap();
    host.send_raw(&full[..full.len() - 3]);
    let (end, seen) = host.finish();
    assert_eq!(end, ServeEnd::HostClosed);
    assert!(seen.is_empty());
}

#[test]
fn jail_argv_per_profile() {
    let mut j = JailConfig::new(WorkerCmd::new("/bin/lyse-jail"));
    j.ro = vec![PathBuf::from("/dev/vdb")];
    j.exec = vec![PathBuf::from("/opt/jdk")];
    let w = WorkerCmd::new("/bin/w-native");
    let s = |v: Vec<OsString>| {
        v.into_iter()
            .map(|a| a.into_string().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        s(crate::worker::jail_argv(
            &j,
            crate::config::JailProfile::StrictRust,
            Path::new("/scratch"),
            Duration::from_millis(1500),
            &w
        )),
        [
            "--profile",
            "strict-rust",
            "--ro",
            "/dev/vdb",
            "--rw",
            "/scratch",
            "--mem-mb",
            "4096",
            "--cpu-s",
            "2",
            "--",
            "/bin/w-native"
        ]
    );
    j.namespaces = true;
    j.rw = vec![PathBuf::from("/dev/null")];
    assert_eq!(
        s(crate::worker::jail_argv(
            &j,
            crate::config::JailProfile::JvmDecompiler,
            Path::new("/scratch"),
            Duration::from_secs(600),
            &w
        )),
        [
            "--profile",
            "jvm-decompiler",
            "--namespaces",
            "--ro",
            "/dev/vdb",
            "--rw",
            "/scratch",
            "--rw",
            "/dev/null",
            "--exec",
            "/opt/jdk",
            "--mem-mb",
            "16384",
            "--cpu-s",
            "600",
            "--",
            "/bin/w-native"
        ]
    );
}

/// A mock jail launcher: records the arguments after its directory, then
/// answers like [`ECHO`].
const ARGV_ECHO: &str = r#"d="$1"; shift
printf '%s\n' "$@" > "$d/argv"
read_req "$d/req.bin"
cat "$d/resp.bin"
"#;

/// A stand-in for `lyse-jail` that records its argv and runs the program
/// after `--`, the way the real launcher does.
const JAIL: &str = r#"d="$1"; shift
printf '%s\n' "$@" > "$d/args"
while [ "$1" != "--" ]; do shift; done
shift
exec "$@"
"#;

#[test]
fn workers_start_through_the_jail_with_their_profile() {
    let tmp = TempDir::new("jail");
    let jail_dir = tmp.path().join("jail");
    std::fs::create_dir_all(&jail_dir).unwrap();
    std::fs::write(jail_dir.join("jail.sh"), JAIL).unwrap();
    let launcher = WorkerCmd {
        program: PathBuf::from("/bin/sh"),
        args: vec![jail_dir.join("jail.sh").into(), jail_dir.clone().into()],
        env: path_env(),
    };
    let mut j = JailConfig::new(launcher);
    j.ro = vec![PathBuf::from("/sample")];
    j.exec = vec![PathBuf::from("/jdk")];
    let native = Mock::new(tmp.path(), "native", ECHO);
    let kuna = Mock::new(tmp.path(), "kuna", ARGV_ECHO);
    let ghidra = Mock::new(tmp.path(), "ghidra", ECHO);
    native.respond(&slice_table());
    kuna.respond(&decompiled(1, RenderEngine::Kuna));
    ghidra.respond(&decompiled(1, RenderEngine::Ghidra));
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.launch = Launch::Jail(j.clone());
    cfg.timeout = Duration::from_secs(30);
    cfg.set_worker(WorkerKind::Native, native.cmd());
    let mut kuna_cmd = kuna.cmd();
    kuna_cmd.args.extend(["--sample".into(), "/sample".into()]);
    cfg.set_worker(WorkerKind::Kuna, kuna_cmd);
    cfg.set_worker(WorkerKind::Ghidra, ghidra.cmd());
    let sup = Supervisor::new(cfg);
    let args = || -> Vec<String> {
        let a = std::fs::read_to_string(jail_dir.join("args")).unwrap();
        std::fs::remove_file(jail_dir.join("args")).unwrap();
        a.lines().map(str::to_string).collect()
    };
    let scratch = tmp.path().to_str().unwrap().to_string();

    assert_eq!(sup.handle(&slice_scan()), slice_table());
    assert_eq!(native.take_request(), Some(slice_scan()));
    let a = args();
    let want_head = [
        "--profile",
        "strict-rust",
        "--ro",
        "/sample",
        "--rw",
        scratch.as_str(),
        "--mem-mb",
        "4096",
        "--cpu-s",
        "30",
        "--",
        "/bin/sh",
    ];
    assert_eq!(&a[..want_head.len()], want_head);

    // w-kuna is a jail launcher: it starts directly and is handed the
    // strict-rust jail for every kuna it runs.
    assert_eq!(sup.handle(&t2(1)), decompiled(1, RenderEngine::Kuna));
    assert_eq!(kuna.take_request(), Some(t2(1)));
    assert!(!jail_dir.join("args").exists());
    let argv = std::fs::read_to_string(tmp.path().join("kuna").join("argv")).unwrap();
    let argv: Vec<&str> = argv.lines().collect();
    let jail_sh = jail_dir.join("jail.sh");
    let jail_dir_s = jail_dir.to_str().unwrap();
    assert_eq!(
        argv,
        [
            "--sample",
            "/sample",
            "--jail-bin",
            "/bin/sh",
            "--jail-arg",
            jail_sh.to_str().unwrap(),
            "--jail-arg",
            jail_dir_s,
            "--jail-arg",
            "--ro",
            "--jail-arg",
            "/sample",
            "--jail-arg",
            "--rw",
            "--jail-arg",
            scratch.as_str(),
            "--jail-arg",
            "--mem-mb",
            "--jail-arg",
            "4096",
            "--jail-arg",
            "--cpu-s",
            "--jail-arg",
            "30",
        ]
    );

    assert_eq!(sup.handle(&t3(1)), decompiled(1, RenderEngine::Ghidra));
    let a = args();
    assert_eq!(&a[..2], ["--profile", "jvm-decompiler"]);
    assert!(a.windows(2).any(|w| w == ["--exec", "/jdk"]));
    assert!(a.windows(2).any(|w| w == ["--mem-mb", "16384"]));

    // w-dex and w-apple parse the container themselves, so each runs inside
    // the strict-rust jail like w-native.
    let mut cfg = sup.config().clone();
    let dex = Mock::new(tmp.path(), "dex", ECHO);
    let apple = Mock::new(tmp.path(), "apple", ECHO);
    dex.respond(&mobile(ContainerKind::Apk));
    apple.respond(&chunk(8, true));
    cfg.set_worker(WorkerKind::Dex, dex.cmd());
    cfg.set_worker(WorkerKind::Apple, apple.cmd());
    let mob = Supervisor::new(cfg);
    assert_eq!(mob.handle(&inspect_apk()), mobile(ContainerKind::Apk));
    assert_eq!(dex.take_request(), Some(inspect_apk()));
    assert_eq!(&args()[..want_head.len()], want_head);
    assert_eq!(mob.handle(&extract(ContainerKind::Ipa, 8)), chunk(8, true));
    assert_eq!(apple.take_request(), Some(extract(ContainerKind::Ipa, 8)));
    assert_eq!(&args()[..want_head.len()], want_head);

    // w-verify jails its own processes (INV-2B-5) and starts directly.
    let verify_w = Mock::new(tmp.path(), "verify", ECHO);
    verify_w.respond(&verdict([3; 32]));
    let mut cfg = config(Zone::Verifier, tmp.path());
    cfg.launch = Launch::Jail(j);
    cfg.set_worker(WorkerKind::Verify, verify_w.cmd());
    assert_eq!(
        Supervisor::new(cfg).handle(&verify([3; 32])),
        verdict([3; 32])
    );
    assert!(!jail_dir.join("args").exists());
}

// ---------------------------------------------------------------- resident w-kuna

/// A resident mock: it records its PID in `spawns`, then serves frames until
/// stdin closes. Request number `n` counts across restarts (`count`). It is
/// saved as `req.<n>.bin` and answered with `resp.<n>.bin`. Marker files
/// change request `n`: `crash.<n>` (SIGKILL before answering), `hang.<n>`
/// (never answer), `exit.<n>` (exit after answering). `linger` makes the
/// worker ignore the end of its input.
const RESIDENT: &str = r#"echo $$ >> "$1/spawns"
while read_req "$1/in.bin"; do
  n=$(cat "$1/count" 2>/dev/null || echo 0)
  mv "$1/in.bin" "$1/req.$n.bin"
  echo $((n + 1)) > "$1/count"
  printf '%s\n' LYSE_CANARY_b4c7e19a3f >&2
  if [ -f "$1/crash.$n" ]; then kill -9 $$; fi
  if [ -f "$1/hang.$n" ]; then exec sleep 30; fi
  cat "$1/resp.$n.bin"
  if [ -f "$1/exit.$n" ]; then exit 0; fi
done
: > "$1/clean-exit"
if [ -f "$1/linger" ]; then exec sleep 30; fi
"#;

impl Mock {
    /// Answer request number `n` with `resp`.
    fn respond_nth(&self, n: u32, resp: &WorkerResponse) {
        std::fs::write(
            self.dir.join(format!("resp.{n}.bin")),
            resp.encode_frame().unwrap(),
        )
        .unwrap();
    }

    /// Request number `n`, decoded.
    fn nth_request(&self, n: u32) -> Option<WorkerRequest> {
        let bytes = std::fs::read(self.dir.join(format!("req.{n}.bin"))).ok()?;
        Some(WorkerRequest::decode_frame(&bytes, MAX_FRAME_LEN).unwrap())
    }

    /// Create the marker file `name`.
    fn mark(&self, name: &str) {
        std::fs::write(self.dir.join(name), b"").unwrap();
    }

    /// The PIDs of every process this mock started as, in order.
    fn spawns(&self) -> Vec<i32> {
        std::fs::read_to_string(self.dir.join("spawns"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.trim().parse().unwrap())
            .collect()
    }
}

fn wait_gone(pid: i32) {
    let t = Instant::now();
    while !is_gone(pid) {
        assert!(t.elapsed() < Duration::from_secs(10), "pid {pid} survived");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn only_w_native_w_kuna_and_w_sleigh_are_resident() {
    for kind in WorkerKind::ALL {
        assert_eq!(
            kind.is_resident(),
            matches!(
                kind,
                WorkerKind::Native | WorkerKind::Kuna | WorkerKind::Sleigh
            ),
            "{kind:?}"
        );
    }
}

#[test]
fn resident_w_kuna_serves_many_requests_from_one_process() {
    let tmp = TempDir::new("res-many");
    let kuna = Mock::new(tmp.path(), "kuna", RESIDENT);
    let ghidra = Mock::new(tmp.path(), "ghidra", MARK_ECHO);
    ghidra.respond(&decompiled(0x500, RenderEngine::Ghidra));
    let vas = [0x401000u64, 0x401010, 0x401020, 0x401030, 0x401040];
    for (n, va) in vas.iter().enumerate() {
        kuna.respond_nth(n as u32, &decompiled(*va, RenderEngine::Kuna));
    }
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Kuna, kuna.cmd());
    cfg.set_worker(WorkerKind::Ghidra, ghidra.cmd());
    let mut host = Host::start(cfg);

    // No request yet: nothing was started.
    assert!(kuna.spawns().is_empty());
    for (n, va) in vas.iter().enumerate() {
        assert_eq!(host.call(&t2(*va)), decompiled(*va, RenderEngine::Kuna));
        assert_eq!(kuna.nth_request(n as u32), Some(t2(*va)));
        // Other kinds in between do not disturb the resident worker, and a
        // one-shot kind stays one process per request.
        assert_eq!(
            host.call(&t3(0x500)),
            decompiled(0x500, RenderEngine::Ghidra)
        );
        assert_eq!(ghidra.take_request(), Some(t3(0x500)));
    }
    let spawns = kuna.spawns();
    assert_eq!(spawns.len(), 1, "one w-kuna for every T2 request");

    // The session ends: the supervisor closes the worker's stdin, and the
    // worker leaves its serve loop on its own.
    let (end, seen) = host.finish();
    assert_eq!(end, ServeEnd::HostClosed);
    assert!(kuna.dir.join("clean-exit").exists(), "clean shutdown");
    wait_gone(spawns[0]);
    assert_no_canary(&seen);
}

#[test]
fn resident_w_kuna_restarts_after_it_dies() {
    let tmp = TempDir::new("res-crash");
    let kuna = Mock::new(tmp.path(), "kuna", RESIDENT);
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Kuna, kuna.cmd());
    let sup = Supervisor::new(cfg);

    // #0 served, then the worker exits while idle. The next request starts
    // a fresh worker without an error.
    kuna.respond_nth(0, &decompiled(0x10, RenderEngine::Kuna));
    kuna.mark("exit.0");
    assert_eq!(sup.handle(&t2(0x10)), decompiled(0x10, RenderEngine::Kuna));
    kuna.respond_nth(1, &decompiled(0x20, RenderEngine::Kuna));
    assert_eq!(sup.handle(&t2(0x20)), decompiled(0x20, RenderEngine::Kuna));
    assert_eq!(kuna.spawns().len(), 2);

    // #2 crashes the reused worker before any answer: retried once on a
    // fresh worker as #3, which answers.
    kuna.mark("crash.2");
    kuna.respond_nth(3, &decompiled(0x30, RenderEngine::Kuna));
    assert_eq!(sup.handle(&t2(0x30)), decompiled(0x30, RenderEngine::Kuna));
    assert_eq!(kuna.nth_request(2), Some(t2(0x30)));
    assert_eq!(kuna.nth_request(3), Some(t2(0x30)));
    assert_eq!(kuna.spawns().len(), 3);

    // #4 and its retry #5 both crash: a typed error, and no third attempt.
    kuna.mark("crash.4");
    kuna.mark("crash.5");
    assert_eq!(sup.handle(&t2(0x40)), wf(detail::SIGNAL, 9));
    assert_eq!(kuna.spawns().len(), 4);
    assert_eq!(
        sup.resident_pid(WorkerKind::Kuna),
        None,
        "a failed worker is not kept"
    );

    // The next request starts a fresh worker, which then stays resident.
    kuna.respond_nth(6, &decompiled(0x50, RenderEngine::Kuna));
    kuna.respond_nth(7, &decompiled(0x60, RenderEngine::Kuna));
    assert_eq!(sup.handle(&t2(0x50)), decompiled(0x50, RenderEngine::Kuna));
    assert_eq!(sup.handle(&t2(0x60)), decompiled(0x60, RenderEngine::Kuna));
    let spawns = kuna.spawns();
    assert_eq!(spawns.len(), 5);
    assert_eq!(sup.resident_pid(WorkerKind::Kuna), spawns.last().copied());
    for pid in &spawns[..4] {
        wait_gone(*pid);
    }
    drop(sup);
    wait_gone(spawns[4]);
}

#[test]
fn resident_w_kuna_is_killed_and_replaced_after_a_timeout() {
    let tmp = TempDir::new("res-tmo");
    let kuna = Mock::new(tmp.path(), "kuna", RESIDENT);
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.timeout = Duration::from_millis(500);
    cfg.set_worker(WorkerKind::Kuna, kuna.cmd());
    let sup = Supervisor::new(cfg);

    kuna.respond_nth(0, &decompiled(1, RenderEngine::Kuna));
    assert_eq!(sup.handle(&t2(1)), decompiled(1, RenderEngine::Kuna));
    kuna.mark("hang.1");
    let t = Instant::now();
    assert_eq!(sup.handle(&t2(2)), err(ErrorCode::Timeout, 500));
    assert!(t.elapsed() < Duration::from_secs(10));
    let first = kuna.spawns()[0];
    wait_gone(first);

    kuna.respond_nth(2, &decompiled(3, RenderEngine::Kuna));
    assert_eq!(sup.handle(&t2(3)), decompiled(3, RenderEngine::Kuna));
    assert_eq!(kuna.spawns().len(), 2);
}

#[test]
fn resident_w_kuna_is_replaced_after_a_bad_response() {
    let tmp = TempDir::new("res-bad");
    let kuna = Mock::new(tmp.path(), "kuna", RESIDENT);
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Kuna, kuna.cmd());
    let sup = Supervisor::new(cfg);

    // A response for another entry point: refused, and the worker whose
    // stream answered the wrong request is not reused.
    kuna.respond_nth(0, &decompiled(0x99, RenderEngine::Kuna));
    assert_eq!(sup.handle(&t2(1)), wf(detail::MISMATCH, mismatch::ENTRY_VA));
    // A frame that does not decode.
    std::fs::write(kuna.dir.join("resp.1.bin"), [1, 0, 0, 0, 0xee]).unwrap();
    assert_eq!(sup.handle(&t2(2)), wf(detail::MALFORMED, 0x3ee));
    // An oversized length prefix.
    std::fs::write(
        kuna.dir.join("resp.2.bin"),
        ((MAX_FRAME_LEN + 1) as u32).to_le_bytes(),
    )
    .unwrap();
    assert_eq!(
        sup.handle(&t2(3)),
        wf(detail::OUTPUT_TOO_LARGE, MAX_FRAME_LEN as u64)
    );
    // The worker's own typed error is an answer: the worker stays.
    kuna.respond_nth(3, &err(ErrorCode::NotFound, 0));
    assert_eq!(sup.handle(&t2(4)), err(ErrorCode::NotFound, 0));
    kuna.respond_nth(4, &decompiled(5, RenderEngine::Kuna));
    assert_eq!(sup.handle(&t2(5)), decompiled(5, RenderEngine::Kuna));
    assert_eq!(kuna.spawns().len(), 4);
}

#[test]
fn resident_w_kuna_is_killed_when_it_ignores_shutdown() {
    let tmp = TempDir::new("res-linger");
    let kuna = Mock::new(tmp.path(), "kuna", RESIDENT);
    kuna.mark("linger");
    kuna.respond_nth(0, &decompiled(1, RenderEngine::Kuna));
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Kuna, kuna.cmd());
    let sup = Supervisor::new(cfg);
    assert_eq!(sup.handle(&t2(1)), decompiled(1, RenderEngine::Kuna));
    let pid = sup.resident_pid(WorkerKind::Kuna).unwrap();
    let t = Instant::now();
    drop(sup);
    assert!(t.elapsed() < Duration::from_secs(10));
    assert!(kuna.dir.join("clean-exit").exists());
    wait_gone(pid);
}

#[test]
fn a_missing_resident_worker_is_a_spawn_error_every_time() {
    let tmp = TempDir::new("res-miss");
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Kuna, WorkerCmd::new("/nonexistent/w-kuna"));
    let sup = Supervisor::new(cfg);
    for _ in 0..2 {
        assert_eq!(sup.handle(&t2(1)), wf(detail::SPAWN, libc::ENOENT as u64));
        assert_eq!(sup.resident_pid(WorkerKind::Kuna), None);
    }
}

// ---------------------------------------------------------------- resident w-native

#[test]
fn resident_w_native_is_shut_down_after_analyze_t0t1() {
    let tmp = TempDir::new("res-native");
    let native = Mock::new(tmp.path(), "native", RESIDENT);
    let kuna = Mock::new(tmp.path(), "kuna", RESIDENT);
    let reqs = [slice_scan(), mech(), analyze(), mech(), mech(), analyze()];
    let resps = [
        slice_table(),
        mech_result(),
        t0t1(),
        mech_result(),
        mech_result(),
        t0t1(),
    ];
    for (n, r) in resps.iter().enumerate() {
        native.respond_nth(n as u32, r);
    }
    kuna.respond_nth(0, &decompiled(0x10, RenderEngine::Kuna));
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Native, native.cmd());
    cfg.set_worker(WorkerKind::Kuna, kuna.cmd());
    let sup = Supervisor::new(cfg);

    for (n, (req, resp)) in reqs.iter().zip(&resps).enumerate() {
        assert_eq!(&sup.handle(req), resp);
        assert_eq!(native.nth_request(n as u32).as_ref(), Some(req));
        let pid = *native.spawns().last().unwrap();
        if matches!(req, WorkerRequest::AnalyzeT0T1 { .. }) {
            // Shut down cleanly (stdin closed, exited on its own, reaped)
            // before the reply was returned.
            assert_eq!(sup.resident_pid(WorkerKind::Native), None);
            assert!(native.dir.join("clean-exit").exists(), "clean shutdown");
            std::fs::remove_file(native.dir.join("clean-exit")).unwrap();
            assert!(is_gone(pid), "w-native {pid} outlived AnalyzeT0T1");
            if n == 2 {
                // T2 runs with w-native gone.
                assert_eq!(sup.handle(&t2(0x10)), decompiled(0x10, RenderEngine::Kuna));
                assert!(sup.resident_pid(WorkerKind::Kuna).is_some());
            }
        } else {
            // Scans and checks keep the worker for the next request.
            assert_eq!(sup.resident_pid(WorkerKind::Native), Some(pid));
        }
    }
    // scan + mech + analyze | mech + mech + analyze: two processes.
    assert_eq!(native.spawns().len(), 2);
    assert_eq!(kuna.spawns().len(), 1);
}

/// A resident mock that also records its argument list in `argv`.
fn argv_resident() -> String {
    format!("printf '%s\\n' \"$*\" >> \"$1/argv\"\n{RESIDENT}")
}

impl Mock {
    /// The argument list of each start, in order.
    fn argvs(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("argv"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// The command with `--sample <path>` after the mock's own directory.
    fn cmd_with_sample(&self, sample: &str) -> WorkerCmd {
        let mut c = self.cmd();
        c.args.push("--sample".into());
        c.args.push(sample.into());
        c
    }
}

fn analyze_slice(slice: SliceSha256) -> WorkerRequest {
    WorkerRequest::AnalyzeT0T1 {
        slice_sha256: slice,
        slice_id: SliceId::Thin,
        slice_offset: 0,
        slice_len: 4096,
    }
}

fn t2_slice(slice: SliceSha256, entry_va: u64) -> WorkerRequest {
    WorkerRequest::DecompileT2 {
        slice_sha256: slice,
        entry_va,
    }
}

fn t0t1_with_fns(vas: &[u64]) -> WorkerResponse {
    let WorkerResponse::T0T1Result(mut facts) = t0t1() else {
        unreachable!()
    };
    facts.fns = vas
        .iter()
        .map(|&entry_va| lyse_proto::wire::FnRecord {
            entry_va,
            size: 4,
            is_lib: false,
            lib_safe_token: None,
            fn_content_hash: fn_hash(),
            block_count: 1,
            sym: None,
            sym_safe_token: None,
            flags: lyse_proto::wire::FN_FLAG_LOOP,
        })
        .collect();
    facts.asm_streams = vas
        .iter()
        .map(|&entry_va| lyse_proto::wire::FnTokenStream {
            entry_va,
            tokens: vec![Token::Keyword(Keyword::If); 64],
        })
        .collect();
    WorkerResponse::T0T1Result(facts)
}

#[test]
fn analyze_t0t1_saves_compact_handle_facts_per_slice() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new("facts-file");
    let native = Mock::new(tmp.path(), "native", RESIDENT);
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Native, native.cmd());
    let sup = Supervisor::new(cfg);

    let full = t0t1_with_fns(&[0x1000, 0x2000]);
    native.respond_nth(0, &full);
    assert_eq!(sup.handle(&analyze()), full);
    let WorkerResponse::T0T1Result(facts) = &full else {
        unreachable!()
    };

    let path = facts_path(tmp.path(), sha());
    assert_eq!(
        path.file_name().unwrap().to_str().unwrap(),
        format!("t0t1-{}.facts", sha())
    );
    let bytes = std::fs::read(&path).unwrap();
    let saved = HandleFacts::decode_frame(&bytes, MAX_FRAME_LEN).unwrap();
    assert_eq!(saved, HandleFacts::from_t0t1(sha(), facts));
    assert_eq!(saved.fn_vas, [0x1000, 0x2000]);
    // The token streams stay out of the file.
    assert!(bytes.len() < full.encode_frame().unwrap().len());
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // No temp file is left behind, and the old fixed path is not written.
    let names: Vec<String> = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("t0t1"))
        .collect();
    assert_eq!(names, [format!("t0t1-{}.facts", sha())]);

    // A typed error saves nothing.
    let other = SliceSha256::digest(b"other");
    native.respond_nth(1, &err(ErrorCode::Unsupported, 0));
    assert_eq!(
        sup.handle(&analyze_slice(other)),
        err(ErrorCode::Unsupported, 0)
    );
    assert!(!facts_path(tmp.path(), other).exists());

    // Re-analysis replaces the file in place.
    let again = t0t1_with_fns(&[0x3000]);
    native.respond_nth(2, &again);
    assert_eq!(sup.handle(&analyze()), again);
    let saved = HandleFacts::decode_frame(&std::fs::read(&path).unwrap(), MAX_FRAME_LEN).unwrap();
    assert_eq!(saved.fn_vas, [0x3000]);

    drop(sup);
    assert!(!path.exists(), "the supervisor removes its facts files");
}

#[test]
fn resident_w_kuna_restarts_when_the_facts_slice_changes() {
    let tmp = TempDir::new("facts-kuna");
    let native = Mock::new(tmp.path(), "native", RESIDENT);
    let kuna = Mock::new(tmp.path(), "kuna", &argv_resident());
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Native, native.cmd());
    cfg.set_worker(WorkerKind::Kuna, kuna.cmd_with_sample("/dev/vdb"));
    let sup = Supervisor::new(cfg);
    let a = sha();
    let b = SliceSha256::digest(b"slice b");
    let path_a = facts_path(tmp.path(), a);
    let path_b = facts_path(tmp.path(), b);
    let mut n = 0;
    let mut t2_ok = |req: WorkerRequest| {
        let WorkerRequest::DecompileT2 { entry_va, .. } = req else {
            unreachable!()
        };
        kuna.respond_nth(n, &decompiled(entry_va, RenderEngine::Kuna));
        n += 1;
        assert_eq!(sup.handle(&req), decompiled(entry_va, RenderEngine::Kuna));
    };

    // Before any analysis: no facts.
    t2_ok(t2_slice(a, 1));
    assert_eq!(sup.kuna_facts_slice(), None);

    // Facts for `a` appear: the next T2 on `a` restarts w-kuna with them.
    native.respond_nth(0, &t0t1_with_fns(&[0x10]));
    sup.handle(&analyze_slice(a));
    t2_ok(t2_slice(a, 2));
    assert_eq!(sup.kuna_facts_slice(), Some(a));
    t2_ok(t2_slice(a, 3));
    assert_eq!(kuna.spawns().len(), 2, "same facts: the worker is reused");

    // Facts for `b`: a T2 on `b` switches; `a`'s file stays for later requests.
    native.respond_nth(1, &t0t1_with_fns(&[0x20]));
    sup.handle(&analyze_slice(b));
    t2_ok(t2_slice(b, 4));
    assert_eq!(sup.kuna_facts_slice(), Some(b));
    t2_ok(t2_slice(a, 5));
    assert_eq!(sup.kuna_facts_slice(), Some(a));
    assert_eq!(kuna.spawns().len(), 4);

    let dir = kuna.dir.to_str().unwrap().to_owned();
    let fa = path_a.to_str().unwrap();
    let fb = path_b.to_str().unwrap();
    assert_eq!(
        kuna.argvs(),
        [
            format!("{dir} --sample /dev/vdb"),
            format!("{dir} --sample /dev/vdb --facts {fa}"),
            format!("{dir} --sample /dev/vdb --facts {fb}"),
            format!("{dir} --sample /dev/vdb --facts {fa}"),
        ]
    );
    // Each replaced w-kuna was shut down.
    let spawns = kuna.spawns();
    for &pid in &spawns[..3] {
        wait_gone(pid);
    }
    assert_eq!(sup.resident_pid(WorkerKind::Kuna), Some(spawns[3]));

    drop(sup);
    assert!(!path_a.exists() && !path_b.exists());
    wait_gone(spawns[3]);
}

#[test]
fn resident_w_native_failure_does_not_touch_resident_w_kuna() {
    let tmp = TempDir::new("res-native-crash");
    let native = Mock::new(tmp.path(), "native", RESIDENT);
    let kuna = Mock::new(tmp.path(), "kuna", RESIDENT);
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Native, native.cmd());
    cfg.set_worker(WorkerKind::Kuna, kuna.cmd());
    let sup = Supervisor::new(cfg);

    kuna.respond_nth(0, &decompiled(1, RenderEngine::Kuna));
    assert_eq!(sup.handle(&t2(1)), decompiled(1, RenderEngine::Kuna));
    let kuna_pid = sup.resident_pid(WorkerKind::Kuna).unwrap();

    // The reused w-native crashes on the request, and the fresh one started
    // for its single retry crashes too: a typed error, and w-kuna stays up.
    native.respond_nth(0, &slice_table());
    assert_eq!(sup.handle(&slice_scan()), slice_table());
    native.mark("crash.1");
    native.mark("crash.2");
    assert_eq!(sup.handle(&analyze()), wf(detail::SIGNAL, 9));
    assert_eq!(sup.resident_pid(WorkerKind::Native), None);
    assert_eq!(sup.resident_pid(WorkerKind::Kuna), Some(kuna_pid));

    // A mismatching response replaces w-native only.
    native.respond_nth(3, &mech_result());
    assert_eq!(sup.handle(&analyze()), wf(detail::MISMATCH, mismatch::KIND));
    native.respond_nth(4, &t0t1());
    assert_eq!(sup.handle(&analyze()), t0t1());
    assert_eq!(native.spawns().len(), 4);
    kuna.respond_nth(1, &decompiled(2, RenderEngine::Kuna));
    assert_eq!(sup.handle(&t2(2)), decompiled(2, RenderEngine::Kuna));
    assert_eq!(kuna.spawns(), vec![kuna_pid]);
}

// ---------------------------------------------------------------- T2 batches

fn t2_batch(vas: &[u64]) -> WorkerRequest {
    WorkerRequest::DecompileT2Batch {
        slice_sha256: sha(),
        entry_vas: vas.to_vec(),
    }
}

fn batch_result(engine: RenderEngine, vas: &[u64]) -> WorkerResponse {
    WorkerResponse::DecompileBatchResult {
        engine,
        results: vas
            .iter()
            .map(|&entry_va| lyse_proto::wire::DecompileBatchEntry {
                entry_va,
                tokens: vec![Token::Keyword(Keyword::Return)],
                diags: Vec::new(),
            })
            .collect(),
    }
}

#[test]
fn t2_batches_go_to_the_resident_w_kuna() {
    let tmp = TempDir::new("batch");
    let kuna = Mock::new(tmp.path(), "kuna", RESIDENT);
    kuna.respond_nth(0, &decompiled(0x10, RenderEngine::Kuna));
    kuna.respond_nth(1, &batch_result(RenderEngine::Kuna, &[0x20, 0x30]));
    kuna.respond_nth(2, &batch_result(RenderEngine::Kuna, &[0x40]));
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Kuna, kuna.cmd());
    let mut host = Host::start(cfg);
    assert_eq!(host.call(&t2(0x10)), decompiled(0x10, RenderEngine::Kuna));
    assert_eq!(
        host.call(&t2_batch(&[0x20, 0x30])),
        batch_result(RenderEngine::Kuna, &[0x20, 0x30])
    );
    assert_eq!(
        host.call(&t2_batch(&[0x40])),
        batch_result(RenderEngine::Kuna, &[0x40])
    );
    assert_eq!(kuna.nth_request(1), Some(t2_batch(&[0x20, 0x30])));
    assert_eq!(kuna.spawns().len(), 1);
    let (end, seen) = host.finish();
    assert_eq!(end, ServeEnd::HostClosed);
    assert_no_canary(&seen);
}

#[test]
fn t2_batch_results_must_answer_every_requested_va_in_order() {
    let req = t2_batch(&[1, 2, 3]);
    let k = |vas: &[u64]| batch_result(RenderEngine::Kuna, vas);
    assert_eq!(check_response(&req, &k(&[1, 2, 3])), Ok(()));
    assert_eq!(
        check_response(&req, &k(&[1, 3, 2])),
        Err(mismatch::ENTRY_VA)
    );
    assert_eq!(check_response(&req, &k(&[1, 2])), Err(mismatch::ENTRY_VA));
    assert_eq!(
        check_response(&req, &k(&[1, 2, 3, 4])),
        Err(mismatch::ENTRY_VA)
    );
    assert_eq!(
        check_response(&req, &k(&[1, 2, 9])),
        Err(mismatch::ENTRY_VA)
    );
    assert_eq!(
        check_response(&req, &batch_result(RenderEngine::Ghidra, &[1, 2, 3])),
        Err(mismatch::ENGINE)
    );
    assert_eq!(
        check_response(&req, &decompiled(1, RenderEngine::Kuna)),
        Err(mismatch::KIND)
    );
    assert_eq!(check_response(&t2(1), &k(&[1])), Err(mismatch::KIND));
    let typed = err(ErrorCode::Timeout, 1);
    assert_eq!(check_response(&req, &typed), Ok(()));
    // Zone 2B refuses batches like every analysis request.
    let tmp = TempDir::new("batch-2b");
    let cfg = config(Zone::Verifier, tmp.path());
    assert_eq!(
        Supervisor::new(cfg).handle(&req),
        err(ErrorCode::Unauthorized, 10)
    );
}

// ---------------------------------------------------------------- w-sleigh

fn solve_req() -> WorkerRequest {
    WorkerRequest::SolveTransform(SolveTransformRequest {
        slice_sha256: sha(),
        entry_va: 0x401000,
        mode: SolveMode::Invert,
        inputs: vec![SolveInputSpec::SymBuf { arg_idx: 0, len: 4 }],
        goal: SolveGoal::Auto,
        max_steps: 1000,
        timeout_ms: 1000,
    })
}

fn solved(bytes: &[u8]) -> WorkerResponse {
    WorkerResponse::SolveTransform(Box::new(SolveTransformResult {
        status: SolveStatus::Sat,
        unknown_reason: SolveUnknownReason::None,
        stages: Vec::new(),
        solutions: vec![SolvedArg {
            arg_idx: 0,
            bytes: bytes.to_vec(),
        }],
        verified_forward: true,
        insns_lifted: 3,
        stages_inverted: 0,
        elapsed_ms: 1,
    }))
}

fn eval_req() -> WorkerRequest {
    WorkerRequest::EvalFn(EvalFnRequest {
        slice_sha256: sha(),
        entry_va: 0x402000,
        mode: EvalMode::Call,
        args: vec![EvalArg::Buf(vec![0; 4])],
        taps: Vec::new(),
        captures: Vec::new(),
        max_insns: 1000,
    })
}

fn evaluated(out: &[u8]) -> WorkerResponse {
    WorkerResponse::EvalFn(Box::new(EvalFnResult {
        status: EvalStatus::Ok,
        detail_va: 0,
        ret: 1,
        insns: 10,
        out_bufs: vec![(0, out.to_vec())],
        mem_diffs: Vec::new(),
        tap_hits: Vec::new(),
        probe: None,
    }))
}

#[test]
fn zone_2a_serves_solver_requests_on_one_resident_w_sleigh() {
    let tmp = TempDir::new("sleigh-res");
    let sleigh = Mock::new(tmp.path(), "sleigh", RESIDENT);
    let kuna = Mock::new(tmp.path(), "kuna", RESIDENT);
    sleigh.respond_nth(0, &solved(b"KEY!"));
    sleigh.respond_nth(1, &evaluated(b"OUT!"));
    sleigh.respond_nth(2, &solved(b"AGN!"));
    kuna.respond_nth(0, &decompiled(7, RenderEngine::Kuna));
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Sleigh, sleigh.cmd());
    cfg.set_worker(WorkerKind::Kuna, kuna.cmd());
    let mut host = Host::start(cfg);

    assert!(sleigh.spawns().is_empty(), "started on the first request");
    assert_eq!(host.call(&solve_req()), solved(b"KEY!"));
    assert_eq!(host.call(&eval_req()), evaluated(b"OUT!"));
    // Another resident kind in between does not disturb it.
    assert_eq!(host.call(&t2(7)), decompiled(7, RenderEngine::Kuna));
    assert_eq!(host.call(&solve_req()), solved(b"AGN!"));
    assert_eq!(sleigh.nth_request(0), Some(solve_req()));
    assert_eq!(sleigh.nth_request(1), Some(eval_req()));
    assert_eq!(sleigh.nth_request(2), Some(solve_req()));
    assert_eq!(kuna.nth_request(0), Some(t2(7)));
    let spawns = sleigh.spawns();
    assert_eq!(spawns.len(), 1, "one w-sleigh for every solver request");

    let (end, seen) = host.finish();
    assert_eq!(end, ServeEnd::HostClosed);
    assert!(sleigh.dir.join("clean-exit").exists(), "clean shutdown");
    wait_gone(spawns[0]);
    assert_no_canary(&seen);
}

#[test]
fn w_sleigh_is_optional_and_unsupported_when_absent() {
    let tmp = TempDir::new("sleigh-miss");
    let m = Mock::new(tmp.path(), "w", MARK_ECHO);
    m.respond(&solved(b"KEY!"));
    // A complete Zone 2A image without w-sleigh: no other worker stands in.
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Native, m.cmd());
    cfg.set_worker(WorkerKind::Kuna, m.cmd());
    cfg.set_worker(WorkerKind::Ghidra, m.cmd());
    cfg.set_worker(WorkerKind::Dex, m.cmd());
    cfg.set_worker(WorkerKind::Apple, m.cmd());
    let sup = Supervisor::new(cfg);
    assert_eq!(sup.handle(&solve_req()), err(ErrorCode::Unsupported, 11));
    assert_eq!(sup.handle(&eval_req()), err(ErrorCode::Unsupported, 12));
    assert!(!m.dir.join("ran").exists(), "no worker was started");

    // Configured but not installed (or not executable): `Unsupported`, never a
    // spawn failure, and nothing is started.
    let not_exec = tmp.path().join("w-sleigh-noexec");
    std::fs::write(&not_exec, b"#!/bin/sh\n").unwrap();
    for program in [PathBuf::from("/nonexistent/w-sleigh"), not_exec] {
        let mut cfg = config(Zone::Analysis, tmp.path());
        cfg.set_worker(WorkerKind::Sleigh, WorkerCmd::new(program));
        let sup = Supervisor::new(cfg);
        assert_eq!(sup.handle(&solve_req()), err(ErrorCode::Unsupported, 11));
        assert_eq!(sup.handle(&eval_req()), err(ErrorCode::Unsupported, 12));
        assert_eq!(sup.resident_pid(WorkerKind::Sleigh), None);
    }
}

#[test]
fn zone_2b_never_runs_w_sleigh() {
    let tmp = TempDir::new("sleigh-2b");
    let sleigh = Mock::new(tmp.path(), "sleigh", MARK_ECHO);
    sleigh.respond(&solved(b"KEY!"));
    for (req, tag) in [(solve_req(), 11), (eval_req(), 12)] {
        let mut cfg = config(Zone::Verifier, tmp.path());
        // Even a configured w-sleigh is never reached from Zone 2B (INV-2B-1).
        cfg.set_worker(WorkerKind::Sleigh, sleigh.cmd());
        let mut host = Host::start(cfg);
        assert_eq!(host.call(&req), err(ErrorCode::Unauthorized, tag));
        assert_eq!(host.finish().0, ServeEnd::SingleShotDone);
        assert!(!sleigh.dir.join("ran").exists());
    }
    assert_eq!(WorkerKind::Sleigh.zone(), Zone::Analysis);
}

#[test]
fn w_sleigh_results_must_answer_the_request() {
    // A solution of the wrong length, or for an argument that is not symbolic.
    assert_eq!(
        check_response(&solve_req(), &solved(b"TOO LONG")),
        Err(mismatch::SLEIGH_ANSWER)
    );
    assert_eq!(check_response(&solve_req(), &solved(b"KEY!")), Ok(()));
    // An output buffer for an argument that is not a buffer.
    let WorkerResponse::EvalFn(mut r) = evaluated(b"OUT!") else {
        unreachable!()
    };
    r.out_bufs[0].0 = 1;
    assert_eq!(
        check_response(&eval_req(), &WorkerResponse::EvalFn(r)),
        Err(mismatch::SLEIGH_ANSWER)
    );
    // Crossed kinds, and typed errors always pass.
    assert_eq!(
        check_response(&solve_req(), &evaluated(b"OUT!")),
        Err(mismatch::KIND)
    );
    assert_eq!(
        check_response(&eval_req(), &solved(b"KEY!")),
        Err(mismatch::KIND)
    );
    assert_eq!(
        check_response(&eval_req(), &err(ErrorCode::Timeout, 1)),
        Ok(())
    );

    // A resident w-sleigh whose answer does not match is replaced.
    let tmp = TempDir::new("sleigh-bad");
    let sleigh = Mock::new(tmp.path(), "sleigh", RESIDENT);
    sleigh.respond_nth(0, &solved(b"TOO LONG"));
    sleigh.respond_nth(1, &solved(b"KEY!"));
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Sleigh, sleigh.cmd());
    let sup = Supervisor::new(cfg);
    assert_eq!(
        sup.handle(&solve_req()),
        wf(detail::MISMATCH, mismatch::SLEIGH_ANSWER)
    );
    assert_eq!(sup.resident_pid(WorkerKind::Sleigh), None);
    assert_eq!(sup.handle(&solve_req()), solved(b"KEY!"));
    assert_eq!(sleigh.spawns().len(), 2);
}
