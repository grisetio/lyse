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
    ErrorCode, MAX_FRAME_LEN, MechCheckResult, SliceRecord, T0T1Facts, TypedError, TypedVerdict,
    WireCodec, WorkerRequest, WorkerResponse, write_frame,
};

use super::*;
use crate::config::{Config, JailConfig, Launch, WorkerCmd, WorkerKind, Zone};
use crate::testutil::TempDir;
use crate::worker::detail;

/// Unique marker every mock worker writes to stderr (INV-RED-5).
const CANARY: &str = "LYSE_CANARY_b4c7e19a3f";

const ECHO: &str = r#"cat > "$1/req.bin"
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
        asm_streams: vec![],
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
        std::fs::write(dir.join("w.sh"), body).unwrap();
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
    let garbage = Mock::new(
        tmp.path(),
        "garbage",
        r#"cat >/dev/null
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
    cfg.set_worker(WorkerKind::Native, crash.cmd());
    cfg.set_worker(WorkerKind::Ghidra, garbage.cmd());
    let mut host = Host::start(cfg.clone());
    assert_eq!(host.call(&t2(1)), decompiled(1, RenderEngine::Kuna));
    assert_eq!(host.call(&slice_scan()), wf(detail::EXIT, 1));
    let WorkerResponse::Error(e) = host.call(&t3(1)) else {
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

/// Run one request against a single `w-native`/`w-kuna` mock.
fn one_shot(body: &str, resp: Option<&WorkerResponse>, req: &WorkerRequest) -> WorkerResponse {
    let tmp = TempDir::new("one");
    let m = Mock::new(tmp.path(), "w", body);
    if let Some(r) = resp {
        m.respond(r);
    }
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Native, m.cmd());
    cfg.set_worker(WorkerKind::Kuna, m.cmd());
    cfg.set_worker(WorkerKind::Ghidra, m.cmd());
    Supervisor::new(cfg).handle(req)
}

#[test]
fn worker_failures_are_typed() {
    let mt = Some(&slice_table());
    assert_eq!(
        one_shot("cat >/dev/null; exit 3", mt, &slice_scan()),
        wf(detail::EXIT, 3)
    );
    assert_eq!(
        one_shot("cat >/dev/null; kill -9 $$", mt, &slice_scan()),
        wf(detail::SIGNAL, 9)
    );
    // Empty output, exit 0.
    assert_eq!(
        one_shot("cat >/dev/null", mt, &slice_scan()),
        wf(detail::MALFORMED, 1)
    );
    // One valid frame followed by a stray byte.
    assert_eq!(
        one_shot(
            r#"cat >/dev/null; cat "$1/resp.bin"; printf x"#,
            mt,
            &slice_scan()
        ),
        wf(detail::MALFORMED, 2)
    );
    // An unknown response tag.
    let tmp = TempDir::new("tag");
    let m = Mock::new(tmp.path(), "w", ECHO);
    m.respond_raw(&[1, 0, 0, 0, 0xee]);
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.set_worker(WorkerKind::Native, m.cmd());
    assert_eq!(
        Supervisor::new(cfg).handle(&slice_scan()),
        wf(detail::MALFORMED, 0x3ee)
    );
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
            r#"cat >/dev/null; cat "$1/resp.bin"; exit 1"#,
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

#[test]
fn oversized_worker_output_is_cut_off() {
    let tmp = TempDir::new("big");
    let m = Mock::new(tmp.path(), "w", "cat >/dev/null; head -c 2000000 /dev/zero");
    let mut cfg = config(Zone::Analysis, tmp.path());
    cfg.max_response_bytes = 64;
    cfg.set_worker(WorkerKind::Native, m.cmd());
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
        r#"cat >/dev/null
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
        r#"cat >/dev/null; env > "$1/env"; cat "$1/resp.bin""#,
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
cat > "$d/req.bin"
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
