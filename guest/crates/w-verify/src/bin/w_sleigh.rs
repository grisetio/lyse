#![forbid(unsafe_code)]

//! `w-sleigh` binary: the resident Zone 2A SLEIGH worker. It serves `SolveTransform` (pure-static
//! p-code lifting and inversion) and `EvalFn` (snapshot-reset concrete micro-emulation) over
//! stdin/stdout via `lyse_proto::wire`, with the same framing as `w-native`.
//!
//! The sample is read and hashed once at start (Zone 2A serves one immutable sample per VM,
//! INV-2A-1). Parsed slices and their emulator sessions are cached by `SliceSha256` for the life
//! of the process; a universal Mach-O is indexed by the hash of every architecture slice. A
//! request the worker cannot answer gets a closed `WorkerResponse::Error` and the loop goes on;
//! clean EOF on stdin ends the process with status 0.
//!
//! On Linux, `--lockdown` installs `lyse_jail::lock_down_no_exec()` (INV-2A-5 `strict-rust`)
//! after the sample is read and before any wire frame is parsed. `icicle-vm` runs in
//! interpreter mode, so it never needs executable memory.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::process::ExitCode;

use lyse_proto::id::{SliceId, SliceSha256};
use lyse_proto::wire::{
    ErrorCode, EvalFnRequest, MAX_FRAME_LEN, SolveTransformRequest, TypedError, WireCodec,
    WorkerRequest, WorkerResponse,
};
use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
use w_verify::binary::{ParsedTarget, extract_slice, parse_target_slice};
use w_verify::z2a_emu::{ImportSlot, Z2aEmuSession, elf_import_slots, unsupported_eval_result};

/// Maximum incoming `WorkerRequest` payload accepted by `w-sleigh` (1 MiB).
const MAX_REQUEST_LEN: usize = 1024 * 1024;

const USAGE: &str = "\
usage: w-sleigh --sample <path> [options]

Serves lyse_proto::wire WorkerRequest frames (SolveTransform, EvalFn) on stdin and
writes closed WorkerResponse frames to stdout until stdin closes.

options:
  --sample <path>      read-only sample (thin binary or universal Mach-O), required
  --sleigh-dir <path>  compiled SLEIGH processor specs (default: $LYSE_SLEIGH_DIR,
                       then $GHIDRA_SRC/Ghidra/Processors, then the packaged path)
  --lockdown           install lyse-jail strict-rust lockdown after reading the sample (Linux)
  --help, --version
";

#[derive(Debug)]
struct Opts {
    sample: PathBuf,
    sleigh_dir: Option<PathBuf>,
    lockdown: bool,
}

#[derive(Debug)]
enum Cmd {
    Run(Opts),
    Help,
    Version,
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Cmd, &'static str> {
    let mut sample = None;
    let mut sleigh_dir = None;
    let mut lockdown = false;
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.to_str().unwrap_or("") {
            "--help" | "-h" => return Ok(Cmd::Help),
            "--version" | "-V" => return Ok(Cmd::Version),
            "--lockdown" => lockdown = true,
            "--sample" => {
                if sample.is_some() {
                    return Err("--sample given twice");
                }
                sample = Some(PathBuf::from(it.next().ok_or("--sample requires a path")?));
            }
            "--sleigh-dir" => {
                if sleigh_dir.is_some() {
                    return Err("--sleigh-dir given twice");
                }
                sleigh_dir = Some(PathBuf::from(
                    it.next().ok_or("--sleigh-dir requires a path")?,
                ));
            }
            _ => return Err("unknown option"),
        }
    }
    Ok(Cmd::Run(Opts {
        sample: sample.ok_or("--sample is required")?,
        sleigh_dir,
        lockdown,
    }))
}

/// The emulator session of a slice, built on its first `EvalFn`.
enum SessionSlot {
    Unbuilt,
    Ready(Box<Z2aEmuSession>),
    /// The slice cannot be emulated; every `EvalFn` answers `Unsupported`.
    Failed,
}

struct CachedSlice {
    target: ParsedTarget,
    imports: Vec<ImportSlot>,
    session: SessionSlot,
}

/// The resident worker state: one immutable sample and its parsed-slice cache.
struct SleighWorker {
    sample: Vec<u8>,
    sleigh_dir: PathBuf,
    /// Every slice of the sample, by `SliceSha256`.
    slice_ids: HashMap<[u8; 32], SliceId>,
    cache: HashMap<[u8; 32], CachedSlice>,
}

/// The slices of a sample: the whole file, and each architecture of a universal Mach-O.
fn index_slices(sample: &[u8]) -> HashMap<[u8; 32], SliceId> {
    let mut ids = HashMap::new();
    ids.insert(*SliceSha256::digest(sample).as_bytes(), SliceId::Thin);
    let mut add = |data: Option<&[u8]>, cputype: u32, cpusubtype: u32| {
        if let Some(data) = data {
            ids.insert(
                *SliceSha256::digest(data).as_bytes(),
                SliceId::MachO {
                    cputype,
                    cpusubtype,
                },
            );
        }
    };
    if let Ok(fat) = MachOFatFile32::parse(sample) {
        for arch in fat.arches() {
            add(
                arch.data(sample).ok(),
                arch.cputype().0,
                arch.cpusubtype().0,
            );
        }
    } else if let Ok(fat) = MachOFatFile64::parse(sample) {
        for arch in fat.arches() {
            add(
                arch.data(sample).ok(),
                arch.cputype().0,
                arch.cpusubtype().0,
            );
        }
    }
    ids
}

fn error(code: ErrorCode) -> WorkerResponse {
    WorkerResponse::Error(TypedError::new(code, 0))
}

impl SleighWorker {
    fn new(sample: Vec<u8>, sleigh_dir: PathBuf) -> Self {
        Self {
            slice_ids: index_slices(&sample),
            sample,
            sleigh_dir,
            cache: HashMap::new(),
        }
    }

    /// Answer one request; a panic inside the engines drops every cached session and is
    /// answered `E_INTERNAL`, so the resident loop keeps serving.
    fn handle(&mut self, req: &WorkerRequest) -> WorkerResponse {
        match catch_unwind(AssertUnwindSafe(|| self.dispatch(req))) {
            Ok(resp) => resp,
            Err(_) => {
                self.cache.clear();
                error(ErrorCode::Internal)
            }
        }
    }

    fn dispatch(&mut self, req: &WorkerRequest) -> WorkerResponse {
        match req {
            WorkerRequest::SolveTransform(q) => self.solve_transform(q),
            WorkerRequest::EvalFn(q) => self.eval_fn(q),
            _ => error(ErrorCode::Unsupported),
        }
    }

    /// The cached slice with hash `sha`, parsed on first use.
    fn slice(&mut self, sha: SliceSha256) -> Result<&mut CachedSlice, ErrorCode> {
        let key = *sha.as_bytes();
        if !self.cache.contains_key(&key) {
            let id = *self.slice_ids.get(&key).ok_or(ErrorCode::NotFound)?;
            let target =
                parse_target_slice(&self.sample, id).map_err(|_| ErrorCode::Unsupported)?;
            let imports = extract_slice(&self.sample, id)
                .map(elf_import_slots)
                .unwrap_or_default();
            self.cache.insert(
                key,
                CachedSlice {
                    target,
                    imports,
                    session: SessionSlot::Unbuilt,
                },
            );
        }
        self.cache.get_mut(&key).ok_or(ErrorCode::Internal)
    }

    fn solve_transform(&mut self, req: &SolveTransformRequest) -> WorkerResponse {
        if req.validate().is_err() {
            return error(ErrorCode::InvalidRequest);
        }
        let sleigh_dir = self.sleigh_dir.clone();
        let slice = match self.slice(req.slice_sha256) {
            Ok(s) => s,
            Err(code) => return error(code),
        };
        let res = w_verify::solve::solve_transform(&slice.target, &sleigh_dir, req);
        if res.validate().is_ok() && res.answers(req) {
            WorkerResponse::SolveTransform(Box::new(res))
        } else {
            error(ErrorCode::Internal)
        }
    }

    fn eval_fn(&mut self, req: &EvalFnRequest) -> WorkerResponse {
        if req.validate().is_err() {
            return error(ErrorCode::InvalidRequest);
        }
        let sleigh_dir = self.sleigh_dir.clone();
        let slice = match self.slice(req.slice_sha256) {
            Ok(s) => s,
            Err(code) => return error(code),
        };
        if matches!(slice.session, SessionSlot::Unbuilt) {
            slice.session = match Z2aEmuSession::with_import_slots(
                &slice.target,
                &sleigh_dir,
                &slice.imports,
            ) {
                Ok(session) => SessionSlot::Ready(Box::new(session)),
                Err(_) => SessionSlot::Failed,
            };
        }
        let res = match &mut slice.session {
            SessionSlot::Ready(session) => session.eval_fn(req),
            SessionSlot::Failed | SessionSlot::Unbuilt => unsupported_eval_result(),
        };
        if res.validate().is_ok() && res.answers(req) {
            WorkerResponse::EvalFn(Box::new(res))
        } else {
            error(ErrorCode::Internal)
        }
    }
}

/// Encode a response frame safely; fall back to a closed `E_INTERNAL` frame if caps fail.
fn encode_response_safe(resp: &WorkerResponse) -> Vec<u8> {
    resp.encode_frame().unwrap_or_else(|_| {
        error(ErrorCode::Internal)
            .encode_frame()
            .unwrap_or_default()
    })
}

enum IncomingFrame {
    Request(Box<WorkerRequest>),
    Rejected(Vec<u8>),
    Fatal(Vec<u8>),
}

fn read_request_frame<R: Read>(r: &mut R) -> io::Result<Option<IncomingFrame>> {
    let mut len_buf = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        match r.read(&mut len_buf[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_REQUEST_LEN || len > MAX_FRAME_LEN {
        return Ok(Some(IncomingFrame::Fatal(encode_response_safe(
            &WorkerResponse::Error(TypedError::new(ErrorCode::SizeLimitExceeded, len as u64)),
        ))));
    }
    let mut frame = vec![0u8; 4 + len];
    frame[..4].copy_from_slice(&len_buf);
    r.read_exact(&mut frame[4..])?;

    Ok(Some(
        match WorkerRequest::decode_frame(&frame, MAX_REQUEST_LEN) {
            Ok(req) => IncomingFrame::Request(Box::new(req)),
            Err(_) => IncomingFrame::Rejected(encode_response_safe(&WorkerResponse::Error(
                TypedError::new(ErrorCode::InvalidRequest, 0),
            ))),
        },
    ))
}

/// Serve `WorkerRequest` frames from `input` until clean EOF, writing closed `WorkerResponse`
/// frames to `output`.
fn serve<R: Read, W: Write>(
    worker: &mut SleighWorker,
    mut input: R,
    mut output: W,
) -> io::Result<()> {
    while let Some(frame) = read_request_frame(&mut input)? {
        match frame {
            IncomingFrame::Request(req) => {
                let resp = worker.handle(&req);
                let bytes = encode_response_safe(&resp);
                output.write_all(&bytes)?;
                output.flush()?;
            }
            IncomingFrame::Rejected(bytes) => {
                output.write_all(&bytes)?;
                output.flush()?;
            }
            IncomingFrame::Fatal(bytes) => {
                output.write_all(&bytes)?;
                output.flush()?;
                break;
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_lockdown() -> Result<(), &'static str> {
    lyse_jail::lock_down_no_exec().map_err(|_| "E_INTERNAL: lockdown")?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn apply_lockdown() -> Result<(), &'static str> {
    Err("E_UNSUPPORTED: lockdown requires Linux")
}

/// Run the worker over `input` / `output` and return the process exit status.
fn run<R: Read, W: Write>(args: impl IntoIterator<Item = OsString>, input: R, output: W) -> u8 {
    let opts = match parse_args(args) {
        Ok(Cmd::Run(o)) => o,
        Ok(Cmd::Help) => {
            print!("{USAGE}");
            return 0;
        }
        Ok(Cmd::Version) => {
            println!("w-sleigh {}", env!("CARGO_PKG_VERSION"));
            return 0;
        }
        Err(msg) => {
            eprintln!("w-sleigh: {msg}\n{USAGE}");
            return 2;
        }
    };
    let sample = match std::fs::read(&opts.sample) {
        Ok(bytes) => bytes,
        Err(_) => {
            eprintln!("w-sleigh: E_NOT_FOUND: sample");
            return 1;
        }
    };
    let sleigh_dir = opts
        .sleigh_dir
        .unwrap_or_else(w_verify::default_sleigh_processors_dir);
    let mut worker = SleighWorker::new(sample, sleigh_dir);
    if opts.lockdown
        && let Err(code) = apply_lockdown()
    {
        eprintln!("w-sleigh: {code}");
        return 1;
    }
    match serve(&mut worker, input, output) {
        Ok(()) => 0,
        Err(_) => {
            eprintln!("w-sleigh: E_INTERNAL: wire stream failed");
            1
        }
    }
}

fn main() -> ExitCode {
    ExitCode::from(run(
        std::env::args_os().skip(1),
        io::stdin().lock(),
        io::stdout().lock(),
    ))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::path::Path;
    use std::process::Command;

    use lyse_proto::wire::{
        EvalArg, EvalFnResult, EvalMode, EvalStatus, EvalTap, SolveGoal, SolveInputSpec, SolveMode,
        read_frame,
    };
    use w_verify::compile::{resolve_clang_path, resolve_lld_path};

    use super::*;

    fn args(a: &[&str]) -> Vec<OsString> {
        a.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_cli_flags() {
        let Ok(Cmd::Run(o)) = parse_args(args(&[
            "--sleigh-dir",
            "/usr/share/sleigh",
            "--sample",
            "/dev/vdb",
            "--lockdown",
        ])) else {
            panic!("parse failed");
        };
        assert_eq!(o.sample, PathBuf::from("/dev/vdb"));
        assert_eq!(o.sleigh_dir, Some(PathBuf::from("/usr/share/sleigh")));
        assert!(o.lockdown);

        let Ok(Cmd::Run(o)) = parse_args(args(&["--sample", "/s"])) else {
            panic!("parse failed");
        };
        assert_eq!(o.sleigh_dir, None);
        assert!(!o.lockdown);

        assert!(parse_args(args(&[])).is_err());
        assert!(parse_args(args(&["--sample"])).is_err());
        assert!(parse_args(args(&["--sample", "/a", "--sample", "/b"])).is_err());
        assert!(parse_args(args(&["--bogus"])).is_err());
        assert!(matches!(parse_args(args(&["--help"])), Ok(Cmd::Help)));
        assert_eq!(run(args(&["--bogus"]), io::empty(), io::sink()), 2);
        assert_eq!(
            run(
                args(&["--sample", "/nonexistent/lyse-w-sleigh-sample"]),
                io::empty(),
                io::sink()
            ),
            1
        );
    }

    const XOR_SRC: &str = r"
typedef unsigned char u8; typedef unsigned long size_t;
static const u8 KS[16] = { 0x3a,0x91,0x5c,0xe7,0x08,0xb4,0x6f,0x21,0xd2,0x7e,0x13,0xa9,0x44,0xfb,0x86,0x0d };
void xor_ks(u8 *buf, size_t n) { for (size_t i = 0; i < n; i++) buf[i] ^= KS[i & 15]; }
";
    const KS: [u8; 16] = [
        0x3a, 0x91, 0x5c, 0xe7, 0x08, 0xb4, 0x6f, 0x21, 0xd2, 0x7e, 0x13, 0xa9, 0x44, 0xfb, 0x86,
        0x0d,
    ];

    /// A static x86-64 ELF holding `xor_ks`, and the function's VA.
    fn xor_fixture(dir: &Path) -> (Vec<u8>, u64) {
        let c = dir.join("xor.c");
        let o = dir.join("xor.o");
        let exe = dir.join("xor.elf");
        std::fs::write(&c, XOR_SRC).expect("write C");
        let ok = Command::new(resolve_clang_path(None))
            .env_remove("NIX_CFLAGS_COMPILE")
            .env_remove("NIX_LDFLAGS")
            .args([
                "--target=x86_64-unknown-linux-gnu",
                "-O2",
                "-ffreestanding",
                "-fno-pic",
                "-fno-stack-protector",
                "-fno-asynchronous-unwind-tables",
                "-fcf-protection=none",
                "-c",
            ])
            .arg(&c)
            .arg("-o")
            .arg(&o)
            .status()
            .expect("invoke clang")
            .success();
        assert!(ok, "clang failed");
        let ok = Command::new(resolve_lld_path(None))
            .args(["-static", "-e", "xor_ks", "--image-base=0x400000", "-o"])
            .arg(&exe)
            .arg(&o)
            .status()
            .expect("invoke ld.lld")
            .success();
        assert!(ok, "ld.lld failed");
        let bytes = std::fs::read(&exe).expect("read ELF");
        let target = parse_target_slice(&bytes, SliceId::Thin).expect("parse");
        let va = target.symbols["xor_ks"];
        (bytes, va)
    }

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lyse-w-sleigh-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    /// A universal Mach-O header wrapping `slice` as its only (x86-64) architecture.
    fn fat_wrap(slice: &[u8]) -> Vec<u8> {
        let mut fat = Vec::new();
        for word in [
            0xcafe_babe_u32,
            1,
            0x0100_0007,
            3,
            0x1000,
            slice.len() as u32,
            12,
        ] {
            fat.extend_from_slice(&word.to_be_bytes());
        }
        fat.resize(0x1000, 0);
        fat.extend_from_slice(slice);
        fat
    }

    fn eval_req(sha: SliceSha256, entry_va: u64, mode: EvalMode, a: Vec<EvalArg>) -> EvalFnRequest {
        EvalFnRequest {
            slice_sha256: sha,
            entry_va,
            mode,
            args: a,
            taps: Vec::new(),
            captures: Vec::new(),
            max_insns: 1_000_000,
        }
    }

    fn frames(reqs: &[WorkerRequest]) -> Vec<u8> {
        reqs.iter()
            .flat_map(|r| r.encode_frame().expect("encode request"))
            .collect()
    }

    fn responses(out: &[u8]) -> Vec<WorkerResponse> {
        let mut cur = Cursor::new(out);
        let mut resps = Vec::new();
        while (cur.position() as usize) < out.len() {
            resps.push(read_frame(&mut cur, MAX_FRAME_LEN).expect("decode response"));
        }
        resps
    }

    fn eval_result<'a>(resp: &'a WorkerResponse, req: &WorkerRequest) -> &'a EvalFnResult {
        let (WorkerResponse::EvalFn(res), WorkerRequest::EvalFn(q)) = (resp, req) else {
            panic!("expected an EvalFn reply, got {resp:?}");
        };
        assert!(res.validate().is_ok());
        assert!(res.answers(q));
        res
    }

    #[test]
    fn resident_loop_answers_many_requests_then_exits_zero_on_eof() {
        let dir = scratch_dir("loop");
        let (elf, xor_va) = xor_fixture(&dir);
        let fat = fat_wrap(&elf);
        let sample_path = dir.join("sample.bin");
        std::fs::write(&sample_path, &fat).expect("write sample");
        // The x86-64 slice of the universal file, addressed by its own hash.
        let sha = SliceSha256::digest(&elf);

        let input: Vec<u8> = (0..16u8).map(|i| i.wrapping_mul(29)).collect();
        let call = WorkerRequest::EvalFn(eval_req(
            sha,
            xor_va,
            EvalMode::Call,
            vec![EvalArg::Buf(input.clone()), EvalArg::U64(16)],
        ));
        let probe = WorkerRequest::EvalFn(eval_req(
            sha,
            xor_va,
            EvalMode::Probe,
            vec![EvalArg::Buf(vec![0; 16]), EvalArg::U64(16)],
        ));
        let solve_req = SolveTransformRequest {
            slice_sha256: sha,
            entry_va: xor_va,
            mode: SolveMode::Summary,
            inputs: vec![
                SolveInputSpec::SymBuf {
                    arg_idx: 0,
                    len: 16,
                },
                SolveInputSpec::ConstU64 {
                    arg_idx: 1,
                    val: 16,
                },
            ],
            goal: SolveGoal::Auto,
            max_steps: 100_000,
            timeout_ms: 2_000,
        };
        let solve = WorkerRequest::SolveTransform(solve_req.clone());
        let unknown_slice = WorkerRequest::EvalFn(eval_req(
            SliceSha256::from_bytes([0xab; 32]),
            xor_va,
            EvalMode::Call,
            Vec::new(),
        ));
        let other = WorkerRequest::SliceScan {
            binary_sha256: lyse_proto::id::BinarySha256::digest(&fat),
            file_size: fat.len() as u64,
        };
        let reqs = [
            call.clone(),
            probe.clone(),
            solve,
            unknown_slice,
            other,
            call.clone(),
        ];
        let mut wire = frames(&reqs);
        // A frame that does not decode is rejected without ending the loop.
        wire.extend_from_slice(&3u32.to_le_bytes());
        wire.extend_from_slice(&[0xff, 0xff, 0xff]);
        wire.extend_from_slice(&frames(std::slice::from_ref(&call)));

        let mut out = Vec::new();
        let status = run(
            args(&["--sample", sample_path.to_str().expect("utf-8 path")]),
            Cursor::new(wire),
            &mut out,
        );
        assert_eq!(status, 0, "clean EOF exits 0");
        let resps = responses(&out);
        assert_eq!(resps.len(), 8);

        let want: Vec<u8> = input.iter().zip(KS).map(|(a, b)| a ^ b).collect();
        let first = eval_result(&resps[0], &call);
        assert_eq!(first.status, EvalStatus::Ok);
        assert_eq!(first.out_bufs, vec![(0, want)]);

        let p = eval_result(&resps[1], &probe);
        let summary = p.probe.as_ref().expect("probe summary");
        assert!(summary.is_affine_xor);
        assert_eq!(summary.keystream, KS.to_vec());
        assert_eq!(summary.byte_influence_counts, vec![1u8; 16]);

        let WorkerResponse::SolveTransform(res) = &resps[2] else {
            panic!("expected a SolveTransform reply, got {:?}", resps[2]);
        };
        assert!(res.validate().is_ok());
        assert!(res.answers(&solve_req));

        assert_eq!(resps[3], error(ErrorCode::NotFound));
        assert_eq!(resps[4], error(ErrorCode::Unsupported));
        assert_eq!(eval_result(&resps[5], &call), first);
        assert_eq!(resps[6], error(ErrorCode::InvalidRequest));
        assert_eq!(eval_result(&resps[7], &call), first);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resident_loop_checks_the_canary_flag_with_round_taps() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target/eval/fast-canary/canary-crypto-flag");
        let Ok(bytes) = std::fs::read(&path) else {
            eprintln!("skipping: {} not built", path.display());
            return;
        };
        let sha = SliceSha256::digest(&bytes);
        let mut good = eval_req(
            sha,
            0x40_1000,
            EvalMode::Call,
            vec![EvalArg::Buf(b"FLAG{fc_sbox_7a}".to_vec())],
        );
        good.taps = vec![EvalTap {
            va: 0x40_1100,
            arg_idx: 0,
            len: 16,
        }];
        let good = WorkerRequest::EvalFn(good);
        let bad = WorkerRequest::EvalFn(eval_req(
            sha,
            0x40_1000,
            EvalMode::Call,
            vec![EvalArg::Buf(b"FLAG{wrong_0000}".to_vec())],
        ));
        let mut worker = SleighWorker::new(bytes, w_verify::default_sleigh_processors_dir());
        let mut out = Vec::new();
        serve(
            &mut worker,
            Cursor::new(frames(&[good.clone(), bad.clone()])),
            &mut out,
        )
        .expect("serve");
        let resps = responses(&out);
        let g = eval_result(&resps[0], &good);
        assert_eq!((g.status, g.ret, g.tap_hits.len()), (EvalStatus::Ok, 1, 4));
        let b = eval_result(&resps[1], &bad);
        assert_eq!((b.status, b.ret), (EvalStatus::Ok, 0));
    }

    #[test]
    fn oversized_frame_is_fatal_and_ends_the_loop() {
        let mut worker = SleighWorker::new(Vec::new(), PathBuf::from("/nonexistent"));
        let mut wire = ((MAX_REQUEST_LEN + 1) as u32).to_le_bytes().to_vec();
        wire.extend_from_slice(&[0; 16]);
        let mut out = Vec::new();
        serve(&mut worker, Cursor::new(wire), &mut out).expect("serve");
        let resps = responses(&out);
        assert_eq!(
            resps,
            vec![WorkerResponse::Error(TypedError::new(
                ErrorCode::SizeLimitExceeded,
                (MAX_REQUEST_LEN + 1) as u64
            ))]
        );
    }
}
