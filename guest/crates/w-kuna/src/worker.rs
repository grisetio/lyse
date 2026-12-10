#![forbid(unsafe_code)]

//! `lyse_proto::wire` request handling and the stdin/stdout serve loop.
//!
//! `lyse-guest` supervises `w-kuna` over pipes inside Zone 2A. Each request is
//! one length-prefixed `WorkerRequest` frame. Each response is one
//! `WorkerResponse` frame, written in request order. Requests are handled
//! concurrently up to a bound, so a pipelining supervisor keeps the pool busy;
//! a strict request/response supervisor sees the same bytes.
//!
//! `DecompileT2` and `DecompileT2Batch` go to the sample's persistent
//! `kuna serve` process ([`KunaPool::serve_request`]); a batch is one request
//! line. Each function's record goes through the same closed redacting
//! translation (`INV-RED-2`, `INV-RED-7`). A batch function the server did not
//! answer (for example because another address in the line was not a function)
//! is asked for on its own, and one that still fails is reported as an entry with
//! no tokens and a diagnostic, so one bad function never hides the others.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;

use lyse_proto::hash::Sha256Hasher;
use lyse_proto::id::SliceSha256;
use lyse_proto::manifest::RenderEngine;
use lyse_proto::token::{DiagCode, Token};
use lyse_proto::wire::{
    DecompileBatchEntry, ErrorCode, HandleFacts, MAX_DIAGS_PER_BATCH_ENTRY, MAX_FRAME_LEN,
    MAX_T2_BATCH_VAS, MAX_TOKENS_PER_STREAM, TypedError, WireCodec, WireError, WorkerRequest,
    WorkerResponse,
};

use crate::pool::{KunaPool, ServeAnswer};
use crate::translate::{
    HandleIndex, append_diags, find_record, translate_kuna_doc_parts, translate_kuna_json_parts,
    translate_record_parts,
};

/// One function's tokens and diagnostics, or why it failed.
type Parts = Result<(Vec<Token>, Vec<DiagCode>), TypedError>;

/// Largest request frame payload accepted. Worker requests are tiny.
pub const MAX_REQUEST_LEN: usize = 64 * 1024;

/// A sample this worker may decompile, with the handle index from its facts.
pub struct Sample {
    pub path: PathBuf,
    pub index: HandleIndex,
}

/// The T2 worker: a `kuna` pool plus the samples it serves, keyed by slice hash.
pub struct Worker {
    pool: KunaPool,
    samples: HashMap<[u8; 32], Sample>,
}

impl Worker {
    pub fn new(pool: KunaPool) -> Self {
        Self {
            pool,
            samples: HashMap::new(),
        }
    }

    pub fn pool(&self) -> &KunaPool {
        &self.pool
    }

    /// Register a sample under the SHA-256 of its bytes.
    pub fn add_sample(&mut self, slice: SliceSha256, sample: Sample) {
        self.samples.insert(*slice.as_bytes(), sample);
    }

    /// Handle one request. Every outcome is a closed response.
    pub fn handle(&self, req: &WorkerRequest) -> WorkerResponse {
        match req {
            WorkerRequest::DecompileT2 {
                slice_sha256,
                entry_va,
            } => finalize(*entry_va, self.decompile(slice_sha256, *entry_va)),
            WorkerRequest::DecompileT2Batch {
                slice_sha256,
                entry_vas,
            } => self.decompile_batch(slice_sha256, entry_vas),
            _ => WorkerResponse::Error(TypedError::new(ErrorCode::Unsupported, 0)),
        }
    }

    fn sample(&self, slice: &SliceSha256) -> Result<&Sample, TypedError> {
        self.samples
            .get(slice.as_bytes())
            .ok_or(TypedError::new(ErrorCode::NotFound, 0))
    }

    fn decompile(&self, slice: &SliceSha256, entry_va: u64) -> Result<Vec<Token>, TypedError> {
        let (mut tokens, diags) = self.decompile_parts(self.sample(slice)?, entry_va)?;
        append_diags(&mut tokens, &diags);
        Ok(tokens)
    }

    /// One function, on the sample's `kuna serve` process, or on a one-shot
    /// `kuna decompile` process when this `kuna` has no `serve` mode.
    fn decompile_parts(&self, sample: &Sample, entry_va: u64) -> Parts {
        match self.pool.serve_request(&sample.path, &[entry_va])? {
            ServeAnswer::Doc(doc) => translate_kuna_doc_parts(&doc, entry_va, &sample.index),
            ServeAnswer::Unsupported => self.decompile_one_shot(sample, entry_va),
        }
    }

    fn decompile_one_shot(&self, sample: &Sample, entry_va: u64) -> Parts {
        let out = self.pool.decompile(&sample.path, entry_va)?;
        match translate_kuna_json_parts(&out.stdout, entry_va, &sample.index) {
            Ok(parts) => Ok(parts),
            // A document that does not parse from a failed process: report the
            // exit, classified by stderr. The engine's text is not forwarded.
            Err(e) if e.code == ErrorCode::WorkerFailed && e.detail == 0 && !out.exit.success() => {
                Err(TypedError::new(
                    out.stderr_class.error_code(),
                    out.exit.detail(),
                ))
            }
            Err(e) => Err(e),
        }
    }

    /// Decompile up to [`MAX_T2_BATCH_VAS`] functions of one sample: one
    /// `kuna serve` request line, then each missing function on its own.
    fn decompile_batch(&self, slice: &SliceSha256, entry_vas: &[u64]) -> WorkerResponse {
        let sample = match self.sample(slice) {
            Ok(s) => s,
            Err(e) => return WorkerResponse::Error(e),
        };
        let distinct = entry_vas
            .iter()
            .enumerate()
            .all(|(i, va)| !entry_vas[..i].contains(va));
        if entry_vas.is_empty() || entry_vas.len() > MAX_T2_BATCH_VAS || !distinct {
            return WorkerResponse::Error(TypedError::new(ErrorCode::InvalidRequest, 0));
        }
        let mut parts: Vec<Option<Parts>> = vec![None; entry_vas.len()];
        if let [va] = entry_vas {
            parts[0] = Some(self.decompile_parts(sample, *va));
        } else {
            match self.pool.serve_request(&sample.path, entry_vas) {
                Ok(ServeAnswer::Doc(doc)) => {
                    for (slot, &va) in parts.iter_mut().zip(entry_vas) {
                        if let Some(rec) = find_record(&doc, va) {
                            *slot = Some(translate_record_parts(rec, va, &sample.index));
                        }
                    }
                }
                // No `serve` mode: every function runs one-shot below.
                Ok(ServeAnswer::Unsupported) => {}
                // No engine at all: nothing below could succeed.
                Err(e) if e.code == ErrorCode::TierUnavailable => {
                    return WorkerResponse::Error(e);
                }
                // The line failed as a whole (timeout, crash): ask per function,
                // so the failure stays with the function that caused it.
                Err(_) => {}
            }
            for (slot, &va) in parts.iter_mut().zip(entry_vas) {
                if slot.is_none() {
                    *slot = Some(self.decompile_parts(sample, va));
                }
            }
        }
        let results = entry_vas
            .iter()
            .zip(parts)
            .map(|(&va, p)| {
                batch_entry(
                    va,
                    p.unwrap_or(Err(TypedError::new(ErrorCode::Internal, 0))),
                )
            })
            .collect();
        finalize_batch(results)
    }
}

/// One batch entry. A function that failed, or whose tokens exceed the stream
/// cap or fail validation, has no tokens and one diagnostic saying the host
/// should show its disassembly (or that the decompiler ran out of time).
fn batch_entry(entry_va: u64, parts: Parts) -> DecompileBatchEntry {
    let failed = |diag| DecompileBatchEntry {
        entry_va,
        tokens: Vec::new(),
        diags: vec![diag],
    };
    match parts {
        Ok((tokens, mut diags)) => {
            if tokens.len() > MAX_TOKENS_PER_STREAM || tokens.iter().any(|t| t.validate().is_err())
            {
                return failed(DiagCode::DecompilerFallbackAsm);
            }
            diags.truncate(MAX_DIAGS_PER_BATCH_ENTRY);
            DecompileBatchEntry {
                entry_va,
                tokens,
                diags,
            }
        }
        Err(e) if e.code == ErrorCode::Timeout => failed(DiagCode::DecompilerTimeout),
        Err(_) => failed(DiagCode::DecompilerFallbackAsm),
    }
}

/// Wrap batch entries in a response that fits one frame: while it does not,
/// the entry with the most tokens falls back to its disassembly.
pub fn finalize_batch(mut results: Vec<DecompileBatchEntry>) -> WorkerResponse {
    loop {
        let resp = WorkerResponse::DecompileBatchResult {
            engine: RenderEngine::Kuna,
            results,
        };
        match resp.encode_frame() {
            Err(WireError::SizeLimitExceeded) => {}
            Ok(frame) if frame.len() > MAX_FRAME_LEN => {}
            _ => return resp,
        }
        let WorkerResponse::DecompileBatchResult { results: back, .. } = resp else {
            unreachable!("built above");
        };
        results = back;
        let Some(largest) = results
            .iter_mut()
            .filter(|r| !r.tokens.is_empty())
            .max_by_key(|r| r.tokens.len())
        else {
            return WorkerResponse::Error(TypedError::new(ErrorCode::SizeLimitExceeded, 0));
        };
        largest.tokens.clear();
        largest.diags = vec![DiagCode::DecompilerFallbackAsm];
    }
}

/// Check the token stream against host tables and caps before it leaves the worker.
pub fn finalize(entry_va: u64, result: Result<Vec<Token>, TypedError>) -> WorkerResponse {
    match result {
        Ok(tokens) => {
            if tokens.len() > MAX_TOKENS_PER_STREAM {
                return WorkerResponse::Error(TypedError::new(
                    ErrorCode::SizeLimitExceeded,
                    tokens.len() as u64,
                ));
            }
            if tokens.iter().any(|t| t.validate().is_err()) {
                return WorkerResponse::Error(TypedError::new(ErrorCode::ValidationFailed, 0));
            }
            WorkerResponse::DecompileResult {
                entry_va,
                engine: RenderEngine::Kuna,
                tokens,
            }
        }
        Err(e) => WorkerResponse::Error(e),
    }
}

/// Encode a response frame. An unencodable response becomes `E_INTERNAL`.
pub fn encode_response(resp: &WorkerResponse) -> Vec<u8> {
    resp.encode_frame().unwrap_or_else(|_| {
        WorkerResponse::Error(TypedError::new(ErrorCode::Internal, 0))
            .encode_frame()
            .unwrap_or_default()
    })
}

fn error_frame(code: ErrorCode, detail: u64) -> Vec<u8> {
    encode_response(&WorkerResponse::Error(TypedError::new(code, detail)))
}

/// SHA-256 of a file, streamed.
pub fn hash_file(path: &Path) -> io::Result<SliceSha256> {
    let mut f = File::open(path)?;
    let mut h = Sha256Hasher::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(SliceSha256::from_bytes(h.finalize()))
}

/// Load the handle facts of `slice` from a `--facts` file.
///
/// The file is normally one compact [`HandleFacts`] frame (the supervisor's
/// `t0t1-<slice>.facts`). Its slice must be `slice`, so facts saved for another
/// slice never resolve this one's handles. A full `WorkerResponse::T0T1Result`
/// frame (older supervisors) is still accepted and projected; it carries no
/// slice identity to check.
pub fn load_facts(path: &Path, slice: SliceSha256) -> io::Result<HandleFacts> {
    let bytes = std::fs::read(path)?;
    let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidData, msg.to_owned());
    if let Ok(facts) = HandleFacts::decode_frame(&bytes, MAX_FRAME_LEN) {
        return if facts.slice_sha256 == slice {
            Ok(facts)
        } else {
            Err(invalid("facts are for another slice"))
        };
    }
    match WorkerResponse::decode_frame(&bytes, MAX_FRAME_LEN) {
        Ok(WorkerResponse::T0T1Result(facts)) => Ok(HandleFacts::from_t0t1(slice, &facts)),
        Ok(_) => Err(invalid("not a HandleFacts or T0T1Result frame")),
        Err(e) => Err(io::Error::new(io::ErrorKind::InvalidData, e)),
    }
}

/// One frame read from the supervisor.
enum Incoming {
    Request(Box<WorkerRequest>),
    /// A well-framed but invalid request: answer and continue.
    Rejected(Vec<u8>),
    /// An oversized frame: answer and stop, since framing cannot be trusted.
    Fatal(Vec<u8>),
}

/// Read one frame. `Ok(None)` is a clean end of input at a frame boundary.
fn read_request<R: Read>(r: &mut R) -> io::Result<Option<Incoming>> {
    let mut len_buf = [0u8; 4];
    let mut got = 0;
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
    if len > MAX_REQUEST_LEN {
        // The stream cannot be trusted past an oversized frame.
        return Ok(Some(Incoming::Fatal(error_frame(
            ErrorCode::SizeLimitExceeded,
            len as u64,
        ))));
    }
    let mut frame = vec![0u8; 4 + len];
    frame[..4].copy_from_slice(&len_buf);
    r.read_exact(&mut frame[4..])?;
    Ok(Some(
        match WorkerRequest::decode_frame(&frame, MAX_REQUEST_LEN) {
            Ok(req) => Incoming::Request(Box::new(req)),
            Err(_) => Incoming::Rejected(error_frame(ErrorCode::InvalidRequest, 0)),
        },
    ))
}

/// Serve requests from `input` until end of input, writing responses to
/// `output` in request order. At most `max_in_flight` requests run at once.
pub fn serve<R: Read, W: Write + Send>(
    worker: &Worker,
    mut input: R,
    output: W,
    max_in_flight: usize,
) -> io::Result<()> {
    let (queue_tx, queue_rx) = mpsc::sync_channel::<mpsc::Receiver<Vec<u8>>>(max_in_flight.max(1));
    thread::scope(|s| {
        let writer = s.spawn(move || -> io::Result<()> {
            let mut output = output;
            for rx in queue_rx {
                let frame = rx
                    .recv()
                    .unwrap_or_else(|_| error_frame(ErrorCode::Internal, 0));
                output.write_all(&frame)?;
                output.flush()?;
            }
            Ok(())
        });

        let mut result = Ok(());
        loop {
            let next = match read_request(&mut input) {
                Ok(n) => n,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            };
            let Some(next) = next else { break };
            let (tx, rx) = mpsc::channel();
            let fatal = match next {
                Incoming::Request(req) => {
                    s.spawn(move || {
                        let _ = tx.send(encode_response(&worker.handle(&req)));
                    });
                    false
                }
                Incoming::Rejected(frame) => {
                    let _ = tx.send(frame);
                    false
                }
                Incoming::Fatal(frame) => {
                    let _ = tx.send(frame);
                    true
                }
            };
            if queue_tx.send(rx).is_err() || fatal {
                break;
            }
        }
        drop(queue_tx);
        let written = writer
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("writer panicked")));
        result.and(written)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::PoolConfig;
    use crate::testutil::{TempDir, write_script};
    use lyse_proto::wire::read_frame;
    use std::io::Cursor;
    use std::time::Duration;

    fn worker_with(dir: &TempDir, script: &str) -> (Worker, SliceSha256) {
        let kuna = write_script(dir, "kuna", script);
        let sample = dir.path().join("sample.bin");
        std::fs::write(&sample, b"\x7fELF fake sample").unwrap();
        let slice = hash_file(&sample).unwrap();
        let mut cfg = PoolConfig::new(kuna);
        cfg.size = 2;
        cfg.timeout = Duration::from_secs(5);
        let mut w = Worker::new(KunaPool::new(cfg));
        w.add_sample(
            slice,
            Sample {
                path: sample,
                index: HandleIndex::new(),
            },
        );
        (w, slice)
    }

    const OK_SCRIPT: &str = r#"#!/bin/sh
printf '{"functions":[{"name":"f","address":"%s","code":"int f(void) { return 1; }"}]}' "$3"
"#;

    #[test]
    fn decompile_request_roundtrip() {
        let dir = TempDir::new("worker");
        let (w, slice) = worker_with(&dir, OK_SCRIPT);
        let resp = w.handle(&WorkerRequest::DecompileT2 {
            slice_sha256: slice,
            entry_va: 0x401000,
        });
        let WorkerResponse::DecompileResult {
            entry_va,
            engine,
            tokens,
        } = resp
        else {
            panic!("unexpected {resp:?}");
        };
        assert_eq!(entry_va, 0x401000);
        assert_eq!(engine, RenderEngine::Kuna);
        assert!(tokens.contains(&Token::FnRef(0x401000)));
    }

    #[test]
    fn unknown_slice_and_unsupported_requests() {
        let dir = TempDir::new("worker");
        let (w, slice) = worker_with(&dir, OK_SCRIPT);
        let resp = w.handle(&WorkerRequest::DecompileT2 {
            slice_sha256: SliceSha256::digest(b"other"),
            entry_va: 1,
        });
        assert_eq!(
            resp,
            WorkerResponse::Error(TypedError::new(ErrorCode::NotFound, 0))
        );
        let resp = w.handle(&WorkerRequest::DecompileT3 {
            slice_sha256: slice,
            entry_va: 1,
        });
        assert_eq!(
            resp,
            WorkerResponse::Error(TypedError::new(ErrorCode::Unsupported, 0))
        );
    }

    #[test]
    fn failed_exit_maps_to_typed_error() {
        let dir = TempDir::new("worker");
        let (w, slice) = worker_with(&dir, "#!/bin/sh\necho 'something broke' >&2\nexit 3\n");
        let resp = w.handle(&WorkerRequest::DecompileT2 {
            slice_sha256: slice,
            entry_va: 1,
        });
        assert_eq!(
            resp,
            WorkerResponse::Error(TypedError::new(ErrorCode::WorkerFailed, 3))
        );
    }

    #[test]
    fn serve_preserves_order_and_handles_bad_frames() {
        let dir = TempDir::new("worker");
        let script = r#"#!/bin/sh
case "$3" in 0x1) sleep 0.3 ;; esac
printf '{"functions":[{"name":"f","address":"%s","code":"int f(void) { return 1; }"}]}' "$3"
"#;
        let (w, slice) = worker_with(&dir, script);
        let mut input = Vec::new();
        for va in [1u64, 2, 3] {
            input.extend(
                WorkerRequest::DecompileT2 {
                    slice_sha256: slice,
                    entry_va: va,
                }
                .encode_frame()
                .unwrap(),
            );
        }
        // A well-sized frame with an unknown tag.
        input.extend([1, 0, 0, 0, 0xee]);
        let mut out = Vec::new();
        serve(&w, Cursor::new(input), &mut out, 4).unwrap();
        let mut r = Cursor::new(out);
        for va in [1u64, 2, 3] {
            let resp: WorkerResponse = read_frame(&mut r, MAX_FRAME_LEN).unwrap();
            match resp {
                WorkerResponse::DecompileResult { entry_va, .. } => assert_eq!(entry_va, va),
                other => panic!("unexpected {other:?}"),
            }
        }
        let resp: WorkerResponse = read_frame(&mut r, MAX_FRAME_LEN).unwrap();
        assert_eq!(
            resp,
            WorkerResponse::Error(TypedError::new(ErrorCode::InvalidRequest, 0))
        );
        assert_eq!(r.position() as usize, r.get_ref().len());
    }

    #[test]
    fn serve_stops_on_oversized_frame() {
        let dir = TempDir::new("worker");
        let (w, _) = worker_with(&dir, OK_SCRIPT);
        let mut input = ((MAX_REQUEST_LEN + 1) as u32).to_le_bytes().to_vec();
        input.extend(vec![0u8; 16]);
        let mut out = Vec::new();
        serve(&w, Cursor::new(input), &mut out, 1).unwrap();
        let resp: WorkerResponse = read_frame(&mut Cursor::new(out), MAX_FRAME_LEN).unwrap();
        assert_eq!(
            resp,
            WorkerResponse::Error(TypedError::new(
                ErrorCode::SizeLimitExceeded,
                (MAX_REQUEST_LEN + 1) as u64
            ))
        );
    }

    /// The supervisor's side of a resident worker: input that stays open
    /// between requests and yields one frame only after the previous
    /// response arrived, like `lyse-guest` writing to a pipe.
    struct Lockstep(mpsc::Receiver<Vec<u8>>, Vec<u8>);

    impl Read for Lockstep {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.1.is_empty() {
                match self.0.recv() {
                    Ok(frame) => self.1 = frame,
                    // The sender is dropped: stdin closed.
                    Err(_) => return Ok(0),
                }
            }
            let n = buf.len().min(self.1.len());
            buf[..n].copy_from_slice(&self.1[..n]);
            self.1.drain(..n);
            Ok(n)
        }
    }

    /// Output that forwards each write, so a response is visible as soon as
    /// it is flushed.
    struct Forward(mpsc::Sender<Vec<u8>>);

    impl Write for Forward {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let _ = self.0.send(buf.to_vec());
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Read one response frame from forwarded chunks, waiting at most 10 s.
    fn next_response(rx: &mpsc::Receiver<Vec<u8>>, pending: &mut Vec<u8>) -> WorkerResponse {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if pending.len() >= 4 {
                let n = u32::from_le_bytes(pending[..4].try_into().unwrap()) as usize;
                if pending.len() >= 4 + n {
                    let frame: Vec<u8> = pending.drain(..4 + n).collect();
                    return WorkerResponse::decode_frame(&frame, MAX_FRAME_LEN).unwrap();
                }
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match rx.recv_timeout(left) {
                Ok(chunk) => pending.extend(chunk),
                Err(_) => panic!("no response while stdin stays open: the serve loop hung"),
            }
        }
    }

    #[test]
    fn serve_answers_sequential_requests_while_input_stays_open() {
        let dir = TempDir::new("resident");
        // 0x2 fails inside kuna, 0x3 is killed by a signal, 0x4 hangs past
        // the timeout. Each failure must stay inside its own request.
        let script = r#"#!/bin/sh
case "$3" in
  0x2) echo 'kuna: broke' >&2; exit 3 ;;
  0x3) kill -9 $$ ;;
  0x4) exec sleep 30 ;;
esac
printf '{"functions":[{"name":"f","address":"%s","code":"int f(void) { return 1; }"}]}' "$3"
"#;
        let (mut w, slice) = worker_with(&dir, script);
        w.pool = KunaPool::new({
            let mut cfg = w.pool.config().clone();
            cfg.timeout = Duration::from_millis(500);
            cfg
        });
        let (in_tx, in_rx) = mpsc::channel();
        let (out_tx, out_rx) = mpsc::channel();
        let mut pending = Vec::new();
        thread::scope(|s| {
            let served = s.spawn(|| serve(&w, Lockstep(in_rx, Vec::new()), Forward(out_tx), 4));
            let ask = |va: u64| {
                in_tx
                    .send(
                        WorkerRequest::DecompileT2 {
                            slice_sha256: slice,
                            entry_va: va,
                        }
                        .encode_frame()
                        .unwrap(),
                    )
                    .unwrap();
            };
            for round in 0..3 {
                for va in [1u64, 2, 3, 4, 5] {
                    ask(va);
                    let resp = next_response(&out_rx, &mut pending);
                    match (va, &resp) {
                        (1 | 5, WorkerResponse::DecompileResult { entry_va, .. }) => {
                            assert_eq!(*entry_va, va, "round {round}");
                        }
                        (2, WorkerResponse::Error(e)) => {
                            assert_eq!(e.code, ErrorCode::WorkerFailed, "round {round}");
                        }
                        (3 | 4, WorkerResponse::Error(_)) => {}
                        _ => panic!("round {round}, 0x{va:x}: unexpected {resp:?}"),
                    }
                    // Nothing is left running between requests.
                    assert_eq!(w.pool().in_flight(), 0, "round {round}, 0x{va:x}");
                }
            }
            // A request for another sample does not disturb the next one.
            in_tx
                .send(
                    WorkerRequest::DecompileT2 {
                        slice_sha256: SliceSha256::digest(b"other"),
                        entry_va: 1,
                    }
                    .encode_frame()
                    .unwrap(),
                )
                .unwrap();
            assert_eq!(
                next_response(&out_rx, &mut pending),
                WorkerResponse::Error(TypedError::new(ErrorCode::NotFound, 0))
            );
            ask(1);
            assert!(matches!(
                next_response(&out_rx, &mut pending),
                WorkerResponse::DecompileResult { entry_va: 1, .. }
            ));
            // Closing stdin ends the loop cleanly.
            drop(in_tx);
            served.join().unwrap().unwrap();
        });
        assert!(pending.is_empty(), "no stray bytes after the last response");
        assert!(out_rx.try_recv().is_err());
        // Strict request/response: never more than one kuna at a time.
        assert_eq!(w.pool().peak_in_flight(), 1);
    }

    #[test]
    fn facts_file_roundtrip() {
        use lyse_proto::caps::TargetFormatIsa;
        use lyse_proto::wire::T0T1Facts;
        let dir = TempDir::new("facts");
        let slice = SliceSha256::digest(b"slice");
        let facts = T0T1Facts {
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
        };
        let compact = HandleFacts::from_t0t1(slice, &facts);
        let path = dir.path().join("facts.bin");

        // The compact per-slice frame the supervisor writes.
        std::fs::write(&path, compact.encode_frame().unwrap()).unwrap();
        assert_eq!(load_facts(&path, slice).unwrap(), compact);
        // ... is bound to its slice.
        let other = SliceSha256::digest(b"other");
        assert!(load_facts(&path, other).is_err());

        // A full `T0T1Result` frame still loads, projected for the sample's slice.
        let frame = WorkerResponse::T0T1Result(Box::new(facts.clone()))
            .encode_frame()
            .unwrap();
        std::fs::write(&path, frame).unwrap();
        assert_eq!(load_facts(&path, slice).unwrap(), compact);

        // Any other frame or junk is refused.
        let wrong = WorkerResponse::Error(TypedError::new(ErrorCode::Internal, 0))
            .encode_frame()
            .unwrap();
        std::fs::write(&path, wrong).unwrap();
        assert!(load_facts(&path, slice).is_err());
        std::fs::write(&path, b"junk").unwrap();
        assert!(load_facts(&path, slice).is_err());
    }
}
