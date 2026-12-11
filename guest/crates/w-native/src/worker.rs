#![forbid(unsafe_code)]

//! Zone 2A `w-native` worker engine and `lyse_proto::wire` stdio loop (`INV-RED-1`, `INV-RED-5`).

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::Arc;

use lyse_disasm::Analysis;
use lyse_proto::id::{BinarySha256, SliceSha256};
use lyse_proto::wire::{
    ErrorCode, MAX_FRAME_LEN, TypedError, WireCodec, WorkerRequest, WorkerResponse,
};

use crate::flirt::FlirtBank;
use crate::mech_check::run_mech_check;
use crate::slice::{is_zip_container, scan_slices};
use crate::t0::{T0Output, index_t0};
use crate::t1::analyze_t1;

/// Maximum incoming `WorkerRequest` payload accepted by `w-native` (1 MiB).
pub const MAX_REQUEST_LEN: usize = 1024 * 1024;

struct CachedSlice {
    bytes: Arc<[u8]>,
    t0: T0Output,
    /// `None` for a slice without a native disassembler (RISC-V, MIPS).
    analysis: Option<Analysis>,
}

/// Stateful Zone 2A native binary worker serving `SliceScan`, `AnalyzeT0T1`, and `MechCheck`.
pub struct NativeWorker {
    /// Immutable sample buffers keyed by full-buffer SHA-256.
    samples_by_hash: HashMap<[u8; 32], Arc<[u8]>>,
    /// Insertion-ordered list of loaded sample buffers (for container slice extraction).
    samples: Vec<Arc<[u8]>>,
    /// FLIRT signature bank for T1 library identification.
    flirt: FlirtBank,
    /// Cached T0+T1 analyses keyed by `SliceSha256` for fast `MechCheck` queries.
    cache: HashMap<[u8; 32], CachedSlice>,
}

impl Default for NativeWorker {
    fn default() -> Self {
        Self::new(FlirtBank::empty())
    }
}

impl NativeWorker {
    /// Create a worker with the given FLIRT bank.
    pub fn new(flirt: FlirtBank) -> Self {
        Self {
            samples_by_hash: HashMap::new(),
            samples: Vec::new(),
            flirt,
            cache: HashMap::new(),
        }
    }

    /// Register an immutable sample buffer (read-only bytes) and return its SHA-256.
    pub fn add_sample_bytes(&mut self, bytes: Vec<u8>) -> BinarySha256 {
        let hash = BinarySha256::digest(&bytes);
        let arc: Arc<[u8]> = Arc::from(bytes);
        self.samples_by_hash
            .insert(*hash.as_bytes(), Arc::clone(&arc));
        self.samples.push(arc);
        hash
    }

    /// Handle a single [`WorkerRequest`] and produce a closed [`WorkerResponse`].
    pub fn handle(&mut self, req: &WorkerRequest) -> WorkerResponse {
        match req {
            WorkerRequest::SliceScan {
                binary_sha256,
                file_size,
            } => self.handle_slice_scan(*binary_sha256, *file_size),
            WorkerRequest::AnalyzeT0T1 {
                slice_sha256,
                slice_offset,
                slice_len,
                ..
            } => self.handle_analyze_t0_t1(*slice_sha256, *slice_offset, *slice_len),
            WorkerRequest::MechCheck {
                slice_sha256,
                entry_va,
                claim_kind,
                value,
            } => self.handle_mech_check(*slice_sha256, *entry_va, *claim_kind, value),
            WorkerRequest::DecompileT2 { .. }
            | WorkerRequest::DecompileT2Batch { .. }
            | WorkerRequest::DecompileT3 { .. }
            | WorkerRequest::VerifyCheck { .. }
            | WorkerRequest::InspectApk { .. }
            | WorkerRequest::InspectIpa { .. }
            | WorkerRequest::ExtractContainerSlice { .. }
            | WorkerRequest::SolveTransform(_)
            | WorkerRequest::EvalFn(_) => {
                WorkerResponse::Error(TypedError::new(ErrorCode::Unsupported, 0))
            }
        }
    }

    fn handle_slice_scan(&self, binary_sha256: BinarySha256, file_size: u64) -> WorkerResponse {
        let Some(sample) = self.samples_by_hash.get(binary_sha256.as_bytes()) else {
            return WorkerResponse::Error(TypedError::new(
                if self.samples.is_empty() {
                    ErrorCode::NotFound
                } else {
                    ErrorCode::SampleHashMismatch
                },
                0,
            ));
        };
        if sample.len() as u64 != file_size {
            return WorkerResponse::Error(TypedError::new(
                ErrorCode::SampleHashMismatch,
                sample.len() as u64,
            ));
        }
        // APK/IPA hint: ZIP containers are not native slices; the host follows up with
        // `InspectApk` / `InspectIpa` instead of failing with `E_UNSUPPORTED`.
        if is_zip_container(sample) {
            return WorkerResponse::ZipContainerDetected;
        }
        match scan_slices(sample) {
            Ok(res) => res.into_response(),
            Err(err) => WorkerResponse::Error(err),
        }
    }

    fn extract_slice_bytes(
        &self,
        slice_sha256: SliceSha256,
        slice_offset: u64,
        slice_len: u64,
    ) -> Result<Arc<[u8]>, TypedError> {
        // Case 1: The extracted slice file itself was loaded directly (`samples/<slice_sha256>`).
        if let Some(direct) = self.samples_by_hash.get(slice_sha256.as_bytes()) {
            if direct.len() as u64 != slice_len {
                return Err(TypedError::new(
                    ErrorCode::SampleHashMismatch,
                    direct.len() as u64,
                ));
            }
            return Ok(Arc::clone(direct));
        }

        // Case 2: Extract `[slice_offset..slice_offset + slice_len]` from a loaded container sample.
        let start = usize::try_from(slice_offset)
            .map_err(|_| TypedError::new(ErrorCode::InvalidRequest, 1))?;
        let len = usize::try_from(slice_len)
            .map_err(|_| TypedError::new(ErrorCode::InvalidRequest, 2))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| TypedError::new(ErrorCode::InvalidRequest, 3))?;

        let mut saw_in_range = false;
        for sample in &self.samples {
            if let Some(sub) = sample.get(start..end) {
                saw_in_range = true;
                if SliceSha256::digest(sub) == slice_sha256 {
                    return Ok(Arc::from(sub.to_vec()));
                }
            }
        }

        Err(TypedError::new(
            if saw_in_range {
                ErrorCode::SampleHashMismatch
            } else {
                ErrorCode::NotFound
            },
            0,
        ))
    }

    fn locate_slice_for_mech_check(&self, slice_sha256: SliceSha256) -> Option<(Arc<[u8]>, u64)> {
        if let Some(direct) = self.samples_by_hash.get(slice_sha256.as_bytes()) {
            return Some((Arc::clone(direct), 0));
        }
        // Check universal Mach-O fat containers for a matching slice.
        for sample in &self.samples {
            if let Ok(scan) = scan_slices(sample) {
                for s in scan.slices {
                    let start = s.offset as usize;
                    let end = start.saturating_add(s.length as usize);
                    if let Some(sub) = sample.get(start..end)
                        && SliceSha256::digest(sub) == slice_sha256
                    {
                        return Some((Arc::from(sub.to_vec()), s.offset));
                    }
                }
            }
        }
        None
    }

    fn handle_analyze_t0_t1(
        &mut self,
        slice_sha256: SliceSha256,
        slice_offset: u64,
        slice_len: u64,
    ) -> WorkerResponse {
        let slice_bytes = match self.extract_slice_bytes(slice_sha256, slice_offset, slice_len) {
            Ok(b) => b,
            Err(err) => return WorkerResponse::Error(err),
        };

        let t0 = match index_t0(&slice_bytes, slice_offset) {
            Ok(out) => out,
            Err(err) => return WorkerResponse::Error(err),
        };
        let t0_cached = t0.clone();
        let t1 = analyze_t1(t0, &slice_bytes, &self.flirt);

        self.cache.insert(
            *slice_sha256.as_bytes(),
            CachedSlice {
                bytes: slice_bytes,
                t0: t0_cached,
                analysis: t1.analysis,
            },
        );

        WorkerResponse::T0T1Result(Box::new(t1.facts))
    }

    fn handle_mech_check(
        &mut self,
        slice_sha256: SliceSha256,
        entry_va: u64,
        claim_kind: lyse_proto::claim::ClaimKind,
        value: &lyse_proto::claim::ClaimValue,
    ) -> WorkerResponse {
        if !self.cache.contains_key(slice_sha256.as_bytes()) {
            let Some((slice_bytes, slice_offset)) = self.locate_slice_for_mech_check(slice_sha256)
            else {
                return WorkerResponse::Error(TypedError::new(ErrorCode::NotFound, 0));
            };
            let t0 = match index_t0(&slice_bytes, slice_offset) {
                Ok(out) => out,
                Err(err) => return WorkerResponse::Error(err),
            };
            let t0_cached = t0.clone();
            let t1 = analyze_t1(t0, &slice_bytes, &self.flirt);
            self.cache.insert(
                *slice_sha256.as_bytes(),
                CachedSlice {
                    bytes: slice_bytes,
                    t0: t0_cached,
                    analysis: t1.analysis,
                },
            );
        }

        let Some(cached) = self.cache.get(slice_sha256.as_bytes()) else {
            return WorkerResponse::Error(TypedError::new(ErrorCode::Internal, 1));
        };
        let res = run_mech_check(
            &cached.t0,
            cached.analysis.as_ref(),
            &cached.bytes,
            entry_va,
            claim_kind,
            value,
        );
        WorkerResponse::MechCheckResult(res)
    }
}

/// Encode a response frame safely; fall back to a closed `E_INTERNAL` frame if caps fail.
pub fn encode_response_safe(resp: &WorkerResponse) -> Vec<u8> {
    resp.encode_frame().unwrap_or_else(|_| {
        WorkerResponse::Error(TypedError::new(ErrorCode::Internal, 0))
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
pub fn serve<R: Read, W: Write>(
    worker: &mut NativeWorker,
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
