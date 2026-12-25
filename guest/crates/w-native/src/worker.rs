#![forbid(unsafe_code)]

use std::cell::OnceCell;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::Arc;

use lyse_disasm::Analysis;
use lyse_proto::claim::{ClaimKind, ClaimValue};
use lyse_proto::id::{BinarySha256, SliceSha256};
use lyse_proto::wire::{
    ErrorCode, MAX_FRAME_LEN, TypedError, WireCodec, WorkerRequest, WorkerResponse,
};

use crate::flirt::FlirtBank;
use crate::mech_check::run_mech_check;
use crate::slice::{is_zip_container, scan_slices};
use crate::t0::{T0Output, index_t0};
use crate::t1::analyze_t1;

pub const MAX_REQUEST_LEN: usize = 1024 * 1024;

struct CachedSlice {
    bytes: Arc<[u8]>,
    t0: T0Output,
    t1_analysis: OnceCell<Option<Analysis>>,
}

impl CachedSlice {
    fn analysis(&self, flirt: &FlirtBank) -> Option<&Analysis> {
        self.t1_analysis
            .get_or_init(|| analyze_t1(self.t0.clone(), &self.bytes, flirt).analysis)
            .as_ref()
    }
}

pub struct NativeWorker {
    samples_by_hash: HashMap<[u8; 32], Arc<[u8]>>,
    samples: Vec<Arc<[u8]>>,
    flirt: FlirtBank,
    cache: HashMap<[u8; 32], CachedSlice>,
}

impl Default for NativeWorker {
    fn default() -> Self {
        Self::new(FlirtBank::empty())
    }
}

impl NativeWorker {
    pub fn new(flirt: FlirtBank) -> Self {
        Self {
            samples_by_hash: HashMap::new(),
            samples: Vec::new(),
            flirt,
            cache: HashMap::new(),
        }
    }

    pub fn add_sample_bytes(&mut self, bytes: Vec<u8>) -> BinarySha256 {
        let hash = BinarySha256::digest(&bytes);
        let arc: Arc<[u8]> = Arc::from(bytes);
        self.samples_by_hash
            .insert(*hash.as_bytes(), Arc::clone(&arc));
        self.samples.push(arc);
        hash
    }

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
        if let Some(direct) = self.samples_by_hash.get(slice_sha256.as_bytes()) {
            if direct.len() as u64 != slice_len {
                return Err(TypedError::new(
                    ErrorCode::SampleHashMismatch,
                    direct.len() as u64,
                ));
            }
            return Ok(Arc::clone(direct));
        }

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
                t1_analysis: OnceCell::from(t1.analysis),
            },
        );

        WorkerResponse::T0T1Result(Box::new(t1.facts))
    }

    fn handle_mech_check(
        &mut self,
        slice_sha256: SliceSha256,
        entry_va: u64,
        claim_kind: ClaimKind,
        value: &ClaimValue,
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
            self.cache.insert(
                *slice_sha256.as_bytes(),
                CachedSlice {
                    bytes: slice_bytes,
                    t0,
                    t1_analysis: OnceCell::new(),
                },
            );
        }

        let Some(cached) = self.cache.get(slice_sha256.as_bytes()) else {
            return WorkerResponse::Error(TypedError::new(ErrorCode::Internal, 1));
        };
        let analysis = match value {
            ClaimValue::Const(_) => None,
            _ => cached.analysis(&self.flirt),
        };
        let res = run_mech_check(
            &cached.t0,
            analysis,
            &cached.bytes,
            entry_va,
            claim_kind,
            value,
        );
        WorkerResponse::MechCheckResult(res)
    }
}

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

#[cfg(test)]
mod tests {
    use lyse_proto::claim::ConstClaimValue;
    use lyse_proto::id::SliceId;
    use lyse_proto::wire::{MechCheckResult, SegKind};

    use super::*;
    use crate::mech_check::MechReason;
    use crate::t0::read_virtual_bytes;

    const EM_X86_64: u16 = 62;
    const EM_RISCV: u16 = 243;
    const TEXT_VA: u64 = 0x40_1000;
    const DATA_VA: u64 = 0x40_2000;
    const DATA_FILE_SIZE: u64 = 0x1000;
    const BSS_VA: u64 = DATA_VA + DATA_FILE_SIZE;
    const TAIL_VA: u64 = 0x40_4000;
    const TAIL_END: u64 = TAIL_VA + 0x1000;
    const SUM2: [u8; 8] = [0x8b, 0x07, 0x03, 0x47, 0x04, 0x01, 0xf0, 0xc3];

    fn elf64(machine: u16) -> Vec<u8> {
        let mut out = vec![0u8; 0x4000];
        out[..16].copy_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
        out[16..18].copy_from_slice(&2u16.to_le_bytes());
        out[18..20].copy_from_slice(&machine.to_le_bytes());
        out[20..24].copy_from_slice(&1u32.to_le_bytes());
        out[24..32].copy_from_slice(&TEXT_VA.to_le_bytes());
        out[32..40].copy_from_slice(&64u64.to_le_bytes());
        out[52..54].copy_from_slice(&64u16.to_le_bytes());
        out[54..56].copy_from_slice(&56u16.to_le_bytes());
        out[56..58].copy_from_slice(&3u16.to_le_bytes());
        let segments: [(u32, u64, u64, u64, u64); 3] = [
            (5, 0x1000, TEXT_VA, 0x1000, 0x1000),
            (6, 0x2000, DATA_VA, DATA_FILE_SIZE, TAIL_VA - DATA_VA),
            (4, 0x3000, TAIL_VA, 0x1000, TAIL_END - TAIL_VA),
        ];
        for (i, (flags, off, va, file_size, mem_size)) in segments.into_iter().enumerate() {
            let ph = 64 + 56 * i;
            out[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
            out[ph + 4..ph + 8].copy_from_slice(&flags.to_le_bytes());
            for (k, v) in [off, va, va, file_size, mem_size, 0x1000]
                .into_iter()
                .enumerate()
            {
                out[ph + 8 + 8 * k..ph + 16 + 8 * k].copy_from_slice(&v.to_le_bytes());
            }
        }
        out[0x1000..0x1000 + SUM2.len()].copy_from_slice(&SUM2);
        for (i, b) in out[0x1000 + SUM2.len()..0x4000].iter_mut().enumerate() {
            *b = (i % 251) as u8 + 1;
        }
        out
    }

    fn worker_with(bytes: &[u8]) -> (NativeWorker, SliceSha256) {
        let mut worker = NativeWorker::default();
        let sha = worker.add_sample_bytes(bytes.to_vec());
        (worker, SliceSha256::from_bytes(*sha.as_bytes()))
    }

    fn analyzed_worker_with(bytes: &[u8]) -> (NativeWorker, SliceSha256) {
        let (mut worker, slice) = worker_with(bytes);
        let resp = worker.handle(&WorkerRequest::AnalyzeT0T1 {
            slice_sha256: slice,
            slice_id: SliceId::Thin,
            slice_offset: 0,
            slice_len: bytes.len() as u64,
        });
        assert!(matches!(resp, WorkerResponse::T0T1Result(_)));
        (worker, slice)
    }

    fn check(
        worker: &mut NativeWorker,
        slice: SliceSha256,
        claim_kind: ClaimKind,
        value: ClaimValue,
    ) -> MechCheckResult {
        match worker.handle(&WorkerRequest::MechCheck {
            slice_sha256: slice,
            entry_va: TEXT_VA,
            claim_kind,
            value,
        }) {
            WorkerResponse::MechCheckResult(r) => r,
            other => panic!("expected MechCheckResult, got {other:?}"),
        }
    }

    fn const_claim(va: u64, bytes: Vec<u8>) -> ClaimValue {
        ClaimValue::Const(ConstClaimValue {
            va,
            len: bytes.len() as u32,
            bytes,
        })
    }

    fn sig_claim() -> ClaimValue {
        ClaimValue::Sig("int sum2(const void *p, int bias)".into())
    }

    fn type_claim() -> ClaimValue {
        ClaimValue::Type("struct Pair { uint32_t a; uint32_t b; };".into())
    }

    fn t1_computed(worker: &NativeWorker, slice: SliceSha256) -> bool {
        worker.cache[slice.as_bytes()].t1_analysis.get().is_some()
    }

    #[test]
    fn const_claim_matches_the_fully_analyzed_verdict_without_running_t1() {
        let elf = elf64(EM_X86_64);
        let t0 = index_t0(&elf, 0).unwrap();
        assert!(t0.segs.iter().any(|s| s.kind == SegKind::Bss));
        let at = |va: u64, len: usize| read_virtual_bytes(&t0.segs, &elf, va, len).unwrap();

        let file_to_bss = at(BSS_VA - 4, 8);
        assert!(file_to_bss[..4].iter().all(|&b| b != 0));
        assert_eq!(file_to_bss[4..], [0; 4]);
        let across_segments = at(DATA_VA - 4, 8);
        assert_eq!(across_segments, elf[0x1ffc..0x2004]);
        let bss_to_file = at(TAIL_VA - 4, 8);
        assert_eq!(bss_to_file[..4], [0; 4]);
        assert_eq!(bss_to_file[4..], elf[0x3000..0x3004]);

        let mut wrong = across_segments.clone();
        wrong[7] ^= 1;
        let short_payload = ClaimValue::Const(ConstClaimValue {
            va: DATA_VA,
            len: 8,
            bytes: vec![0; 4],
        });
        let (ok, mismatch, oob, syntax) = (
            MechReason::Ok,
            MechReason::ConstBytesMismatch,
            MechReason::ConstOutOfBounds,
            MechReason::InvalidSyntax,
        );
        let cases = [
            (ClaimKind::Const, const_claim(TEXT_VA, SUM2.to_vec()), ok, 8),
            (ClaimKind::Const, const_claim(BSS_VA, vec![0; 16]), ok, 16),
            (
                ClaimKind::Const,
                const_claim(BSS_VA - 4, file_to_bss),
                ok,
                8,
            ),
            (
                ClaimKind::Const,
                const_claim(DATA_VA - 4, across_segments),
                ok,
                8,
            ),
            (
                ClaimKind::Const,
                const_claim(TAIL_VA - 4, bss_to_file),
                ok,
                8,
            ),
            (
                ClaimKind::Const,
                const_claim(DATA_VA - 4, wrong),
                mismatch,
                8,
            ),
            (ClaimKind::Const, const_claim(BSS_VA, vec![1]), mismatch, 1),
            (
                ClaimKind::Const,
                const_claim(TAIL_END - 4, vec![0; 8]),
                oob,
                0,
            ),
            (ClaimKind::Const, const_claim(0x1000, vec![0; 4]), oob, 0),
            (ClaimKind::Const, short_payload, syntax, 0),
            (
                ClaimKind::Sig,
                const_claim(TEXT_VA, SUM2.to_vec()),
                syntax,
                0,
            ),
        ];
        let (mut analyzed, slice) = analyzed_worker_with(&elf);
        assert!(t1_computed(&analyzed, slice));
        for (kind, value, reason, items) in cases {
            let want = MechCheckResult {
                passed: matches!(reason, MechReason::Ok),
                reason_code: reason.as_u16(),
                checked_items: items,
            };
            let (mut fresh, _) = worker_with(&elf);
            assert_eq!(
                check(&mut fresh, slice, kind, value.clone()),
                want,
                "{value:?}"
            );
            assert!(!t1_computed(&fresh, slice), "T1 ran for {value:?}");
            assert_eq!(
                check(&mut analyzed, slice, kind, value.clone()),
                want,
                "{value:?}"
            );
        }
    }

    #[test]
    fn sig_and_type_claims_after_a_const_claim_compute_t1_on_the_same_worker() {
        let elf = elf64(EM_X86_64);
        let bad_sig = ClaimValue::Sig("int sum2(const void *p)".into());
        let claims = [
            (ClaimKind::Sig, sig_claim(), true),
            (ClaimKind::Sig, bad_sig, false),
            (ClaimKind::Type, type_claim(), true),
        ];
        let (mut analyzed, slice) = analyzed_worker_with(&elf);
        for (kind, value, passed) in claims {
            let (mut worker, _) = worker_with(&elf);
            let konst = const_claim(TEXT_VA, SUM2.to_vec());
            assert!(check(&mut worker, slice, ClaimKind::Const, konst.clone()).passed);
            assert!(!t1_computed(&worker, slice));

            let got = check(&mut worker, slice, kind, value.clone());
            assert!(t1_computed(&worker, slice));
            assert_eq!(got.passed, passed, "{value:?}");
            assert_eq!(got, check(&mut analyzed, slice, kind, value));

            assert!(check(&mut worker, slice, ClaimKind::Const, konst).passed);
            assert!(t1_computed(&worker, slice));
        }
    }

    #[test]
    fn t1_not_computed_stays_distinct_from_t1_computed_for_an_unsupported_isa() {
        let elf = elf64(EM_RISCV);
        let (mut worker, slice) = worker_with(&elf);
        let konst = const_claim(DATA_VA - 4, elf[0x1ffc..0x2004].to_vec());
        assert!(check(&mut worker, slice, ClaimKind::Const, konst).passed);
        assert!(worker.cache[slice.as_bytes()].t1_analysis.get().is_none());

        let sig = check(&mut worker, slice, ClaimKind::Sig, sig_claim());
        assert!(matches!(
            worker.cache[slice.as_bytes()].t1_analysis.get(),
            Some(None)
        ));
        let (mut analyzed, _) = analyzed_worker_with(&elf);
        assert_eq!(
            sig,
            check(&mut analyzed, slice, ClaimKind::Sig, sig_claim())
        );
        assert!(!sig.passed);
    }

    #[test]
    fn const_claim_rejects_a_slice_whose_hash_matches_no_sample() {
        let (mut worker, _) = worker_with(&elf64(EM_X86_64));
        let resp = worker.handle(&WorkerRequest::MechCheck {
            slice_sha256: SliceSha256::digest(b"another slice"),
            entry_va: TEXT_VA,
            claim_kind: ClaimKind::Const,
            value: const_claim(TEXT_VA, SUM2.to_vec()),
        });
        assert!(matches!(
            resp,
            WorkerResponse::Error(e) if e.code == ErrorCode::NotFound
        ));
        assert!(worker.cache.is_empty());
    }
}
