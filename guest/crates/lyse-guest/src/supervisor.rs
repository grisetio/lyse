use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use lyse_proto::id::SliceSha256;
use lyse_proto::manifest::RenderEngine;
use lyse_proto::wire::{
    ContainerKind, ErrorCode, HandleFacts, TypedError, WireCodec, WorkerRequest, WorkerResponse,
};

use crate::config::{Config, Launch, WorkerKind, Zone, request_tag};
use crate::frame::{self, Incoming};
use crate::resident::{ExchangeError, Resident};
use crate::worker::{self, detail};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServeEnd {
    HostClosed,
    SingleShotDone,
    ProtocolError,
    WriteFailed,
}

pub mod mismatch {
    pub const KIND: u64 = 1;
    pub const ENTRY_VA: u64 = 2;
    pub const ENGINE: u64 = 3;
    pub const NONCE: u64 = 4;
    pub const CONTAINER_KIND: u64 = 5;
    pub const CHUNK_LEN: u64 = 6;
    pub const SLEIGH_ANSWER: u64 = 7;
}

pub fn facts_path(scratch: &Path, slice: SliceSha256) -> PathBuf {
    scratch.join(format!("t0t1-{slice}.facts"))
}

fn write_atomic(dst: &Path, bytes: &[u8]) -> io::Result<()> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let mut tmp = dst.as_os_str().to_owned();
    tmp.push(format!(
        ".tmp.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let tmp = PathBuf::from(tmp);
    let res = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(bytes))
        .and_then(|()| std::fs::rename(&tmp, dst));
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

fn t2_slice(req: &WorkerRequest) -> Option<SliceSha256> {
    match req {
        WorkerRequest::DecompileT2 { slice_sha256, .. }
        | WorkerRequest::DecompileT2Batch { slice_sha256, .. } => Some(*slice_sha256),
        _ => None,
    }
}

#[derive(Debug)]
struct Running {
    worker: Resident,
    facts: Option<SliceSha256>,
}

#[derive(Debug)]
pub struct Supervisor {
    cfg: Config,
    resident: [Mutex<Option<Running>>; WorkerKind::ALL.len()],
    facts_saved: Mutex<BTreeSet<SliceSha256>>,
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        let saved = self
            .facts_saved
            .get_mut()
            .unwrap_or_else(|p| p.into_inner());
        for slice in std::mem::take(saved) {
            let _ = std::fs::remove_file(facts_path(&self.cfg.scratch, slice));
        }
    }
}

impl Supervisor {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            resident: std::array::from_fn(|_| Mutex::new(None)),
            facts_saved: Mutex::new(BTreeSet::new()),
        }
    }

    pub fn resident_pid(&self, kind: WorkerKind) -> Option<i32> {
        self.lock_resident(kind).as_ref().map(|r| r.worker.pid())
    }

    pub fn kuna_facts_slice(&self) -> Option<SliceSha256> {
        self.lock_resident(WorkerKind::Kuna)
            .as_ref()
            .and_then(|r| r.facts)
    }

    fn lock_resident(&self, kind: WorkerKind) -> MutexGuard<'_, Option<Running>> {
        self.resident[kind.index()]
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn serve<S: Read + Write>(&self, chan: &mut S) -> ServeEnd {
        loop {
            let (resp, fatal) = match frame::read_request(chan, self.cfg.max_request_bytes) {
                Incoming::Closed => return ServeEnd::HostClosed,
                Incoming::Rejected { error, fatal } => (WorkerResponse::Error(error), fatal),
                Incoming::Request(req) => (self.handle(&req), false),
            };
            if frame::write_response(chan, &resp).is_err() {
                return ServeEnd::WriteFailed;
            }
            if fatal {
                return ServeEnd::ProtocolError;
            }
            if self.cfg.zone == Zone::Verifier {
                return ServeEnd::SingleShotDone;
            }
        }
    }

    pub fn handle(&self, req: &WorkerRequest) -> WorkerResponse {
        match self.try_handle(req) {
            Ok(r) => r,
            Err(e) => WorkerResponse::Error(e),
        }
    }

    fn try_handle(&self, req: &WorkerRequest) -> Result<WorkerResponse, TypedError> {
        let kind = WorkerKind::for_request(req);
        if kind.zone() != self.cfg.zone {
            return Err(TypedError::new(ErrorCode::Unauthorized, request_tag(req)));
        }
        let Some(wcmd_orig) = self.cfg.worker(kind) else {
            return Err(TypedError::new(ErrorCode::Unsupported, request_tag(req)));
        };
        if kind.is_optional() && !is_executable_file(&wcmd_orig.program) {
            return Err(TypedError::new(ErrorCode::Unsupported, request_tag(req)));
        }
        let scratch = &self.cfg.scratch;
        let timeout = self.cfg.timeout;
        let mut wcmd_owned;
        let mut want_facts = None;
        let wcmd = if kind == WorkerKind::Kuna
            && let Some(slice) = t2_slice(req)
            && let path = facts_path(scratch, slice)
            && path.is_file()
            && !wcmd_orig.args.iter().any(|a| a == "--facts")
            && let Some(pos) = wcmd_orig.args.iter().position(|a| a == "--sample")
            && pos + 1 < wcmd_orig.args.len()
        {
            wcmd_owned = wcmd_orig.clone();
            wcmd_owned.args.insert(pos + 2, "--facts".into());
            wcmd_owned.args.insert(pos + 3, path.into_os_string());
            want_facts = Some(slice);
            &wcmd_owned
        } else {
            wcmd_orig
        };
        let cmd = match (&self.cfg.launch, kind.profile(), kind.child_profile()) {
            (Launch::Jail(j), Some(p), _) => {
                worker::build_command(wcmd, Some((j, p)), scratch, timeout)
            }
            (Launch::Jail(j), None, Some(child)) => {
                let mut launcher = wcmd.clone();
                launcher
                    .args
                    .extend(worker::child_jail_args(j, child, scratch, timeout));
                worker::build_command(&launcher, None, scratch, timeout)
            }
            _ => worker::build_command(wcmd, None, scratch, timeout),
        };
        let frame = req
            .encode_frame()
            .map_err(|e| TypedError::new(ErrorCode::InvalidRequest, frame::wire_error_detail(e)))?;
        let mismatch =
            |why| TypedError::new(ErrorCode::WorkerFailed, detail::pack(detail::MISMATCH, why));
        let resp = if kind.is_resident() {
            let evict =
                kind == WorkerKind::Native && matches!(req, WorkerRequest::AnalyzeT0T1 { .. });
            self.call_resident(kind, req, cmd, frame, &mismatch, want_facts, evict)?
        } else {
            let resp = worker::run(cmd, frame, self.cfg.timeout, self.cfg.max_response_bytes)?;
            check_response(req, &resp).map_err(mismatch)?;
            resp
        };
        if let WorkerRequest::AnalyzeT0T1 { slice_sha256, .. } = req
            && let WorkerResponse::T0T1Result(facts) = &resp
        {
            self.save_facts(*slice_sha256, facts);
        }
        Ok(resp)
    }

    fn save_facts(&self, slice: SliceSha256, facts: &lyse_proto::wire::T0T1Facts) {
        let Ok(encoded) = HandleFacts::from_t0t1(slice, facts).encode_frame() else {
            return;
        };
        if write_atomic(&facts_path(&self.cfg.scratch, slice), &encoded).is_ok() {
            self.facts_saved
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(slice);
        }
    }

    #[allow(clippy::too_many_arguments, reason = "one private call site")]
    fn call_resident(
        &self,
        kind: WorkerKind,
        req: &WorkerRequest,
        cmd: std::process::Command,
        frame: Vec<u8>,
        mismatch: &dyn Fn(u64) -> TypedError,
        want_facts: Option<SliceSha256>,
        evict: bool,
    ) -> Result<WorkerResponse, TypedError> {
        let timeout = self.cfg.timeout;
        let max = self.cfg.max_response_bytes;
        let deadline = Instant::now() + timeout;
        let mut slot = self.lock_resident(kind);
        let mut cmd = Some(cmd);
        let mut retried = false;
        if slot.as_ref().is_some_and(|r| r.facts != want_facts) {
            *slot = None;
        }
        loop {
            if slot.as_mut().is_some_and(|r| !r.worker.is_alive()) {
                *slot = None;
            }
            let reused = slot.is_some();
            let worker = match (slot.as_mut(), cmd.take()) {
                (Some(r), unused) => {
                    cmd = unused;
                    &mut r.worker
                }
                (None, Some(c)) => {
                    let worker = Resident::spawn(c, max)?;
                    &mut slot
                        .insert(Running {
                            worker,
                            facts: want_facts,
                        })
                        .worker
                }
                (None, None) => {
                    return Err(TypedError::new(
                        ErrorCode::WorkerFailed,
                        detail::pack(detail::SPAWN, 0),
                    ));
                }
            };
            match worker.exchange(frame.clone(), deadline, timeout, max) {
                Ok(resp) => {
                    if let Err(why) = check_response(req, &resp) {
                        *slot = None;
                        return Err(mismatch(why));
                    }
                    if evict {
                        *slot = None;
                    }
                    return Ok(resp);
                }
                Err(ExchangeError::ClosedBeforeResponse(_)) if reused && !retried => {
                    *slot = None;
                    retried = true;
                }
                Err(ExchangeError::ClosedBeforeResponse(e) | ExchangeError::Failed(e)) => {
                    *slot = None;
                    return Err(e);
                }
            }
        }
    }
}

pub fn check_response(req: &WorkerRequest, resp: &WorkerResponse) -> Result<(), u64> {
    use WorkerRequest as Q;
    use WorkerResponse as R;
    match (req, resp) {
        (_, R::Error(_)) => Ok(()),
        (Q::SliceScan { .. }, R::SliceTable { .. } | R::ZipContainerDetected) => Ok(()),
        (Q::InspectApk { .. } | Q::InspectIpa { .. }, R::MobileContainerResult(facts)) => {
            let want = if matches!(req, Q::InspectApk { .. }) {
                ContainerKind::Apk
            } else {
                ContainerKind::Ipa
            };
            if facts.kind != want {
                Err(mismatch::CONTAINER_KIND)
            } else {
                Ok(())
            }
        }
        (Q::ExtractContainerSlice { max_len, .. }, R::SliceChunk { bytes, .. }) => {
            if bytes.len() > *max_len as usize {
                Err(mismatch::CHUNK_LEN)
            } else {
                Ok(())
            }
        }
        (Q::AnalyzeT0T1 { .. }, R::T0T1Result(_)) => Ok(()),
        (Q::MechCheck { .. }, R::MechCheckResult(_)) => Ok(()),
        (
            Q::DecompileT2 { entry_va, .. } | Q::DecompileT3 { entry_va, .. },
            R::DecompileResult {
                entry_va: got,
                engine,
                ..
            },
        ) => {
            let want = if matches!(req, Q::DecompileT2 { .. }) {
                RenderEngine::Kuna
            } else {
                RenderEngine::Ghidra
            };
            if got != entry_va {
                Err(mismatch::ENTRY_VA)
            } else if *engine != want {
                Err(mismatch::ENGINE)
            } else {
                Ok(())
            }
        }
        (Q::DecompileT2Batch { entry_vas, .. }, R::DecompileBatchResult { engine, results }) => {
            if *engine != RenderEngine::Kuna {
                Err(mismatch::ENGINE)
            } else if results.len() != entry_vas.len()
                || results
                    .iter()
                    .zip(entry_vas)
                    .any(|(r, va)| r.entry_va != *va)
            {
                Err(mismatch::ENTRY_VA)
            } else {
                Ok(())
            }
        }
        (Q::SolveTransform(q), R::SolveTransform(r)) => {
            if r.answers(q) {
                Ok(())
            } else {
                Err(mismatch::SLEIGH_ANSWER)
            }
        }
        (Q::EvalFn(q), R::EvalFn(r)) => {
            if r.answers(q) {
                Ok(())
            } else {
                Err(mismatch::SLEIGH_ANSWER)
            }
        }
        (Q::VerifyCheck { nonce, .. }, R::TypedVerdict(v)) => {
            if v.nonce != *nonce {
                Err(mismatch::NONCE)
            } else {
                Ok(())
            }
        }
        _ => Err(mismatch::KIND),
    }
}

fn is_executable_file(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests;
