//! Request routing and the serve loop.
//!
//! | Request | Worker | Profile | Zone |
//! |---|---|---|---|
//! | `SliceScan`, `AnalyzeT0T1`, `MechCheck` | `w-native` (resident) | `strict-rust` | 2A |
//! | `DecompileT2`, `DecompileT2Batch` | `w-kuna` (resident) | started directly; each `kuna` under `strict-rust` | 2A |
//! | `DecompileT3` | `w-ghidra` | `jvm-decompiler` | 2A |
//! | `InspectApk`, `ExtractContainerSlice` of an APK | `w-dex` | `strict-rust` | 2A |
//! | `InspectIpa`, `ExtractContainerSlice` of an IPA | `w-apple` | `strict-rust` | 2A |
//! | `VerifyCheck` | `w-verify` | own jails (INV-2B-5) | 2B |
//!
//! A request for the other zone is refused with `Unauthorized` and never
//! reaches a worker. Zone 2B answers exactly one frame and then ends the
//! session (INV-2B-1). Every reply is one closed `WorkerResponse`; worker
//! bytes reach the host only after they decode under the closed schema and
//! answer the request that was sent.
//!
//! Every worker is a fresh process per request except `w-native` and
//! `w-kuna`, which stay resident for the life of the VM
//! ([`WorkerKind::is_resident`], [`crate::resident`]). Each starts on its
//! first request, serves the next ones over the same pipes, is replaced after
//! any failure, and is shut down when the supervisor is dropped. Each kind has
//! its own slot and lock, so a long T2 request never delays a T0/T1 one.

use std::io::{Read, Write};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use lyse_proto::manifest::RenderEngine;
use lyse_proto::wire::{
    ContainerKind, ErrorCode, TypedError, WireCodec, WorkerRequest, WorkerResponse,
};

use crate::config::{Config, Launch, WorkerKind, Zone, request_tag};
use crate::frame::{self, Incoming};
use crate::resident::{ExchangeError, Resident};
use crate::worker::{self, detail};

/// Why [`Supervisor::serve`] returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServeEnd {
    /// The host closed the channel.
    HostClosed,
    /// Zone 2B answered its one frame (INV-2B-1).
    SingleShotDone,
    /// The host sent a frame that cannot be resynchronized (oversized).
    ProtocolError,
    /// Writing a response failed.
    WriteFailed,
}

/// `detail::MISMATCH` reasons.
pub mod mismatch {
    /// The response variant does not answer the request kind.
    pub const KIND: u64 = 1;
    /// `DecompileResult.entry_va` differs from the request, or
    /// `DecompileBatchResult` does not answer each requested VA in order.
    pub const ENTRY_VA: u64 = 2;
    /// `DecompileResult.engine` is not the engine of the tier.
    pub const ENGINE: u64 = 3;
    /// `TypedVerdict.nonce` does not echo the request nonce (INV-2B-2).
    pub const NONCE: u64 = 4;
    /// `MobileContainerResult.kind` is not the container kind of the request.
    pub const CONTAINER_KIND: u64 = 5;
    /// `SliceChunk.bytes` is longer than the request's `max_len`.
    pub const CHUNK_LEN: u64 = 6;
}

/// The guest supervisor.
///
/// Dropping it shuts down the resident workers that are running.
#[derive(Debug)]
pub struct Supervisor {
    cfg: Config,
    /// The resident worker of each kind ([`WorkerKind::index`]), once a
    /// request started it.
    resident: [Mutex<Option<Resident>>; WorkerKind::ALL.len()],
}

impl Supervisor {
    /// A supervisor for one host channel.
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            resident: std::array::from_fn(|_| Mutex::new(None)),
        }
    }

    /// The process ID of the running resident worker of `kind`, if any.
    pub fn resident_pid(&self, kind: WorkerKind) -> Option<i32> {
        self.lock_resident(kind).as_ref().map(Resident::pid)
    }

    fn lock_resident(&self, kind: WorkerKind) -> MutexGuard<'_, Option<Resident>> {
        self.resident[kind.index()]
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// The configuration.
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Serve requests until the host closes the channel, or until the single
    /// Zone 2B frame is answered.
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

    /// Answer one decoded request.
    pub fn handle(&self, req: &WorkerRequest) -> WorkerResponse {
        match self.try_handle(req) {
            Ok(r) => r,
            Err(e) => WorkerResponse::Error(e),
        }
    }

    fn try_handle(&self, req: &WorkerRequest) -> Result<WorkerResponse, TypedError> {
        let kind = WorkerKind::for_request(req);
        if kind.zone() != self.cfg.zone {
            // Zone 2A never runs a verifier job; Zone 2B never runs analysis.
            return Err(TypedError::new(ErrorCode::Unauthorized, request_tag(req)));
        }
        let Some(wcmd_orig) = self.cfg.worker(kind) else {
            return Err(TypedError::new(ErrorCode::Unsupported, request_tag(req)));
        };
        let scratch = &self.cfg.scratch;
        let timeout = self.cfg.timeout;
        // Pass the saved T0/T1 facts frame to `w-kuna` so its HandleIndex resolves
        // string literals, imports, and function symbols to real `facts.db` handles.
        let mut wcmd_owned;
        let wcmd = if kind == WorkerKind::Kuna {
            let facts_path = scratch.join("t0t1.facts");
            if facts_path.is_file()
                && !wcmd_orig.args.iter().any(|a| a == "--facts")
                && let Some(pos) = wcmd_orig.args.iter().position(|a| a == "--sample")
                && pos + 1 < wcmd_orig.args.len()
            {
                wcmd_owned = wcmd_orig.clone();
                wcmd_owned.args.insert(pos + 2, "--facts".into());
                wcmd_owned.args.insert(pos + 3, facts_path.into_os_string());
                &wcmd_owned
            } else {
                wcmd_orig
            }
        } else {
            wcmd_orig
        };
        let cmd = match (&self.cfg.launch, kind.profile(), kind.child_profile()) {
            (Launch::Jail(j), Some(p), _) => {
                worker::build_command(wcmd, Some((j, p)), scratch, timeout)
            }
            // A jail launcher: started directly, told which jail its own
            // children run in (INV-2A-5).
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
            self.call_resident(kind, req, cmd, frame, &mismatch)?
        } else {
            let resp = worker::run(cmd, frame, self.cfg.timeout, self.cfg.max_response_bytes)?;
            check_response(req, &resp).map_err(mismatch)?;
            resp
        };
        if matches!(req, WorkerRequest::AnalyzeT0T1 { .. })
            && matches!(resp, WorkerResponse::T0T1Result(_))
            && let Ok(encoded) = resp.encode_frame()
        {
            let tmp = scratch.join("t0t1.facts.tmp");
            let dst = scratch.join("t0t1.facts");
            if std::fs::write(&tmp, &encoded).is_ok() {
                let _ = std::fs::rename(&tmp, &dst);
            }
        }
        Ok(resp)
    }

    /// Answer `req` on the resident worker, starting it with `cmd` when none
    /// is running. A worker that fails in any way is dropped (and so killed);
    /// the next request starts a fresh one.
    fn call_resident(
        &self,
        kind: WorkerKind,
        req: &WorkerRequest,
        cmd: std::process::Command,
        frame: Vec<u8>,
        mismatch: &dyn Fn(u64) -> TypedError,
    ) -> Result<WorkerResponse, TypedError> {
        let timeout = self.cfg.timeout;
        let max = self.cfg.max_response_bytes;
        let deadline = Instant::now() + timeout;
        let mut slot = self.lock_resident(kind);
        // `cmd` starts at most one worker per request. A second attempt
        // happens only after a reused worker turned out to have exited before
        // it saw this request; the first attempt then did not use `cmd`.
        let mut cmd = Some(cmd);
        let mut retried = false;
        loop {
            if slot.as_mut().is_some_and(|r| !r.is_alive()) {
                *slot = None;
            }
            let reused = slot.is_some();
            let worker = match (slot.as_mut(), cmd.take()) {
                (Some(w), unused) => {
                    cmd = unused;
                    w
                }
                (None, Some(c)) => slot.insert(Resident::spawn(c, max)?),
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

/// Check that a decoded worker response answers `req`. Typed errors from the
/// worker always pass.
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
        (Q::VerifyCheck { nonce, .. }, R::TypedVerdict(v)) => {
            // Only the nonce binds a verdict to its request (INV-2B-2).
            if v.nonce != *nonce {
                Err(mismatch::NONCE)
            } else {
                Ok(())
            }
        }
        _ => Err(mismatch::KIND),
    }
}

#[cfg(test)]
mod tests;
