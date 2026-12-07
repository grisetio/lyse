//! Request routing and the serve loop.
//!
//! | Request | Worker | Profile | Zone |
//! |---|---|---|---|
//! | `SliceScan`, `AnalyzeT0T1`, `MechCheck` | `w-native` | `strict-rust` | 2A |
//! | `DecompileT2` | `w-kuna` | started directly; each `kuna` under `strict-rust` | 2A |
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

use std::io::{Read, Write};

use lyse_proto::manifest::RenderEngine;
use lyse_proto::wire::{
    ContainerKind, ErrorCode, TypedError, WireCodec, WorkerRequest, WorkerResponse,
};

use crate::config::{Config, Launch, WorkerKind, Zone, request_tag};
use crate::frame::{self, Incoming};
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
    /// `DecompileResult.entry_va` differs from the request.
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
#[derive(Clone, Debug)]
pub struct Supervisor {
    cfg: Config,
}

impl Supervisor {
    /// A supervisor for one host channel.
    pub fn new(cfg: Config) -> Self {
        Self { cfg }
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
        let Some(wcmd) = self.cfg.worker(kind) else {
            return Err(TypedError::new(ErrorCode::Unsupported, request_tag(req)));
        };
        let scratch = &self.cfg.scratch;
        let timeout = self.cfg.timeout;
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
        let resp = worker::run(cmd, frame, self.cfg.timeout, self.cfg.max_response_bytes)?;
        check_response(req, &resp).map_err(|why| {
            TypedError::new(ErrorCode::WorkerFailed, detail::pack(detail::MISMATCH, why))
        })?;
        Ok(resp)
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
