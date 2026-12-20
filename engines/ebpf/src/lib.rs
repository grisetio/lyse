#![forbid(unsafe_code)]

#[cfg(all(feature = "aya-ebpf", not(target_os = "linux")))]
compile_error!(
    "the `aya-ebpf` feature needs a Linux target (eBPF and aya are Linux-only); \
     build without it on other hosts, where w-ebpf answers E_TIER_UNAVAILABLE"
);

pub mod events;
pub mod layout;
pub mod probe;
pub mod wire;

use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use lyse_proto::id::SliceSha256;
use lyse_proto::wire::{ErrorCode, TypedError};

use crate::probe::TracePlan;
use crate::wire::{Inbound, TraceRequest, TraceResponse, TraceStats, read_inbound, write_response};

pub mod detail {
    pub const NONE: u64 = 0;
    pub const BACKEND_NOT_BUILT: u64 = 1;
    pub const LOAD_FAILED: u64 = 2;
    pub const ATTACH_FAILED: u64 = 3;
    pub const MAP_FAILED: u64 = 4;
    pub const RING_FAILED: u64 = 5;
    pub const MALFORMED_FRAME: u64 = 6;
    pub const FRAME_TOO_LARGE: u64 = 7;
    pub const UNSUPPORTED_ARCH: u64 = 8;
    pub const PLAN_BASE: u64 = 100;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendError {
    NotBuilt,
    LoadFailed,
    AttachFailed,
    MapFailed,
    RingFailed,
    UnsupportedArch,
}

pub fn backend_error(e: BackendError) -> TypedError {
    let (code, d) = match e {
        BackendError::NotBuilt => (ErrorCode::TierUnavailable, detail::BACKEND_NOT_BUILT),
        BackendError::LoadFailed => (ErrorCode::WorkerFailed, detail::LOAD_FAILED),
        BackendError::AttachFailed => (ErrorCode::WorkerFailed, detail::ATTACH_FAILED),
        BackendError::MapFailed => (ErrorCode::WorkerFailed, detail::MAP_FAILED),
        BackendError::RingFailed => (ErrorCode::WorkerFailed, detail::RING_FAILED),
        BackendError::UnsupportedArch => (ErrorCode::Unsupported, detail::UNSUPPORTED_ARCH),
    };
    TypedError::new(code, d)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollStatus {
    Active,
    TargetExited,
}

pub trait TraceBackend {
    fn start(&mut self, plan: &TracePlan) -> Result<u16, BackendError>;
    fn poll(&mut self, out: &mut Vec<Vec<u8>>, max: usize) -> Result<PollStatus, BackendError>;
    fn stop(&mut self);
}

pub type OpenFn = Box<dyn FnMut() -> Result<Box<dyn TraceBackend>, BackendError>>;

#[derive(Debug, Clone)]
pub struct ServiceConfig {
    pub slice: SliceSha256,
    pub blob_dir: Option<PathBuf>,
    pub poll_batch: usize,
    pub idle_sleep: Duration,
}

impl ServiceConfig {
    pub fn new(slice: SliceSha256) -> Self {
        Self {
            slice,
            blob_dir: None,
            poll_batch: 256,
            idle_sleep: Duration::from_millis(5),
        }
    }
}

pub struct Service {
    cfg: ServiceConfig,
    open: OpenFn,
    backend: Option<Box<dyn TraceBackend>>,
    open_error: Option<BackendError>,
}

fn store_blob(dir: &std::path::Path, key: &lyse_proto::id::Sha256, bytes: &[u8]) -> bool {
    let path = dir.join(key.to_hex());
    if path.exists() {
        return true;
    }
    let tmp = dir.join(format!(".{}.tmp", key.to_hex()));
    fs::write(&tmp, bytes).is_ok() && fs::rename(&tmp, &path).is_ok()
}

impl Service {
    pub fn new(cfg: ServiceConfig, open: OpenFn) -> Self {
        Self {
            cfg,
            open,
            backend: None,
            open_error: None,
        }
    }

    fn backend(&mut self) -> Result<&mut Box<dyn TraceBackend>, TypedError> {
        if let Some(e) = self.open_error {
            return Err(backend_error(e));
        }
        if self.backend.is_none() {
            match (self.open)() {
                Ok(b) => self.backend = Some(b),
                Err(e) => {
                    self.open_error = Some(e);
                    return Err(backend_error(e));
                }
            }
        }
        self.backend
            .as_mut()
            .ok_or(TypedError::new(ErrorCode::Internal, detail::NONE))
    }

    pub fn run<W: Write>(&mut self, req: &TraceRequest, out: &mut W) -> io::Result<()> {
        let TraceRequest::Start { slice_sha256, plan } = req;
        if slice_sha256 != &self.cfg.slice {
            return write_response(
                out,
                &TraceResponse::Error(TypedError::new(ErrorCode::SampleHashMismatch, detail::NONE)),
            );
        }
        if let Err(e) = plan.validate() {
            return write_response(
                out,
                &TraceResponse::Error(TypedError::new(
                    ErrorCode::ValidationFailed,
                    detail::PLAN_BASE + e.detail(),
                )),
            );
        }
        let cfg = self.cfg.clone();
        let backend = match self.backend() {
            Ok(b) => b,
            Err(e) => return write_response(out, &TraceResponse::Error(e)),
        };
        let probes = match backend.start(plan) {
            Ok(n) => n,
            Err(e) => {
                backend.stop();
                return write_response(out, &TraceResponse::Error(backend_error(e)));
            }
        };
        write_response(out, &TraceResponse::Started { probes })?;

        let deadline = Instant::now() + Duration::from_secs(u64::from(plan.max_secs));
        let mut stats = TraceStats::default();
        let mut batch = Vec::new();
        loop {
            batch.clear();
            let status = match backend.poll(&mut batch, cfg.poll_batch.max(1)) {
                Ok(s) => s,
                Err(e) => {
                    backend.stop();
                    return write_response(out, &TraceResponse::Error(backend_error(e)));
                }
            };
            for rec in &batch {
                let decoded = match events::decode(rec, plan) {
                    Ok(d) => d,
                    Err(_) => {
                        stats.decode_errors += 1;
                        continue;
                    }
                };
                if stats.events >= u64::from(plan.max_events) {
                    stats.dropped += 1;
                    continue;
                }
                if let (Some(dir), Some(p)) = (&cfg.blob_dir, &decoded.event.payload)
                    && !store_blob(dir, &p.blob, decoded.payload)
                {
                    stats.blob_errors += 1;
                }
                let mut event = decoded.event;
                event.seq = stats.events;
                stats.events += 1;
                if let Err(e) = write_response(out, &TraceResponse::Event(Box::new(event))) {
                    backend.stop();
                    return Err(e);
                }
            }
            if stats.events >= u64::from(plan.max_events) {
                stats.hit_event_limit = true;
                break;
            }
            if status == PollStatus::TargetExited && batch.is_empty() {
                stats.target_exited = true;
                break;
            }
            if Instant::now() >= deadline {
                stats.timed_out = true;
                break;
            }
            if batch.is_empty() {
                std::thread::sleep(cfg.idle_sleep);
            }
        }
        backend.stop();
        write_response(out, &TraceResponse::Done(stats))
    }
}

pub fn serve<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    svc: &mut Service,
) -> io::Result<()> {
    loop {
        match read_inbound(input, TraceRequest::decode_payload)? {
            Inbound::Msg(req) => svc.run(&req, output)?,
            Inbound::Malformed => write_response(
                output,
                &TraceResponse::Error(TypedError::new(
                    ErrorCode::InvalidRequest,
                    detail::MALFORMED_FRAME,
                )),
            )?,
            Inbound::Oversized => {
                write_response(
                    output,
                    &TraceResponse::Error(TypedError::new(
                        ErrorCode::SizeLimitExceeded,
                        detail::FRAME_TOO_LARGE,
                    )),
                )?;
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            Inbound::Eof => return Ok(()),
        }
    }
}
