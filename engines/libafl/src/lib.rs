#![forbid(unsafe_code)]

pub mod corpus;
pub mod executor;
pub mod wire;

#[cfg(feature = "libafl-fuzz")]
pub mod fuzz;
#[cfg(feature = "libafl-fuzz")]
pub mod icicle;

use std::io::{self, Read, Write};
use std::time::Duration;

use lyse_proto::id::SliceSha256;
use lyse_proto::wire::{ErrorCode, TypedError};

use crate::corpus::DiskStore;
use crate::executor::{Driver, DriverConfig, Event, Target};
use crate::wire::{CampaignSpec, CampaignStats, FuzzRequest, FuzzResponse, LoopKind, MAX_MSG_LEN};

pub mod detail {
    pub const NONE: u64 = 0;
    pub const BACKEND_NOT_BUILT: u64 = 1;
    pub const SLEIGH_UNAVAILABLE: u64 = 2;
    pub const LOAD_FAILED: u64 = 3;
    pub const UNSUPPORTED_ARCH: u64 = 4;
    pub const ENTRY_UNMAPPED: u64 = 5;
    pub const LOOP_FAILED: u64 = 6;
    pub const STORE_FAILED: u64 = 7;
    pub const FRAME_TOO_LARGE: u64 = 8;
    pub const MALFORMED_FRAME: u64 = 9;
    pub const LOOP_NOT_BUILT: u64 = 10;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineError {
    BackendNotBuilt,
    SleighUnavailable,
    LoadFailed,
    UnsupportedArch,
    EntryUnmapped,
    LoopFailed,
    LoopNotBuilt,
}

pub fn engine_error(e: EngineError) -> TypedError {
    let (code, d) = match e {
        EngineError::BackendNotBuilt => (ErrorCode::TierUnavailable, detail::BACKEND_NOT_BUILT),
        EngineError::SleighUnavailable => (ErrorCode::TierUnavailable, detail::SLEIGH_UNAVAILABLE),
        EngineError::LoadFailed => (ErrorCode::WorkerFailed, detail::LOAD_FAILED),
        EngineError::UnsupportedArch => (ErrorCode::Unsupported, detail::UNSUPPORTED_ARCH),
        EngineError::EntryUnmapped => (ErrorCode::NotFound, detail::ENTRY_UNMAPPED),
        EngineError::LoopFailed => (ErrorCode::WorkerFailed, detail::LOOP_FAILED),
        EngineError::LoopNotBuilt => (ErrorCode::TierUnavailable, detail::LOOP_NOT_BUILT),
    };
    TypedError::new(code, d)
}

const fn err(code: ErrorCode, d: u64) -> FuzzResponse {
    FuzzResponse::Error(TypedError::new(code, d))
}

pub type TargetFactory = Box<dyn FnMut(&CampaignSpec) -> Result<Box<dyn Target>, EngineError>>;

pub struct Service {
    slice: SliceSha256,
    factory: TargetFactory,
    store: Option<DiskStore>,
}

impl Service {
    pub fn new(slice: SliceSha256, factory: TargetFactory, store: Option<DiskStore>) -> Self {
        Self {
            slice,
            factory,
            store,
        }
    }

    pub fn handle(
        &mut self,
        req: &FuzzRequest,
        out: &mut dyn FnMut(&FuzzResponse) -> io::Result<()>,
    ) -> io::Result<()> {
        let FuzzRequest::Campaign(spec) = req;
        if spec.slice_sha256 != self.slice {
            return out(&err(ErrorCode::SampleHashMismatch, detail::NONE));
        }
        if spec.loop_kind == LoopKind::LibAfl && !cfg!(feature = "libafl-fuzz") {
            return out(&FuzzResponse::Error(engine_error(
                EngineError::LoopNotBuilt,
            )));
        }
        let mut target = match (self.factory)(spec) {
            Ok(t) => t,
            Err(e) => return out(&FuzzResponse::Error(engine_error(e))),
        };

        let mut seeds = Vec::new();
        let mut rejected = 0u32;
        for id in &spec.seeds {
            match self
                .store
                .as_ref()
                .and_then(|s| s.get(id, spec.max_input_len))
            {
                Some(bytes) => seeds.push(bytes),
                None => rejected += 1,
            }
        }

        let mut io_err: Option<io::Error> = None;
        let mut sink = |e: Event| -> bool {
            let resp = match e {
                Event::Finding(f) => FuzzResponse::Finding(f),
                Event::Progress(s) => FuzzResponse::Progress(CampaignStats {
                    seeds_rejected: rejected,
                    ..s
                }),
            };
            match out(&resp) {
                Ok(()) => true,
                Err(e) => {
                    io_err = Some(e);
                    false
                }
            }
        };

        let result: Result<CampaignStats, EngineError> = match spec.loop_kind {
            LoopKind::Driver => {
                let driver = Driver::new(driver_config(spec));
                Ok(driver.run(&mut target, &seeds, self.store.clone(), &mut sink))
            }
            #[cfg(feature = "libafl-fuzz")]
            LoopKind::LibAfl => fuzz::run_libafl(
                &mut target,
                driver_config(spec),
                &seeds,
                self.store.clone(),
                &mut sink,
            ),
            #[cfg(not(feature = "libafl-fuzz"))]
            LoopKind::LibAfl => Err(EngineError::LoopNotBuilt),
        };
        drop(sink);
        if let Some(e) = io_err {
            return Err(e);
        }
        match result {
            Ok(mut stats) => {
                stats.seeds_rejected = rejected;
                out(&FuzzResponse::Done(stats))
            }
            Err(e) => out(&FuzzResponse::Error(engine_error(e))),
        }
    }
}

pub fn driver_config(spec: &CampaignSpec) -> DriverConfig {
    DriverConfig {
        entry_va: spec.entry_va,
        seed: spec.seed,
        max_execs: spec.max_execs,
        max_time: (spec.max_secs > 0).then(|| Duration::from_secs(u64::from(spec.max_secs))),
        max_input_len: spec.max_input_len as usize,
        max_findings: spec.max_findings,
        progress_every: spec.progress_every,
    }
}

pub enum Inbound {
    Request(Box<FuzzRequest>),
    Malformed,
    Oversized,
    Eof,
}

pub fn read_inbound<R: Read>(input: &mut R) -> io::Result<Inbound> {
    let mut len_buf = [0u8; 4];
    match input.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(Inbound::Eof),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_MSG_LEN {
        return Ok(Inbound::Oversized);
    }
    let mut payload = vec![0u8; len];
    input.read_exact(&mut payload)?;
    Ok(match FuzzRequest::decode_payload(&payload) {
        Ok(req) => Inbound::Request(Box::new(req)),
        Err(_) => Inbound::Malformed,
    })
}

pub fn write_response<W: Write>(w: &mut W, resp: &FuzzResponse) -> io::Result<()> {
    let bytes = resp
        .encode_frame()
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    w.write_all(&bytes)?;
    w.flush()
}

pub fn serve<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    svc: &mut Service,
) -> io::Result<()> {
    loop {
        match read_inbound(input)? {
            Inbound::Request(req) => {
                svc.handle(&req, &mut |r| write_response(output, r))?;
            }
            Inbound::Malformed => {
                write_response(
                    output,
                    &err(ErrorCode::InvalidRequest, detail::MALFORMED_FRAME),
                )?;
            }
            Inbound::Oversized => {
                write_response(
                    output,
                    &err(ErrorCode::SizeLimitExceeded, detail::FRAME_TOO_LARGE),
                )?;
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            Inbound::Eof => return Ok(()),
        }
    }
}
