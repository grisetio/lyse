#![forbid(unsafe_code)]

//! `lyse-engine-binja`: the Wave 2 Binary Ninja engine (docs/ARCHITECTURE.md
//! §8.2 T3, §9.4).
//!
//! Binary Ninja is provided and licensed by the user and is never bundled by
//! lyse. This crate is a read-only producer of closed `lyse-proto` facts
//! (NG-3):
//!
//! - [`backend`] opens a private copy of the sample or `.bndb` with the
//!   `binaryninja` crate (feature `binja-sdk`) and never writes to it.
//! - [`translate`] turns Binary Ninja's typed "Pseudo C" tokens, names, and
//!   strings into the closed token IR and canonical handles (INV-RED-1 to
//!   INV-RED-3).
//! - [`warp`] matches functions against a user-provided WARP signature file
//!   and exposes matched names only as allowlist indices.
//! - [`Service`] answers `WorkerRequest::AnalyzeT0T1` and
//!   `WorkerRequest::DecompileT3` with closed `WorkerResponse` frames, and
//!   every failure is a [`TypedError`] with a numeric detail (INV-RED-5).

pub mod backend;
pub mod translate;
pub mod warp;

use std::collections::HashMap;
use std::io::{self, Read, Write};

use lyse_proto::id::SliceSha256;
use lyse_proto::manifest::RenderEngine;
use lyse_proto::wire::{
    ErrorCode, MAX_FRAME_LEN, TypedError, WireCodec, WorkerRequest, WorkerResponse, write_frame,
};

use crate::backend::{Backend, BackendError, RawFacts};
use crate::translate::{PseudocodeOptions, SymbolTable, translate_facts, translate_pseudocode};
use crate::warp::{WarpIndex, WarpMatch, match_functions};

/// Engine label written into `DecompileResult`.
///
/// `lyse_proto::manifest::RenderEngine` has no Binary Ninja variant yet, so
/// results carry the T3 slot (`Ghidra`) until `lyse-proto` adds
/// `RenderEngine::Binja`. The host knows which worker it spawned, so this
/// label is informational.
pub const WIRE_ENGINE: RenderEngine = RenderEngine::Ghidra;

/// Numeric details carried in [`TypedError::detail`]. Numbers only.
pub mod detail {
    pub const NONE: u64 = 0;
    pub const SDK_NOT_BUILT: u64 = 1;
    pub const INIT_FAILED: u64 = 2;
    pub const OPEN_FAILED: u64 = 3;
    pub const NOT_FOUND: u64 = 5;
    pub const ENGINE_FAILED: u64 = 6;
    pub const FRAME_TOO_LARGE: u64 = 7;
    pub const MALFORMED_FRAME: u64 = 8;
}

/// Map a backend error to its closed wire form.
pub fn backend_error(e: BackendError) -> TypedError {
    let (code, d) = match e {
        BackendError::SdkNotBuilt => (ErrorCode::TierUnavailable, detail::SDK_NOT_BUILT),
        BackendError::InitFailed => (ErrorCode::TierUnavailable, detail::INIT_FAILED),
        BackendError::OpenFailed => (ErrorCode::WorkerFailed, detail::OPEN_FAILED),
        BackendError::NotFound => (ErrorCode::NotFound, detail::NOT_FOUND),
        BackendError::EngineFailed => (ErrorCode::WorkerFailed, detail::ENGINE_FAILED),
    };
    TypedError::new(code, d)
}

const fn err(code: ErrorCode, d: u64) -> WorkerResponse {
    WorkerResponse::Error(TypedError::new(code, d))
}

/// Opens the backend on first use, so a missing SDK or license costs nothing
/// until a request arrives.
pub type OpenFn = Box<dyn FnMut() -> Result<Box<dyn Backend>, BackendError>>;

#[derive(Debug, Clone, Copy)]
pub struct ServiceConfig {
    /// The slice this worker serves. Requests for any other slice fail.
    pub slice: SliceSha256,
    pub pseudocode: PseudocodeOptions,
    /// Most decompile results kept in memory.
    pub cache_capacity: usize,
}

impl ServiceConfig {
    pub fn new(slice: SliceSha256) -> Self {
        Self {
            slice,
            pseudocode: PseudocodeOptions::default(),
            cache_capacity: 256,
        }
    }
}

struct Facts {
    raw: RawFacts,
    warp: Vec<WarpMatch>,
    table: SymbolTable,
}

pub struct Service {
    cfg: ServiceConfig,
    open: OpenFn,
    warp: WarpIndex,
    backend: Option<Box<dyn Backend>>,
    /// A sticky open failure: the backend is never retried after it.
    open_error: Option<BackendError>,
    facts: Option<Facts>,
    cache: HashMap<u64, WorkerResponse>,
}

impl Service {
    /// `warp` may be empty; then no function is marked by WARP.
    pub fn new(cfg: ServiceConfig, open: OpenFn, warp: WarpIndex) -> Self {
        Self {
            cfg,
            open,
            warp,
            backend: None,
            open_error: None,
            facts: None,
            cache: HashMap::new(),
        }
    }

    fn backend(&mut self) -> Result<&mut Box<dyn Backend>, TypedError> {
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

    fn ensure_facts(&mut self) -> Result<(), TypedError> {
        if self.facts.is_none() {
            let raw = self.backend()?.facts().map_err(backend_error)?;
            let warp = match_functions(&raw, &self.warp);
            let table = SymbolTable::from_facts(&raw, &warp);
            self.facts = Some(Facts { raw, warp, table });
        }
        Ok(())
    }

    /// Answer one request. Never panics on hostile engine output.
    pub fn handle(&mut self, req: &WorkerRequest) -> WorkerResponse {
        match req {
            WorkerRequest::AnalyzeT0T1 { slice_sha256, .. } => self.analyze(slice_sha256),
            WorkerRequest::DecompileT3 {
                slice_sha256,
                entry_va,
            } => self.decompile(slice_sha256, *entry_va),
            _ => err(ErrorCode::Unsupported, detail::NONE),
        }
    }

    fn analyze(&mut self, slice: &SliceSha256) -> WorkerResponse {
        if slice != &self.cfg.slice {
            return err(ErrorCode::SampleHashMismatch, detail::NONE);
        }
        if let Err(e) = self.ensure_facts() {
            return WorkerResponse::Error(e);
        }
        let Some(f) = self.facts.as_ref() else {
            return err(ErrorCode::Internal, detail::NONE);
        };
        let (facts, _stats) = translate_facts(&f.raw, &f.warp);
        bounded(WorkerResponse::T0T1Result(Box::new(facts)))
    }

    fn decompile(&mut self, slice: &SliceSha256, entry_va: u64) -> WorkerResponse {
        if slice != &self.cfg.slice {
            return err(ErrorCode::SampleHashMismatch, detail::NONE);
        }
        if let Some(hit) = self.cache.get(&entry_va) {
            return hit.clone();
        }
        if let Err(e) = self.ensure_facts() {
            return WorkerResponse::Error(e);
        }
        let raw = match self.backend() {
            Ok(b) => b.decompile(entry_va),
            Err(e) => return WorkerResponse::Error(e),
        };
        let resp = match raw {
            Ok(p) if p.entry_va == entry_va => {
                let Some(f) = self.facts.as_ref() else {
                    return err(ErrorCode::Internal, detail::NONE);
                };
                let t = translate_pseudocode(&p, &f.table, self.cfg.pseudocode);
                bounded(WorkerResponse::DecompileResult {
                    entry_va,
                    engine: WIRE_ENGINE,
                    tokens: t.tokens,
                })
            }
            Ok(_) => err(ErrorCode::WorkerFailed, detail::ENGINE_FAILED),
            Err(e) => WorkerResponse::Error(backend_error(e)),
        };
        if self.cache.len() >= self.cfg.cache_capacity {
            self.cache.clear();
        }
        self.cache.insert(entry_va, resp.clone());
        resp
    }
}

/// Replace a response that cannot be framed (too large or invalid) with a
/// typed error, so the stream never carries a partial frame.
fn bounded(resp: WorkerResponse) -> WorkerResponse {
    match resp.encode_frame() {
        Ok(_) => resp,
        Err(_) => err(ErrorCode::SizeLimitExceeded, detail::FRAME_TOO_LARGE),
    }
}

/// One inbound frame.
pub enum Inbound {
    Request(Box<WorkerRequest>),
    /// The payload was read in full but does not decode. Framing is intact.
    Malformed,
    /// The length prefix exceeds the cap. Framing is lost; the caller stops.
    Oversized,
    Eof,
}

/// Read one length-prefixed frame. Unlike `lyse_proto::wire::read_frame`, an
/// oversized prefix is reported separately, because the stream cannot be
/// resynchronized after it.
pub fn read_inbound<R: Read>(input: &mut R) -> io::Result<Inbound> {
    let mut len_buf = [0u8; 4];
    match input.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(Inbound::Eof),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME_LEN {
        return Ok(Inbound::Oversized);
    }
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&len_buf);
    frame.resize(4 + len, 0);
    input.read_exact(&mut frame[4..])?;
    Ok(match WorkerRequest::decode_frame(&frame, MAX_FRAME_LEN) {
        Ok(req) => Inbound::Request(Box::new(req)),
        Err(_) => Inbound::Malformed,
    })
}

/// Serve framed `WorkerRequest`s from `input` until EOF, writing one framed
/// `WorkerResponse` per request to `output`, in order.
pub fn serve<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    svc: &mut Service,
) -> io::Result<()> {
    loop {
        let resp = match read_inbound(input)? {
            Inbound::Request(req) => svc.handle(&req),
            Inbound::Malformed => err(ErrorCode::InvalidRequest, detail::MALFORMED_FRAME),
            Inbound::Oversized => {
                write_frame(
                    output,
                    &err(ErrorCode::SizeLimitExceeded, detail::FRAME_TOO_LARGE),
                )?;
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            Inbound::Eof => return Ok(()),
        };
        write_frame(output, &resp)?;
    }
}
