//! `WorkerRequest` to `WorkerResponse` for T3, with lazy (re)spawn of the
//! headless Ghidra session.
//!
//! Every response is built from closed values: translated tokens, or a
//! [`TypedError`] with a numeric detail from [`detail`] (INV-RED-5).

use std::io::{self, Read, Write};
use std::sync::mpsc;
use std::thread;

use lyse_proto::id::SliceSha256;
use lyse_proto::manifest::RenderEngine;
use lyse_proto::wire::{
    ErrorCode, MAX_FRAME_LEN, TypedError, WorkerRequest, WorkerResponse, read_frame, write_frame,
};

use crate::launch::{self, LaunchConfig, ScratchDir};
use crate::queue::{ResultCache, WorkQueue};
use crate::rpc::{ChildSpec, Limits, RemoteError, RpcError, RpcSession};
use crate::translate::{AddrMap, translate_result};

/// Numeric details carried in [`TypedError::detail`].
pub mod detail {
    pub const NONE: u64 = 0;
    pub const SPAWN_FAILED: u64 = 1;
    pub const STARTUP_TIMEOUT: u64 = 2;
    pub const CHILD_EXITED: u64 = 3;
    pub const HARD_TIMEOUT: u64 = 4;
    pub const ENGINE_TIMEOUT: u64 = 5;
    pub const IO: u64 = 6;
    pub const PROTOCOL: u64 = 7;
    pub const ENGINE_FAILED: u64 = 8;
    pub const BAD_REQUEST: u64 = 9;
    pub const TOO_LARGE: u64 = 10;
    pub const NOT_FOUND: u64 = 11;
    pub const SCRATCH_FAILED: u64 = 12;
    pub const RESULT_MALFORMED: u64 = 13;
}

/// What a spawn hook returns: the child to run and its scratch directory.
pub struct Spawn {
    pub spec: ChildSpec,
    pub scratch: Option<ScratchDir>,
}

/// Builds the child for a given session nonce.
pub type SpawnFn = Box<dyn FnMut(&str) -> io::Result<Spawn> + Send>;

/// Production spawn hook: headless Ghidra in a fresh scratch project.
pub fn ghidra_spawner(cfg: LaunchConfig) -> SpawnFn {
    Box::new(move |nonce: &str| {
        let scratch = ScratchDir::create(&cfg.scratch_root, nonce)?;
        let spec = match launch::stage_sample(&cfg.sample, scratch.path())? {
            None => launch::child_spec(&cfg, scratch.path(), nonce),
            Some(staged) => {
                let cfg = LaunchConfig {
                    sample: staged,
                    ..cfg.clone()
                };
                launch::child_spec(&cfg, scratch.path(), nonce)
            }
        };
        Ok(Spawn {
            spec,
            scratch: Some(scratch),
        })
    })
}

#[derive(Debug, Clone, Copy)]
pub struct ServiceConfig {
    /// The slice this worker serves. Requests for any other slice fail.
    pub slice: SliceSha256,
    /// The image base lyse uses for this slice. `None` trusts Ghidra's.
    pub link_base: Option<u64>,
    /// Per-function engine timeout sent to `DecompInterface`.
    pub timeout_s: u32,
    pub limits: Limits,
    /// Consecutive failed spawns before T3 reports itself unavailable.
    pub max_spawn_failures: u32,
    pub cache_capacity: usize,
}

impl ServiceConfig {
    pub fn new(slice: SliceSha256) -> Self {
        Self {
            slice,
            link_base: None,
            timeout_s: 30,
            limits: Limits::default(),
            max_spawn_failures: 3,
            cache_capacity: 256,
        }
    }
}

pub struct Service {
    cfg: ServiceConfig,
    spawn: SpawnFn,
    session: Option<(RpcSession, AddrMap)>,
    spawn_failures: u32,
    spawns: u32,
    cache: ResultCache,
}

const fn err(code: ErrorCode, d: u64) -> WorkerResponse {
    WorkerResponse::Error(TypedError::new(code, d))
}

impl Service {
    pub fn new(cfg: ServiceConfig, spawn: SpawnFn) -> Self {
        Self {
            cache: ResultCache::new(cfg.cache_capacity),
            cfg,
            spawn,
            session: None,
            spawn_failures: 0,
            spawns: 0,
        }
    }

    /// Number of child processes started so far.
    pub fn spawn_count(&self) -> u32 {
        self.spawns
    }

    pub fn has_session(&self) -> bool {
        self.session.is_some()
    }

    /// Answer one request. Never panics on hostile engine output.
    pub fn handle(&mut self, req: &WorkerRequest) -> WorkerResponse {
        match req {
            WorkerRequest::DecompileT3 {
                slice_sha256,
                entry_va,
            } => self.decompile(slice_sha256, *entry_va),
            _ => err(ErrorCode::Unsupported, detail::NONE),
        }
    }

    fn decompile(&mut self, slice: &SliceSha256, entry_va: u64) -> WorkerResponse {
        if slice != &self.cfg.slice {
            return err(ErrorCode::SampleHashMismatch, detail::NONE);
        }
        if let Some(hit) = self.cache.get(slice.as_bytes(), entry_va) {
            return hit.clone();
        }
        if let Err(e) = self.ensure_session() {
            return WorkerResponse::Error(e);
        }
        let Some((session, map)) = self.session.as_mut() else {
            return err(ErrorCode::Internal, detail::NONE);
        };
        let map = *map;
        let ghidra_va = map.to_ghidra(entry_va);
        let resp = match session.decompile(ghidra_va, self.cfg.timeout_s) {
            Ok(result) => match translate_result(&result, ghidra_va, map) {
                Ok(t) => WorkerResponse::DecompileResult {
                    entry_va: t.entry_va,
                    engine: RenderEngine::Ghidra,
                    tokens: t.tokens,
                },
                Err(_) => err(ErrorCode::WorkerFailed, detail::RESULT_MALFORMED),
            },
            Err(e) => {
                if e.is_fatal() {
                    // Kill now; the next request respawns.
                    self.session = None;
                }
                return rpc_error(e);
            }
        };
        self.cache.insert(*slice.as_bytes(), entry_va, resp.clone());
        resp
    }

    fn ensure_session(&mut self) -> Result<(), TypedError> {
        if let Some((s, _)) = self.session.as_mut() {
            if s.is_alive() {
                return Ok(());
            }
            self.session = None;
        }
        if self.spawn_failures >= self.cfg.max_spawn_failures {
            return Err(TypedError::new(
                ErrorCode::TierUnavailable,
                u64::from(self.spawn_failures),
            ));
        }
        let nonce = launch::new_nonce();
        let spawn = match (self.spawn)(&nonce) {
            Ok(s) => s,
            Err(_) => {
                self.spawn_failures += 1;
                return Err(TypedError::new(
                    ErrorCode::WorkerFailed,
                    detail::SCRATCH_FAILED,
                ));
            }
        };
        self.spawns += 1;
        match RpcSession::spawn(&spawn.spec, &nonce, self.cfg.limits, spawn.scratch) {
            Ok(s) => {
                let delta = match self.cfg.link_base {
                    Some(base) => s.ready().image_base.wrapping_sub(base),
                    None => 0,
                };
                self.spawn_failures = 0;
                self.session = Some((s, AddrMap { delta }));
                Ok(())
            }
            Err(e) => {
                self.spawn_failures += 1;
                Err(rpc_typed_error(e))
            }
        }
    }

    /// Cleanly stop the child, if any.
    pub fn shutdown(&mut self) {
        if let Some((s, _)) = self.session.take() {
            s.shutdown();
        }
    }
}

fn rpc_error(e: RpcError) -> WorkerResponse {
    WorkerResponse::Error(rpc_typed_error(e))
}

fn rpc_typed_error(e: RpcError) -> TypedError {
    let err = TypedError::new;
    match e {
        RpcError::Spawn => err(ErrorCode::WorkerFailed, detail::SPAWN_FAILED),
        RpcError::StartupTimeout => err(ErrorCode::Timeout, detail::STARTUP_TIMEOUT),
        RpcError::ChildExited => err(ErrorCode::WorkerFailed, detail::CHILD_EXITED),
        RpcError::CallTimeout => err(ErrorCode::Timeout, detail::HARD_TIMEOUT),
        RpcError::Io => err(ErrorCode::WorkerFailed, detail::IO),
        RpcError::Protocol => err(ErrorCode::WorkerFailed, detail::PROTOCOL),
        RpcError::Remote(r) => match r {
            RemoteError::Timeout => err(ErrorCode::Timeout, detail::ENGINE_TIMEOUT),
            RemoteError::NotFound => err(ErrorCode::NotFound, detail::NOT_FOUND),
            RemoteError::Failed => err(ErrorCode::WorkerFailed, detail::ENGINE_FAILED),
            RemoteError::TooLarge => err(ErrorCode::SizeLimitExceeded, detail::TOO_LARGE),
            RemoteError::BadRequest => err(ErrorCode::WorkerFailed, detail::BAD_REQUEST),
        },
    }
}

enum Job {
    Request(Box<WorkerRequest>),
    Malformed,
}

/// Serve framed `WorkerRequest`s from `input` until EOF, writing one framed
/// `WorkerResponse` per request to `output` in request order. A reader thread
/// keeps accepting pipelined requests while a decompile runs, so `lysed` can
/// hand over its whole centrality-ordered list at once.
pub fn serve<R, W>(input: R, output: &mut W, service: &mut Service) -> io::Result<()>
where
    R: Read + Send + 'static,
    W: Write,
{
    let (tx, rx) = mpsc::channel::<Job>();
    thread::Builder::new()
        .name("w-ghidra-requests".into())
        .spawn(move || {
            let mut input = input;
            loop {
                let job = match read_frame::<_, WorkerRequest>(&mut input, MAX_FRAME_LEN) {
                    Ok(req) => Job::Request(Box::new(req)),
                    // The length prefix was honored, so framing is intact.
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => Job::Malformed,
                    Err(_) => return,
                };
                if tx.send(job).is_err() {
                    return;
                }
            }
        })?;

    let mut queue: WorkQueue<Job> = WorkQueue::new();
    let mut open = true;
    let result = loop {
        if queue.is_empty() {
            if !open {
                break Ok(());
            }
            match rx.recv() {
                Ok(job) => queue.push(job),
                Err(_) => break Ok(()),
            }
        }
        // Take everything already pipelined, keeping its order.
        loop {
            match rx.try_recv() {
                Ok(job) => queue.push(job),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    open = false;
                    break;
                }
            }
        }
        let Some(job) = queue.pop() else { continue };
        let resp = match job {
            Job::Request(req) => service.handle(&req),
            Job::Malformed => err(ErrorCode::InvalidRequest, detail::NONE),
        };
        if let Err(e) = write_frame(output, &resp) {
            break Err(e);
        }
    };
    service.shutdown();
    result
}
