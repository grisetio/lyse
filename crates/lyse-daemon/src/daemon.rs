#![forbid(unsafe_code)]

//! Core Zone 1B daemon (`LyseDaemon`): fast `lysed.sock` accept loop (`G-ACK <= 15 ms`),
//! durable job execution (`INV-JOB-1`, `INV-JOB-2`), §8.2 engine routing, `trustd.sock`
//! forwarding, and background T3 scheduler + idle VM eviction.

use std::collections::HashMap;
use std::fs::{self, Permissions};
use std::io::{self, Read};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use lyse_proto::attest::{CheckMode, Verdict};
use lyse_proto::caps::{
    CapabilityKey, CapabilityMatrix, DegradedReason, HostOsIsa, Operation, SupportLevel,
    TargetFormatIsa,
};
use lyse_proto::claim::{ClaimKind, SubmittableClaimTier};
use lyse_proto::id::{
    BinarySha256, FnContentHash, FnHashAlg, FnId, JobId, JobKind, Sha256, SliceId, SliceSha256,
    job_key,
};
use lyse_proto::manifest::{FnRenderKind, RenderEngine};
use lyse_proto::scm::recv_with_fd;
use lyse_proto::wire::{
    ContainerKind, DaemonRequest, DaemonResponse, ErrorCode, EvalFnRequest, MAX_FRAME_LEN,
    MAX_SLICE_CHUNK_BYTES, MobileContainerFacts, RunTraceResponse, SliceRecord,
    SolveTransformRequest, SubmitClaimRequest, TraceBackendKind, TransferClaimsDaemonResponse,
    TransferClaimsRequest, TransferFnEntry, TrustRequest, TrustResponse, TypedError, WireCodec,
    WorkerRequest, WorkerResponse, Zone3TraceRequest, read_frame, write_frame,
};

use lyse_vmm::zone3::Zone3Refusal;

use crate::claims_reader::{load_claims_overlay, lookup_claim_target, wait_for_claims_seq};
use crate::facts::{DEFAULT_FACTS_PUBLISH_INTERVAL, WorkspaceStore};
use crate::jobs::{
    DEFAULT_JOBS_PUBLISH_INTERVAL, JobPayload, JobStore, PRIORITY_BACKGROUND,
    PRIORITY_BACKGROUND_T2, PRIORITY_INTERACTIVE, QueuedJob,
};
use crate::samples::{DEFAULT_MAX_SAMPLE_BYTES, SampleStore};
use crate::util::{ensure_dir_mode, fill_random, is_regular_file_fd, poll_listener_readable};
use crate::zone2a::{Zone2ATransport, publish_caps_tsv};
use crate::zone3::{TraceContext, TraceRefused, Zone3Service, image_base_from_facts};

/// Runtime configuration for [`LyseDaemon`].
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub state_dir: PathBuf,
    pub sock_path: PathBuf,
    pub trust_sock_path: PathBuf,
    pub max_sample_bytes: u64,
    pub worker_threads: usize,
    pub jobs_publish_interval: Duration,
    pub facts_publish_interval: Duration,
    pub enable_background_t3: bool,
    /// When `true` (default), claim writes re-render already-cached `fn/` files for affected
    /// functions at the new generation `G` before marking the claim job `done`.
    /// Set to `false` only in tests that want to observe a pure miss on old `fn/` files.
    pub rerender_cached_fn_on_claim: bool,
    pub claims_sync_timeout: Duration,
    /// Zone 3 trace service (`lyse run`, §5.7). `None` loads `<state>/zone3/zone3.conf`
    /// at start; without that file every `RunTrace` is `unsupported`.
    pub zone3: Option<Arc<Zone3Service>>,
    /// Background T2 warm-up (`lysed --bg-t2`): after `AnalyzeT0T1`, queue
    /// [`BG_T2_BATCH`]-function `DecompileT2Batch` jobs for up to [`BG_T2_MAX_FNS`]
    /// application functions, run only while no foreground job is queued or running.
    /// Default `false`, so a cold `lyse view` miss stays a miss.
    pub bg_t2: bool,
    /// Concrete `w-sleigh` micro-emulation (`EvalFn`, §8.1 `eval-fn`): `lysed --enable-eval`
    /// or `LYSE_ENABLE_EVAL=1`. Default `false`, so a strict static-only daemon answers
    /// every `EvalFn` `unsupported`. `SolveTransform` never needs it.
    pub enable_eval: bool,
}

/// Functions per background T2 warm-up job.
pub const BG_T2_BATCH: usize = 8;

/// Application functions warmed by background T2 per opened slice.
pub const BG_T2_MAX_FNS: usize = 48;

/// Upper bound on one `WaitJob` block.
pub const MAX_WAIT_JOB_SECS: u32 = 3600;

/// Application functions decompiled by one opt-in `Preanalyze` job (`lyse open
/// --preanalyze`). Bounds the job's run time; already-cached functions are not counted,
/// so a repeated `Preanalyze` continues where the last one stopped.
pub const PREANALYZE_MAX_FNS: usize = 16_384;

/// Functions per `DecompileT2Batch` round trip inside a `Preanalyze` job. Larger than
/// [`BG_T2_BATCH`] because the user asked for the whole binary, so fewer published
/// generations matter more than the latency a concurrent view miss sees.
pub const PREANALYZE_BATCH: usize = lyse_proto::wire::MAX_T2_BATCH_VAS;

impl DaemonConfig {
    pub fn new(state_dir: PathBuf) -> Self {
        let sock_path = state_dir.join("run").join("lysed.sock");
        let trust_sock_path = state_dir.join("run").join("trustd.sock");
        Self {
            state_dir,
            sock_path,
            trust_sock_path,
            max_sample_bytes: DEFAULT_MAX_SAMPLE_BYTES,
            worker_threads: 4,
            jobs_publish_interval: DEFAULT_JOBS_PUBLISH_INTERVAL,
            facts_publish_interval: DEFAULT_FACTS_PUBLISH_INTERVAL,
            enable_background_t3: true,
            rerender_cached_fn_on_claim: true,
            claims_sync_timeout: Duration::from_secs(5),
            zone3: None,
            bg_t2: false,
            enable_eval: false,
        }
    }

    pub fn claims_db_path(&self) -> PathBuf {
        self.state_dir.join("trust-pub").join("claims.db")
    }
}

struct SharedState {
    config: DaemonConfig,
    caps: CapabilityMatrix,
    jobs: Mutex<JobStore>,
    /// Serializes `pub/jobs.db` staging and `finalize()` (`fsync`+`rename`) outside `jobs`
    /// so concurrent publishers never overwrite newer snapshots with older ones and
    /// `wait_job` always observes the finalized snapshot. Lock order: `jobs_publish_lock` -> `jobs`.
    jobs_publish_lock: Mutex<()>,
    samples: SampleStore,
    workspaces: Mutex<HashMap<SliceSha256, Arc<Mutex<WorkspaceStore>>>>,
    pending_open_fds: Mutex<HashMap<JobId, OwnedFd>>,
    transport: Arc<dyn Zone2ATransport>,
    zone3: Arc<Zone3Service>,
    work_notify: (Mutex<u64>, Condvar),
    /// `WaitJob` waiters keyed by job; the flag is set and the `Condvar` notified when
    /// the job reaches `done`, `failed`, or `canceled`.
    job_waiters: Mutex<HashMap<JobId, JobWaiter>>,
    shutdown: AtomicBool,
}

type JobWaiter = Arc<(Mutex<bool>, Condvar)>;

/// Decompiler route for one `FnRenderKind::C` view (see [`SharedState::c_route`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CRoute {
    /// T2 (`w-kuna`). With `t3_fallback`, a T2 error, timeout, or empty token stream
    /// retries on T3 (`w-ghidra`); the T2 result stands when T3 also fails.
    T2 { t3_fallback: bool },
    /// The row has no T2 engine (`decomp-fast` unsupported): T3 only.
    T3Only,
}

fn current_host_os_isa() -> Option<HostOsIsa> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        Some(HostOsIsa::MacosArm64)
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        Some(HostOsIsa::LinuxArm64)
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        Some(HostOsIsa::LinuxX86_64)
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "x86_64"),
    )))]
    {
        None
    }
}

impl SharedState {
    fn wake_workers(&self) {
        let (lock, cvar) = &self.work_notify;
        if let Ok(mut seq) = lock.lock() {
            *seq = seq.wrapping_add(1);
            cvar.notify_all();
        }
    }

    /// Wake every `WaitJob` blocked on `job_id`. Call after the job's terminal state is
    /// committed to `jobs.db`.
    fn notify_job_terminal(&self, job_id: JobId) {
        let waiter = self
            .job_waiters
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&job_id));
        if let Some(w) = waiter {
            let (lock, cvar) = &*w;
            if let Ok(mut done) = lock.lock() {
                *done = true;
            }
            cvar.notify_all();
        }
    }

    fn get_or_open_workspace(
        &self,
        slice_sha256: SliceSha256,
    ) -> Result<Arc<Mutex<WorkspaceStore>>, TypedError> {
        let mut map = self
            .workspaces
            .lock()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 100))?;
        if let Some(ws) = map.get(&slice_sha256) {
            return Ok(Arc::clone(ws));
        }
        let store = WorkspaceStore::open(
            &self.config.state_dir,
            slice_sha256,
            self.config.facts_publish_interval,
        )
        .map_err(|_| TypedError::new(ErrorCode::Internal, 101))?;
        let arc = Arc::new(Mutex::new(store));
        map.insert(slice_sha256, Arc::clone(&arc));
        Ok(arc)
    }

    fn workspace_exists_on_disk(&self, slice_sha256: SliceSha256) -> bool {
        self.config
            .state_dir
            .join("daemon")
            .join("ws")
            .join(slice_sha256.to_string())
            .join("facts.db")
            .is_file()
    }

    /// Return the cached [`TargetFormatIsa`] of an existing workspace without creating one.
    fn workspace_target_format(&self, slice_sha256: SliceSha256) -> Option<TargetFormatIsa> {
        if !self.workspace_exists_on_disk(slice_sha256) {
            return None;
        }
        let ws_arc = self.get_or_open_workspace(slice_sha256).ok()?;
        let ws = ws_arc.lock().ok()?;
        ws.target_format()
    }

    /// Return the originating mobile container `(kind, binary_sha256)` of an existing workspace
    /// without creating one.
    fn workspace_container_info(
        &self,
        slice_sha256: SliceSha256,
    ) -> Option<(ContainerKind, BinarySha256)> {
        if !self.workspace_exists_on_disk(slice_sha256) {
            return None;
        }
        let ws_arc = self.get_or_open_workspace(slice_sha256).ok()?;
        let ws = ws_arc.lock().ok()?;
        ws.container_info().ok().flatten()
    }

    /// Return `(slice_basename_sha256, container_package_sha256)` of an existing workspace
    /// without creating one.
    fn workspace_mobile_trace_hashes(
        &self,
        slice_sha256: SliceSha256,
    ) -> (Option<Sha256>, Option<Sha256>) {
        if !self.workspace_exists_on_disk(slice_sha256) {
            return (None, None);
        }
        let Ok(ws_arc) = self.get_or_open_workspace(slice_sha256) else {
            return (None, None);
        };
        let Ok(ws) = ws_arc.lock() else {
            return (None, None);
        };
        let basename = ws.slice_basename_sha256().ok().flatten();
        let pkg = ws.container_package_sha256().ok().flatten();
        (basename, pkg)
    }

    /// Enforce the effective [`CapabilityMatrix`] derived from `Sandbox::prove()` at startup
    /// (`INV-TIER-1`, `INV-OUT-3`, §8.1).
    ///
    /// When `target` is known, checks that exact `(host, guest, target, op)` cell.
    /// When `target` is not yet known (e.g. `Open`), checks whether any target on this
    /// host/guest supports `op` (so an empty matrix from an unproven tier rejects everything).
    fn check_capability(
        &self,
        op: Operation,
        target: Option<TargetFormatIsa>,
    ) -> Result<(), Vec<DegradedReason>> {
        let Some(host) = current_host_os_isa() else {
            return Err(Vec::new());
        };
        let guest = host.default_guest();

        if let Some(t) = target {
            let cell = self.caps.lookup(CapabilityKey {
                host,
                guest,
                target: t,
                op,
            });
            if cell.level == SupportLevel::Unsupported {
                return Err(cell.reasons);
            }
            return Ok(());
        }

        for t in TargetFormatIsa::ALL {
            let cell = self.caps.lookup(CapabilityKey {
                host,
                guest,
                target: t,
                op,
            });
            if cell.level != SupportLevel::Unsupported {
                return Ok(());
            }
        }
        Err(Vec::new())
    }

    /// T3 (`w-ghidra`) may be used without an explicit request: background T3 and the
    /// automatic `T2 -> T3` view fallback. A transport that knows whether `w-ghidra` is
    /// present decides; otherwise `--disable-bg-t3` (`enable_background_t3 = false`)
    /// means the operator did not provision T3.
    fn t3_provisioned(&self) -> bool {
        self.transport
            .t3_provisioned()
            .unwrap_or(self.config.enable_background_t3)
    }

    /// Route a `FnRenderKind::C` view of `target` (§8.2): T2 when the row supports
    /// `decomp-fast`, with T3 as fallback when T3 is provisioned and the row supports
    /// `decomp-deep`; T3 alone when only `decomp-deep` is supported (RISC-V, MIPS).
    fn c_route(&self, target: Option<TargetFormatIsa>) -> Result<CRoute, Vec<DegradedReason>> {
        let t3 =
            self.t3_provisioned() && self.check_capability(Operation::DecompDeep, target).is_ok();
        match self.check_capability(Operation::DecompFast, target) {
            Ok(()) => Ok(CRoute::T2 { t3_fallback: t3 }),
            Err(_) if t3 => Ok(CRoute::T3Only),
            Err(reasons) => Err(reasons),
        }
    }

    /// Validate agent-supplied `(binary_sha256, slice_id, slice_sha256)` strictly against
    /// the authoritative `meta` table stored in the workspace's own `facts.db`, and return
    /// the authoritative identity together with `fn.fn_content_hash` if present.
    fn validate_claim_workspace_identity(
        &self,
        fn_id: &FnId,
        slice_sha256: SliceSha256,
    ) -> Result<(BinarySha256, SliceId, SliceSha256, Option<FnContentHash>), TypedError> {
        if !self.workspace_exists_on_disk(slice_sha256) {
            return Err(TypedError::new(ErrorCode::NotFound, 10));
        }
        let ws_arc = self.get_or_open_workspace(slice_sha256)?;
        let ws = ws_arc
            .lock()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 107))?;
        let Some((auth_bin, auth_slice_id, auth_slice_sha)) = ws
            .workspace_identity()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 108))?
        else {
            return Err(TypedError::new(ErrorCode::NotFound, 11));
        };
        if auth_slice_sha != slice_sha256
            || auth_bin != fn_id.binary_sha256
            || auth_slice_id != fn_id.slice_id
        {
            return Err(TypedError::new(ErrorCode::InvalidRequest, 10));
        }
        let fn_hash = ws
            .fn_content_hash(fn_id.entry_va)
            .map_err(|_| TypedError::new(ErrorCode::Internal, 109))?;
        Ok((auth_bin, auth_slice_id, auth_slice_sha, fn_hash))
    }

    /// Validate that `RetractClaim`'s workspace exists with valid `facts.db` identity and
    /// does not disagree with the claim's recorded `slice_sha256` in `claims.db`.
    fn validate_retract_workspace_identity(
        &self,
        slice_sha256: SliceSha256,
        claim_id: u64,
    ) -> Result<(), TypedError> {
        if !self.workspace_exists_on_disk(slice_sha256) {
            return Err(TypedError::new(ErrorCode::NotFound, 12));
        }
        let ws_arc = self.get_or_open_workspace(slice_sha256)?;
        let ws = ws_arc
            .lock()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 118))?;
        let Some((_, _, auth_slice_sha)) = ws
            .workspace_identity()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 119))?
        else {
            return Err(TypedError::new(ErrorCode::NotFound, 13));
        };
        if auth_slice_sha != slice_sha256 {
            return Err(TypedError::new(ErrorCode::InvalidRequest, 11));
        }
        drop(ws);

        if let Ok(Some((claim_slice, _, _))) =
            lookup_claim_target(&self.config.claims_db_path(), claim_id)
            && claim_slice != slice_sha256
        {
            return Err(TypedError::new(ErrorCode::InvalidRequest, 12));
        }
        Ok(())
    }
}

/// Running Zone 1B `lysed` daemon handle.
pub struct LyseDaemon {
    shared: Arc<SharedState>,
    sock_path: PathBuf,
    owns_sock_file: bool,
    accept_thread: Option<JoinHandle<()>>,
    worker_threads: Vec<JoinHandle<()>>,
    housekeeper_thread: Option<JoinHandle<()>>,
}

impl LyseDaemon {
    /// Start `lysed` by binding `config.sock_path` (`0660`).
    ///
    /// The socket is bound only after `pub/caps.tsv` is published and `jobs.db` is open
    /// and recovered, so a client that can connect is always served.
    pub fn start(config: DaemonConfig, transport: Arc<dyn Zone2ATransport>) -> io::Result<Self> {
        let shared = Self::prepare_shared(config, transport)?;
        let sock_path = &shared.config.sock_path;
        if let Some(parent) = sock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_dir_mode(parent, 0o755)?;
        }
        let _ = fs::remove_file(sock_path);
        let listener = UnixListener::bind(sock_path)?;
        fs::set_permissions(sock_path, Permissions::from_mode(0o660))?;
        Self::launch(shared, listener, true)
    }

    /// Start `lysed` using a pre-bound or socket-activated [`UnixListener`].
    pub fn start_with_listener(
        config: DaemonConfig,
        transport: Arc<dyn Zone2ATransport>,
        listener: UnixListener,
        owns_sock_file: bool,
    ) -> io::Result<Self> {
        let shared = Self::prepare_shared(config, transport)?;
        Self::launch(shared, listener, owns_sock_file)
    }

    /// Prove capabilities, publish `pub/caps.tsv`, open the sample store and `jobs.db`,
    /// and recover interrupted jobs. Binds nothing.
    fn prepare_shared(
        config: DaemonConfig,
        transport: Arc<dyn Zone2ATransport>,
    ) -> io::Result<Arc<SharedState>> {
        ensure_dir_mode(&config.state_dir.join("daemon"), 0o700)?;
        ensure_dir_mode(&config.state_dir.join("pub"), 0o755)?;
        ensure_dir_mode(&config.state_dir.join("ws"), 0o755)?;

        // INV-CAP-1 & INV-TIER-1: prove sandbox tier and publish `pub/caps.tsv` at startup.
        let caps = transport.prove_capabilities();
        // Zone 3 (`lyse run`): a provisioned backend that proves itself marks the `run`
        // cells of its targets `supported`. Only on a host whose Zone 2A tier proved itself,
        // because a trace needs an opened workspace.
        let zone3 = config
            .zone3
            .clone()
            .unwrap_or_else(|| Arc::new(Zone3Service::from_state_dir(&config.state_dir).0));
        let caps = match current_host_os_isa() {
            Some(host) if host_has_proven_tier(&caps, host) => zone3.augment_caps(&caps, host),
            _ => caps,
        };
        // Zone 2A `w-sleigh`: `solve-transform` on every proven native row when the worker
        // is provisioned, and `eval-fn` only with `--enable-eval` as well.
        let caps = if transport.sleigh_provisioned() {
            caps.with_sleigh(config.enable_eval)
        } else {
            caps
        };
        publish_caps_tsv(&config.state_dir, &caps)?;

        let samples = SampleStore::open(&config.state_dir, config.max_sample_bytes)?;
        let mut jobs = JobStore::open(&config.state_dir, config.jobs_publish_interval)
            .map_err(|e| io::Error::other(e.to_string()))?;

        // INV-JOB-1: reset any `running` jobs from a previous crashed/SIGKILLed run back to `queued`.
        let recovered = jobs
            .reset_running_to_queued()
            .map_err(|e| io::Error::other(e.to_string()))?;
        if recovered > 0 {
            let _ = jobs.publish_snapshot_now();
        }

        Ok(Arc::new(SharedState {
            config,
            caps,
            jobs: Mutex::new(jobs),
            jobs_publish_lock: Mutex::new(()),
            samples,
            workspaces: Mutex::new(HashMap::new()),
            pending_open_fds: Mutex::new(HashMap::new()),
            transport,
            zone3,
            work_notify: (Mutex::new(0), Condvar::new()),
            job_waiters: Mutex::new(HashMap::new()),
            shutdown: AtomicBool::new(false),
        }))
    }

    /// Spawn worker, housekeeper, and accept threads over a prepared [`SharedState`].
    fn launch(
        shared: Arc<SharedState>,
        listener: UnixListener,
        owns_sock_file: bool,
    ) -> io::Result<Self> {
        listener.set_nonblocking(true)?;

        let sock_path = shared.config.sock_path.clone();
        let worker_count = shared.config.worker_threads.max(1);

        let mut worker_threads = Vec::with_capacity(worker_count);
        for i in 0..worker_count {
            let st = Arc::clone(&shared);
            let h = thread::Builder::new()
                .name(format!("lysed-worker-{i}"))
                .spawn(move || worker_loop(st))?;
            worker_threads.push(h);
        }

        let housekeeper_thread = {
            let st = Arc::clone(&shared);
            thread::Builder::new()
                .name("lysed-housekeeper".into())
                .spawn(move || housekeeper_loop(st))?
        };

        let accept_thread = {
            let st = Arc::clone(&shared);
            thread::Builder::new()
                .name("lysed-accept".into())
                .spawn(move || accept_loop(listener, st))?
        };

        // Wake workers immediately in case `reset_running_to_queued` recovered pending work.
        shared.wake_workers();

        Ok(Self {
            shared,
            sock_path,
            owns_sock_file,
            accept_thread: Some(accept_thread),
            worker_threads,
            housekeeper_thread: Some(housekeeper_thread),
        })
    }

    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    pub fn transport(&self) -> &Arc<dyn Zone2ATransport> {
        &self.shared.transport
    }

    /// Trigger graceful shutdown, flush snapshots, reap worker threads, and stop Zone 2A sessions.
    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.shared.shutdown.store(true, Ordering::SeqCst);
        self.shared.wake_workers();

        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
        for h in self.worker_threads.drain(..) {
            let _ = h.join();
        }
        if let Some(h) = self.housekeeper_thread.take() {
            let _ = h.join();
        }
        if let Ok(mut jobs) = self.shared.jobs.lock() {
            let _ = jobs.publish_snapshot_now();
        }
        self.shared.transport.shutdown_all();
        if self.owns_sock_file {
            let _ = fs::remove_file(&self.sock_path);
        }
    }
}

impl Drop for LyseDaemon {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

// ===========================================================================
// Fast `lysed.sock` Accept & Dispatch Loop (`G-ACK <= 15 ms`)
// ===========================================================================

fn accept_loop(listener: UnixListener, shared: Arc<SharedState>) {
    while !shared.shutdown.load(Ordering::Relaxed) {
        match poll_listener_readable(&listener, 50) {
            Ok(true) => loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let st = Arc::clone(&shared);
                        let _ = thread::Builder::new()
                            .name("lysed-conn".into())
                            .spawn(move || handle_client_connection(stream, st));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            },
            Ok(false) => {}
            Err(_) => {
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

fn read_daemon_request_with_fd(
    stream: &mut UnixStream,
) -> io::Result<(DaemonRequest, Option<OwnedFd>)> {
    let mut first_buf = [0u8; 4096];
    let (n, maybe_fd) = recv_with_fd(stream, &mut first_buf)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "client closed lysed.sock before sending request",
        ));
    }

    let mut frame = Vec::with_capacity(n.max(64));
    frame.extend_from_slice(&first_buf[..n]);

    while frame.len() < 4 {
        let mut hdr = [0u8; 4];
        let need = 4 - frame.len();
        let got = stream.read(&mut hdr[..need])?;
        if got == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated frame header",
            ));
        }
        frame.extend_from_slice(&hdr[..got]);
    }

    let payload_len = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if payload_len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request frame exceeds MAX_FRAME_LEN",
        ));
    }
    let total_len = 4 + payload_len;
    if frame.len() > total_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes after request frame",
        ));
    }
    if frame.len() < total_len {
        let prev = frame.len();
        frame.resize(total_len, 0);
        stream.read_exact(&mut frame[prev..total_len])?;
    }

    let req = DaemonRequest::decode_frame(&frame, MAX_FRAME_LEN)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok((req, maybe_fd))
}

fn handle_client_connection(mut stream: UnixStream, shared: Arc<SharedState>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let (req, maybe_fd) = match read_daemon_request_with_fd(&mut stream) {
        Ok(pair) => pair,
        Err(_) => {
            let _ = write_frame(
                &mut stream,
                &DaemonResponse::Error(TypedError::new(ErrorCode::InvalidRequest, 0)),
            );
            return;
        }
    };

    if let DaemonRequest::RunTrace(trace) = req {
        // Zone 3 traces run to completion on this connection thread within the script's
        // wall-clock budget and answer with the closed `RunTraceResponse` frame.
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
        let resp = run_trace_request(&shared, &trace);
        let _ = write_frame(&mut stream, &resp);
        return;
    }

    if let DaemonRequest::TransferClaims {
        src_slice_sha256,
        dst_slice_sha256,
        dry_run,
    } = req
    {
        let resp =
            run_transfer_claims_request(&shared, src_slice_sha256, dst_slice_sha256, dry_run);
        let _ = write_frame(&mut stream, &resp);
        return;
    }

    let resp = dispatch_request(&shared, req, maybe_fd);
    let _ = write_frame(&mut stream, &resp);
}

/// `true` when any cell of `host` is not `unsupported` (the Zone 2A tier proved itself).
fn host_has_proven_tier(caps: &CapabilityMatrix, host: HostOsIsa) -> bool {
    caps.iter()
        .any(|(k, c)| k.host == host && c.level != SupportLevel::Unsupported)
}

/// Handle `DaemonRequest::RunTrace` (§5.7, INV-3-1, INV-OUT-3). Creates no job row: an
/// `unsupported` request returns before anything is started, and a supported one returns
/// the bounded summary when the disposable VM has been reverted.
fn run_trace_request(shared: &SharedState, req: &Zone3TraceRequest) -> RunTraceResponse {
    if req.script.validate().is_err() {
        return RunTraceResponse::Error(TypedError::new(ErrorCode::InvalidRequest, 300));
    }
    if !shared.workspace_exists_on_disk(req.slice_sha256) {
        // Without a provisioned backend the answer is `unsupported`, as for every host
        // where the capability matrix marks `run` unsupported (§3.4).
        if !shared.zone3.is_enabled() {
            return RunTraceResponse::Unsupported {
                reasons: Vec::new(),
            };
        }
        return RunTraceResponse::Error(TypedError::new(ErrorCode::NotFound, 14));
    }
    let Some(ws_format) = shared.workspace_target_format(req.slice_sha256) else {
        return RunTraceResponse::Error(TypedError::new(ErrorCode::NotFound, 15));
    };
    let container_info = shared.workspace_container_info(req.slice_sha256);
    let is_mobile_backend = matches!(
        req.backend,
        TraceBackendKind::Vphone
            | TraceBackendKind::IosDevice
            | TraceBackendKind::AndroidEmulator
            | TraceBackendKind::AndroidDevice
    );
    let (target, sample_path, sample_sha256, use_container_sample) =
        if let Some((kind, container_sha)) = container_info {
            match kind {
                ContainerKind::Ipa => {
                    // S15 & S25: Refuse container-only IPAs with zero extracted native Mach-O slices.
                    // When a native slice exists and an iOS target is selected, pass the full `.ipa`
                    // (`samples/<container_sha>`) so Vphone/IosDevice install the full `.app` bundle.
                    if req.slice_sha256 == SliceSha256(*container_sha.as_sha256()) {
                        return RunTraceResponse::Error(TypedError::new(
                            ErrorCode::Unsupported,
                            Zone3Refusal::UnsupportedTarget.code(),
                        ));
                    }
                    let use_ios_target = matches!(ws_format, TargetFormatIsa::IosIpa)
                        || is_mobile_backend
                        || (req.backend == TraceBackendKind::Auto
                            && shared
                                .check_capability(Operation::Run, Some(TargetFormatIsa::IosIpa))
                                .is_ok());
                    if use_ios_target {
                        (
                            TargetFormatIsa::IosIpa,
                            shared.samples.binary_path(&container_sha),
                            *container_sha.as_sha256(),
                            true,
                        )
                    } else {
                        (
                            ws_format,
                            shared.samples.slice_path(&req.slice_sha256),
                            *req.slice_sha256.as_sha256(),
                            false,
                        )
                    }
                }
                ContainerKind::Apk => {
                    let use_container = matches!(ws_format, TargetFormatIsa::AndroidApk)
                        || is_mobile_backend
                        || (req.backend == TraceBackendKind::Auto
                            && shared
                                .check_capability(Operation::Run, Some(TargetFormatIsa::AndroidApk))
                                .is_ok());
                    if use_container {
                        (
                            TargetFormatIsa::AndroidApk,
                            shared.samples.binary_path(&container_sha),
                            *container_sha.as_sha256(),
                            true,
                        )
                    } else {
                        (
                            ws_format,
                            shared.samples.slice_path(&req.slice_sha256),
                            *req.slice_sha256.as_sha256(),
                            false,
                        )
                    }
                }
            }
        } else {
            (
                ws_format,
                shared.samples.slice_path(&req.slice_sha256),
                *req.slice_sha256.as_sha256(),
                false,
            )
        };
    if let Err(reasons) = shared.check_capability(Operation::Run, Some(target)) {
        return RunTraceResponse::Unsupported { reasons };
    }
    // S33: Pass `module_basename_sha256` and `expected_package_sha256` only when running
    // the container sample; on the native fallback path the slice is staged as `/run/lyse/target`.
    let (module_basename_sha256, expected_package_sha256) = if use_container_sample {
        shared.workspace_mobile_trace_hashes(req.slice_sha256)
    } else {
        (None, None)
    };
    let slice_hex = req.slice_sha256.to_string();
    let ws_pub = shared.config.state_dir.join("ws").join(&slice_hex);
    let ctx = TraceContext {
        sample_path,
        sample_sha256,
        target,
        image_base: image_base_from_facts(&ws_pub.join("facts.db")),
        blob_dir: ws_pub.join("blob"),
        module_basename_sha256,
        expected_package_sha256,
    };
    match shared.zone3.run(&ctx, req) {
        Ok(resp) => RunTraceResponse::TraceCompleted(resp),
        Err(TraceRefused::Unsupported(r)) => {
            RunTraceResponse::Error(TraceRefused::Unsupported(r).into_typed_error())
        }
        Err(TraceRefused::Error(e)) => RunTraceResponse::Error(e),
    }
}

/// Read the authoritative `(fn_id, fn_content_hash)` table from one workspace's private
/// `facts.db` so `lyse-trustd` can enforce §4.3 uniqueness without trusting the CLI.
fn read_workspace_fn_hashes(
    shared: &SharedState,
    slice_sha256: SliceSha256,
    not_found_detail: u64,
) -> Result<Vec<TransferFnEntry>, TypedError> {
    if !shared.workspace_exists_on_disk(slice_sha256) {
        return Err(TypedError::new(ErrorCode::NotFound, not_found_detail));
    }
    let ws_arc = shared.get_or_open_workspace(slice_sha256)?;
    let ws = ws_arc
        .lock()
        .map_err(|_| TypedError::new(ErrorCode::Internal, 161))?;
    let Some((binary_sha256, slice_id, auth_slice_sha)) = ws
        .workspace_identity()
        .map_err(|_| TypedError::new(ErrorCode::Internal, 162))?
    else {
        return Err(TypedError::new(ErrorCode::NotFound, not_found_detail));
    };
    if auth_slice_sha != slice_sha256 {
        return Err(TypedError::new(ErrorCode::IntegrityFailure, 163));
    }

    let facts_path = ws.private_dir().join("facts.db");
    let conn = rusqlite::Connection::open_with_flags(
        &facts_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(|_| TypedError::new(ErrorCode::Internal, 164))?;
    let mut stmt = conn
        .prepare("SELECT entry_va, fn_hash_ver, fn_content_hash FROM fn ORDER BY entry_va ASC")
        .map_err(|_| TypedError::new(ErrorCode::Internal, 165))?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .map_err(|_| TypedError::new(ErrorCode::Internal, 166))?;

    let mut out = Vec::new();
    for row in rows {
        let (entry_va, ver, hash_hex) =
            row.map_err(|_| TypedError::new(ErrorCode::Internal, 167))?;
        let fn_content_hash = match (
            u8::try_from(ver).ok().and_then(FnHashAlg::from_u8),
            hash_hex.parse::<Sha256>().ok(),
        ) {
            (Some(alg), Some(hash)) => FnContentHash { alg, hash },
            _ => FnContentHash {
                alg: FnHashAlg::LyseFnHashV1,
                hash: Sha256::ZERO,
            },
        };
        out.push(TransferFnEntry {
            fn_id: FnId {
                binary_sha256,
                slice_id,
                entry_va,
            },
            fn_content_hash,
        });
    }
    Ok(out)
}

/// Handle `DaemonRequest::TransferClaims` (§4.3): gather authoritative `(fn_id, fn_content_hash)`
/// tables for both slices from `facts.db`, forward to Zone 1A `lyse-trustd`, and on mutation
/// synchronize & republish the destination workspace (INV-GEN-3).
fn run_transfer_claims_request(
    shared: &SharedState,
    src_slice_sha256: SliceSha256,
    dst_slice_sha256: SliceSha256,
    dry_run: bool,
) -> TransferClaimsDaemonResponse {
    if src_slice_sha256 == dst_slice_sha256 {
        return TransferClaimsDaemonResponse::Error(TypedError::new(ErrorCode::InvalidRequest, 20));
    }

    let src_fns = match read_workspace_fn_hashes(shared, src_slice_sha256, 21) {
        Ok(v) => v,
        Err(e) => return TransferClaimsDaemonResponse::Error(e),
    };
    let dst_fns = match read_workspace_fn_hashes(shared, dst_slice_sha256, 22) {
        Ok(v) => v,
        Err(e) => return TransferClaimsDaemonResponse::Error(e),
    };

    let trust_req = TrustRequest::TransferClaims(Box::new(TransferClaimsRequest {
        src_slice_sha256,
        dst_slice_sha256,
        src_fns,
        dst_fns,
        dry_run,
    }));

    let trust_resp = match send_trust_request(&shared.config.trust_sock_path, &trust_req) {
        Ok(r) => r,
        Err(e) => return TransferClaimsDaemonResponse::Error(e),
    };

    let resp = match trust_resp {
        TrustResponse::TransferCompleted(r) => r,
        TrustResponse::Error(err) => return TransferClaimsDaemonResponse::Error(err),
        _ => return TransferClaimsDaemonResponse::Error(TypedError::new(ErrorCode::Internal, 160)),
    };

    // INV-GEN-3: when claims were transferred, wait for `trust-pub/claims.db` to cover
    // `resp.claims_seq` and republish the destination workspace before replying.
    if !resp.dry_run && resp.transferred_claims > 0 {
        let claims_db = shared.config.claims_db_path();
        let observed_seq = match wait_for_claims_seq(
            &claims_db,
            resp.claims_seq,
            shared.config.claims_sync_timeout,
        ) {
            Ok(s) if s >= resp.claims_seq => s,
            Ok(_) => {
                return TransferClaimsDaemonResponse::Error(TypedError::new(
                    ErrorCode::Timeout,
                    resp.claims_seq,
                ));
            }
            Err(_) => {
                return TransferClaimsDaemonResponse::Error(TypedError::new(
                    ErrorCode::Internal,
                    168,
                ));
            }
        };

        let ws_arc = match shared.get_or_open_workspace(dst_slice_sha256) {
            Ok(w) => w,
            Err(e) => return TransferClaimsDaemonResponse::Error(e),
        };
        let mut ws = match ws_arc.lock() {
            Ok(g) => g,
            Err(_) => {
                return TransferClaimsDaemonResponse::Error(TypedError::new(
                    ErrorCode::Internal,
                    169,
                ));
            }
        };
        let dm = ws.data_model().unwrap_or_default();
        let (overlay_seq, overlay) =
            match load_claims_overlay_checked(&claims_db, &dst_slice_sha256, dm, 170) {
                Ok(pair) => pair,
                Err(e) => return TransferClaimsDaemonResponse::Error(e),
            };
        let effective_seq = overlay_seq.max(observed_seq).max(ws.current_claims_seq());
        if ws
            .apply_claims_and_publish(
                None,
                &overlay,
                effective_seq,
                shared.transport.isolation_tier(),
                shared.config.rerender_cached_fn_on_claim,
            )
            .is_err()
        {
            return TransferClaimsDaemonResponse::Error(TypedError::new(ErrorCode::Internal, 171));
        }
    }

    TransferClaimsDaemonResponse::TransferCompleted(resp)
}

/// `lysed` error details for `SolveTransform` and `EvalFn`.
mod sleigh_detail {
    /// The request failed its closed-schema validation.
    pub const INVALID: u64 = 400;
    /// No workspace for `slice_sha256`.
    pub const NO_WORKSPACE: u64 = 401;
    /// The workspace has no recorded target format.
    pub const NO_FORMAT: u64 = 402;
    /// The workspace identity could not be read.
    pub const IDENTITY: u64 = 403;
    /// `w-sleigh` answered with a result that does not answer the request.
    pub const MISMATCH: u64 = 404;
    /// Zone 2A answered with another response kind.
    pub const KIND: u64 = 405;
}

/// Resolve the Zone 2A session of a `w-sleigh` request for `slice_sha256`: enforce `op`'s
/// capability cell for the workspace's target (`INV-TIER-1`, `INV-OUT-3`) and return the
/// workspace's `binary_sha256`. Creates no job row and never starts a worker on refusal.
fn sleigh_session(
    shared: &SharedState,
    op: Operation,
    slice_sha256: SliceSha256,
) -> Result<BinarySha256, DaemonResponse> {
    if !shared.workspace_exists_on_disk(slice_sha256) {
        // Without the operation anywhere the answer is `unsupported`, whatever the slice.
        return Err(match shared.check_capability(op, None) {
            Err(reasons) => DaemonResponse::Unsupported { reasons },
            Ok(()) => DaemonResponse::Error(TypedError::new(
                ErrorCode::NotFound,
                sleigh_detail::NO_WORKSPACE,
            )),
        });
    }
    let Some(target) = shared.workspace_target_format(slice_sha256) else {
        return Err(DaemonResponse::Error(TypedError::new(
            ErrorCode::NotFound,
            sleigh_detail::NO_FORMAT,
        )));
    };
    if let Err(reasons) = shared.check_capability(op, Some(target)) {
        return Err(DaemonResponse::Unsupported { reasons });
    }
    let identity = || TypedError::new(ErrorCode::Internal, sleigh_detail::IDENTITY);
    let ws_arc = shared
        .get_or_open_workspace(slice_sha256)
        .map_err(DaemonResponse::Error)?;
    let ws = ws_arc
        .lock()
        .map_err(|_| DaemonResponse::Error(identity()))?;
    let binary = ws
        .binary_sha256()
        .map_err(|_| DaemonResponse::Error(identity()))?
        .unwrap_or(BinarySha256(*slice_sha256.as_sha256()));
    Ok(binary)
}

/// One `w-sleigh` round trip on the slice's Zone 2A session (`INV-2A-1`). The RPC is
/// bounded by the transport's per-request timeout; the request's own budgets
/// (`timeout_ms`, `max_insns`) are capped by its closed schema.
fn sleigh_round_trip(
    shared: &SharedState,
    op: Operation,
    slice_sha256: SliceSha256,
    req: WorkerRequest,
) -> Result<WorkerResponse, DaemonResponse> {
    let binary = sleigh_session(shared, op, slice_sha256)?;
    let sample_path = shared.samples.binary_path(&binary);
    match shared.transport.send_request(binary, &sample_path, &req) {
        Ok(WorkerResponse::Error(e)) | Err(e) => Err(DaemonResponse::Error(e)),
        Ok(resp) => Ok(resp),
    }
}

/// Handle `DaemonRequest::SolveTransform` (§8.1 `solve-transform`): a pure-static solve
/// on `w-sleigh`, answered on the connection thread without a job row.
fn run_solve_transform(shared: &SharedState, req: &SolveTransformRequest) -> DaemonResponse {
    if req.validate().is_err() {
        return DaemonResponse::Error(TypedError::new(
            ErrorCode::InvalidRequest,
            sleigh_detail::INVALID,
        ));
    }
    let worker_req = WorkerRequest::SolveTransform(req.clone());
    match sleigh_round_trip(
        shared,
        Operation::SolveTransform,
        req.slice_sha256,
        worker_req,
    ) {
        // Zone 2A is not trusted to answer the request it was sent.
        Ok(WorkerResponse::SolveTransform(res)) if res.answers(req) => {
            DaemonResponse::SolveTransform(res)
        }
        Ok(WorkerResponse::SolveTransform(_)) => DaemonResponse::Error(TypedError::new(
            ErrorCode::WorkerFailed,
            sleigh_detail::MISMATCH,
        )),
        Ok(_) => DaemonResponse::Error(TypedError::new(
            ErrorCode::WorkerFailed,
            sleigh_detail::KIND,
        )),
        Err(resp) => resp,
    }
}

/// Handle `DaemonRequest::EvalFn` (§8.1 `eval-fn`): concrete micro-emulation on
/// `w-sleigh`, only when `lysed` runs with `--enable-eval` (the `eval-fn` cells are
/// `unsupported` otherwise). Answered on the connection thread without a job row.
fn run_eval_fn(shared: &SharedState, req: &EvalFnRequest) -> DaemonResponse {
    if req.validate().is_err() {
        return DaemonResponse::Error(TypedError::new(
            ErrorCode::InvalidRequest,
            sleigh_detail::INVALID,
        ));
    }
    let worker_req = WorkerRequest::EvalFn(req.clone());
    match sleigh_round_trip(shared, Operation::EvalFn, req.slice_sha256, worker_req) {
        Ok(WorkerResponse::EvalFn(res)) if res.answers(req) => DaemonResponse::EvalFn(res),
        Ok(WorkerResponse::EvalFn(_)) => DaemonResponse::Error(TypedError::new(
            ErrorCode::WorkerFailed,
            sleigh_detail::MISMATCH,
        )),
        Ok(_) => DaemonResponse::Error(TypedError::new(
            ErrorCode::WorkerFailed,
            sleigh_detail::KIND,
        )),
        Err(resp) => resp,
    }
}

fn dispatch_request(
    shared: &SharedState,
    req: DaemonRequest,
    maybe_fd: Option<OwnedFd>,
) -> DaemonResponse {
    match req {
        // Wave 1: `lyse run` is unsupported and creates NO job (§3.4, §8.1, INV-OUT-3).
        DaemonRequest::Run { slice_sha256, .. } => {
            let target = shared.workspace_target_format(slice_sha256);
            match shared.check_capability(Operation::Run, target) {
                Err(reasons) => DaemonResponse::Unsupported { reasons },
                Ok(()) => DaemonResponse::Unsupported {
                    reasons: Vec::new(),
                },
            }
        }

        // Answered by `run_trace_request` on the connection thread; never reaches here.
        DaemonRequest::RunTrace(_) => {
            DaemonResponse::Error(TypedError::new(ErrorCode::Internal, 9))
        }

        // Answered by `run_transfer_claims_request` on the connection thread; never reaches here.
        DaemonRequest::TransferClaims { .. } => {
            DaemonResponse::Error(TypedError::new(ErrorCode::Internal, 10))
        }

        DaemonRequest::JobStatus { job_id } => job_status_response(shared, job_id),

        DaemonRequest::SolveTransform(req) => run_solve_transform(shared, &req),

        DaemonRequest::EvalFn(req) => run_eval_fn(shared, &req),

        DaemonRequest::WaitJob {
            job_id,
            timeout_secs,
        } => wait_job(shared, job_id, timeout_secs),

        // §3.6: Receive target FD via SCM_RIGHTS ONLY (never open an agent-supplied path, INV-OPEN-1).
        // Enforce CapabilityMatrix BEFORE creating any job row (`INV-TIER-1`, `INV-OUT-3`).
        // Commit job row to `jobs.db` BEFORE acknowledging (`INV-JOB-1`, `G-ACK <= 15 ms`).
        DaemonRequest::Open { expected_size } => {
            if let Err(reasons) = shared.check_capability(Operation::Index, None) {
                return DaemonResponse::Unsupported { reasons };
            }
            if let Err(reasons) = shared.check_capability(Operation::Disasm, None) {
                return DaemonResponse::Unsupported { reasons };
            }
            let Some(fd) = maybe_fd else {
                return DaemonResponse::Error(TypedError::new(ErrorCode::InvalidRequest, 1));
            };
            if !matches!(is_regular_file_fd(fd.as_fd()), Ok(true)) {
                return DaemonResponse::Error(TypedError::new(ErrorCode::InvalidRequest, 2));
            }
            if expected_size > shared.config.max_sample_bytes {
                return DaemonResponse::Error(TypedError::new(
                    ErrorCode::SizeLimitExceeded,
                    shared.config.max_sample_bytes,
                ));
            }
            let mut nonce = [0u8; 16];
            if fill_random(&mut nonce).is_err() {
                return DaemonResponse::Error(TypedError::new(ErrorCode::Internal, 3));
            }
            let key = job_key(JobKind::Open, None, &nonce);
            let payload = JobPayload::OpenPending { expected_size };

            let (job_id, coalesced) = {
                let mut jobs = match shared.jobs.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return DaemonResponse::Error(TypedError::new(ErrorCode::Internal, 4));
                    }
                };
                let (job_id, coalesced) = match jobs.enqueue_or_coalesce(
                    JobKind::Open,
                    None,
                    key,
                    PRIORITY_INTERACTIVE,
                    &payload,
                ) {
                    Ok(res) => res,
                    Err(_) => {
                        return DaemonResponse::Error(TypedError::new(ErrorCode::Internal, 5));
                    }
                };
                // Register the caller's FD while still holding `shared.jobs` so no worker
                // thread can claim `OpenPending` before `pending_open_fds` contains `job_id`.
                // Lock order: `shared.jobs` -> `shared.pending_open_fds` (`run_open_pending`
                // locks `pending_open_fds` without holding `shared.jobs`).
                if !coalesced && let Ok(mut map) = shared.pending_open_fds.lock() {
                    map.insert(job_id, fd);
                }
                (job_id, coalesced)
            };

            shared.wake_workers();
            DaemonResponse::JobAccepted { job_id, coalesced }
        }

        DaemonRequest::ViewMiss {
            slice_sha256,
            entry_va,
            kind,
            ..
        } => {
            let target = shared.workspace_target_format(slice_sha256);
            let job_kind = match kind {
                FnRenderKind::C => match shared.c_route(target) {
                    Ok(CRoute::T2 { .. }) => JobKind::DecompT2,
                    Ok(CRoute::T3Only) => JobKind::DecompT3,
                    Err(reasons) => return DaemonResponse::Unsupported { reasons },
                },
                FnRenderKind::Asm => {
                    if let Err(reasons) = shared.check_capability(Operation::Disasm, target) {
                        return DaemonResponse::Unsupported { reasons };
                    }
                    JobKind::RenderAsm
                }
            };
            let mut args = [0u8; 9];
            args[..8].copy_from_slice(&entry_va.to_le_bytes());
            args[8] = kind.as_u8();
            let key = job_key(job_kind, Some(&slice_sha256), &args);
            let payload = JobPayload::ViewMiss {
                slice_sha256,
                entry_va,
                kind,
            };
            enqueue_interactive(shared, job_kind, Some(slice_sha256), key, &payload)
        }

        // Explicit T3 of one function. Library functions are decompiled too (§8.2 Rule 4
        // only limits background T3).
        DaemonRequest::ViewDeep {
            slice_sha256,
            entry_va,
            wait,
            timeout_secs,
        } => {
            let target = shared.workspace_target_format(slice_sha256);
            if let Err(reasons) = shared.check_capability(Operation::DecompDeep, target) {
                return DaemonResponse::Unsupported { reasons };
            }
            if shared.transport.t3_provisioned() == Some(false) {
                return DaemonResponse::Unsupported {
                    reasons: Vec::new(),
                };
            }
            let mut args = [0u8; 9];
            args[0] = b'D';
            args[1..].copy_from_slice(&entry_va.to_le_bytes());
            let key = job_key(JobKind::DecompT3, Some(&slice_sha256), &args);
            let payload = JobPayload::ViewDeep {
                slice_sha256,
                entry_va,
            };
            let resp =
                enqueue_interactive(shared, JobKind::DecompT3, Some(slice_sha256), key, &payload);
            wait_if_requested(shared, resp, wait, timeout_secs)
        }

        // Opt-in eager T2 of the whole binary. `Open` stays lazy; only this request
        // decompiles functions nobody has viewed.
        DaemonRequest::Preanalyze {
            slice_sha256,
            wait,
            timeout_secs,
        } => {
            let target = shared.workspace_target_format(slice_sha256);
            if let Err(reasons) = shared.check_capability(Operation::DecompFast, target) {
                return DaemonResponse::Unsupported { reasons };
            }
            let key = job_key(JobKind::DecompT2, Some(&slice_sha256), b"P");
            let payload = JobPayload::Preanalyze { slice_sha256 };
            let resp =
                enqueue_interactive(shared, JobKind::DecompT2, Some(slice_sha256), key, &payload);
            wait_if_requested(shared, resp, wait, timeout_secs)
        }

        DaemonRequest::Claim {
            fn_id,
            slice_sha256,
            base_rev,
            idempotency_key,
            value,
            propose_human,
        } => {
            let op = if value.kind().supports_mech_check() {
                Operation::MechCheck
            } else {
                Operation::Index
            };
            let target = shared.workspace_target_format(slice_sha256);
            if let Err(reasons) = shared.check_capability(op, target) {
                return DaemonResponse::Unsupported { reasons };
            }
            if value.validate().is_err() {
                return DaemonResponse::Error(TypedError::new(ErrorCode::ValidationFailed, 0));
            }
            if let Err(err) = shared.validate_claim_workspace_identity(&fn_id, slice_sha256) {
                return DaemonResponse::Error(err);
            }
            let key = job_key(
                JobKind::ClaimWrite,
                Some(&slice_sha256),
                idempotency_key.as_bytes(),
            );
            let payload = JobPayload::Claim {
                fn_id,
                slice_sha256,
                base_rev,
                idempotency_key,
                value,
                propose_human,
            };
            enqueue_interactive(
                shared,
                JobKind::ClaimWrite,
                Some(slice_sha256),
                key,
                &payload,
            )
        }

        DaemonRequest::RetractClaim {
            slice_sha256,
            claim_id,
        } => {
            let target = shared.workspace_target_format(slice_sha256);
            if let Err(reasons) = shared.check_capability(Operation::Index, target) {
                return DaemonResponse::Unsupported { reasons };
            }
            if let Err(err) = shared.validate_retract_workspace_identity(slice_sha256, claim_id) {
                return DaemonResponse::Error(err);
            }
            let mut args = [0u8; 9];
            args[0] = b'R';
            args[1..9].copy_from_slice(&claim_id.to_le_bytes());
            let key = job_key(JobKind::ClaimWrite, Some(&slice_sha256), &args);
            let payload = JobPayload::RetractClaim {
                slice_sha256,
                claim_id,
            };
            enqueue_interactive(
                shared,
                JobKind::ClaimWrite,
                Some(slice_sha256),
                key,
                &payload,
            )
        }

        DaemonRequest::Check { claim_id, mode, .. } => {
            let op = match mode {
                CheckMode::Bytes => Operation::CheckBytes,
                CheckMode::Equiv => Operation::CheckEquiv,
            };
            let target = lookup_claim_target(&shared.config.claims_db_path(), claim_id)
                .ok()
                .flatten()
                .and_then(|(slice_sha256, _, _)| shared.workspace_target_format(slice_sha256));
            if let Err(reasons) = shared.check_capability(op, target) {
                return DaemonResponse::Unsupported { reasons };
            }
            let mut args = [0u8; 9];
            args[..8].copy_from_slice(&claim_id.to_le_bytes());
            args[8] = mode.as_u8();
            let key = job_key(JobKind::VerifyCheck, None, &args);
            let payload = JobPayload::Check { claim_id, mode };
            enqueue_interactive(shared, JobKind::VerifyCheck, None, key, &payload)
        }
    }
}

fn job_status_response(shared: &SharedState, job_id: JobId) -> DaemonResponse {
    let jobs = match shared.jobs.lock() {
        Ok(g) => g,
        Err(_) => {
            return DaemonResponse::Error(TypedError::new(ErrorCode::Internal, 1));
        }
    };
    match jobs.get_job(job_id) {
        Ok(Some(rec)) => DaemonResponse::JobStatus {
            job_id: rec.job_id,
            kind: rec.kind,
            state: rec.state,
            result_id: rec.result_id,
            error: rec.error,
        },
        Ok(None) => DaemonResponse::Error(TypedError::new(ErrorCode::NotFound, 0)),
        Err(_) => DaemonResponse::Error(TypedError::new(ErrorCode::Internal, 2)),
    }
}

/// With `wait`, turn a `JobAccepted` into the `JobStatus` that [`wait_job`] returns once
/// the job is terminal or `timeout_secs` elapses. Other answers pass through.
fn wait_if_requested(
    shared: &SharedState,
    resp: DaemonResponse,
    wait: bool,
    timeout_secs: u32,
) -> DaemonResponse {
    match resp {
        DaemonResponse::JobAccepted { job_id, .. } if wait => {
            wait_job(shared, job_id, timeout_secs)
        }
        other => other,
    }
}

/// `DaemonRequest::WaitJob`: block on the job's waiter until it is terminal, the timeout
/// (capped at [`MAX_WAIT_JOB_SECS`]) elapses, or the daemon shuts down, then answer
/// `JobStatus`. A terminal answer also flushes `pub/jobs.db` when it is behind, so a
/// client that next reads the snapshot (e.g. `job.slice_sha256` of an `open`) sees it.
fn wait_job(shared: &SharedState, job_id: JobId, timeout_secs: u32) -> DaemonResponse {
    // Register before the first status check so a transition in between is not missed.
    let waiter: JobWaiter = match shared.job_waiters.lock() {
        Ok(mut m) => Arc::clone(
            m.entry(job_id)
                .or_insert_with(|| Arc::new((Mutex::new(false), Condvar::new()))),
        ),
        Err(_) => return DaemonResponse::Error(TypedError::new(ErrorCode::Internal, 11)),
    };
    let deadline =
        Instant::now() + Duration::from_secs(u64::from(timeout_secs.min(MAX_WAIT_JOB_SECS)));

    let resp = loop {
        let resp = job_status_response(shared, job_id);
        let terminal = match &resp {
            DaemonResponse::JobStatus { state, .. } => state.is_terminal(),
            _ => true,
        };
        if terminal {
            flush_jobs_snapshot_if_dirty(shared);
            break resp;
        }
        let now = Instant::now();
        if now >= deadline || shared.shutdown.load(Ordering::Relaxed) {
            break resp;
        }
        let (lock, cvar) = &*waiter;
        let Ok(guard) = lock.lock() else {
            break resp;
        };
        // Bounded slices keep shutdown responsive; a notification ends the wait at once.
        let slice = (deadline - now).min(Duration::from_millis(250));
        let _ = cvar.wait_timeout_while(guard, slice, |done| !*done);
    };

    // Drop the map entry unless another `WaitJob` on the same job still holds it.
    if let Ok(mut m) = shared.job_waiters.lock()
        && m.get(&job_id)
            .is_some_and(|w| Arc::ptr_eq(w, &waiter) && Arc::strong_count(&waiter) <= 2)
    {
        m.remove(&job_id);
    }
    resp
}

/// Publish `pub/jobs.db` now if it lags the private database, ignoring the rate limit.
/// Serialized by `jobs_publish_lock` so any in-flight `finalize()` finishes first.
fn flush_jobs_snapshot_if_dirty(shared: &SharedState) {
    let Ok(_pub_guard) = shared.jobs_publish_lock.lock() else {
        return;
    };
    let staged = shared
        .jobs
        .lock()
        .ok()
        .and_then(|mut jobs| jobs.stage_snapshot_if_dirty().ok().flatten());
    if let Some(s) = staged {
        let _ = s.finalize();
    }
}

/// Best-effort rate-limited `pub/jobs.db` publication, serialized by `jobs_publish_lock`
/// while keeping `fsync`+`rename` outside `shared.jobs` (`G-ACK`).
fn publish_jobs_snapshot_rate_limited(shared: &SharedState) {
    let Ok(_pub_guard) = shared.jobs_publish_lock.try_lock() else {
        return;
    };
    let staged = shared
        .jobs
        .lock()
        .ok()
        .and_then(|mut jobs| jobs.stage_snapshot_rate_limited().ok().flatten());
    if let Some(s) = staged {
        let _ = s.finalize();
    }
}

fn enqueue_interactive(
    shared: &SharedState,
    kind: JobKind,
    slice_sha256: Option<SliceSha256>,
    key: Sha256,
    payload: &JobPayload,
) -> DaemonResponse {
    let res = {
        let mut jobs = match shared.jobs.lock() {
            Ok(g) => g,
            Err(_) => return DaemonResponse::Error(TypedError::new(ErrorCode::Internal, 6)),
        };
        jobs.enqueue_or_coalesce(kind, slice_sha256, key, PRIORITY_INTERACTIVE, payload)
    };
    match res {
        Ok((job_id, coalesced)) => {
            if !coalesced {
                shared.wake_workers();
            }
            DaemonResponse::JobAccepted { job_id, coalesced }
        }
        Err(_) => DaemonResponse::Error(TypedError::new(ErrorCode::Internal, 7)),
    }
}

// ===========================================================================
// Background Worker Loop & Housekeeper
// ===========================================================================

fn worker_loop(shared: Arc<SharedState>) {
    loop {
        if shared.shutdown.load(Ordering::Relaxed) {
            return;
        }

        let next_job = {
            let Ok(mut jobs) = shared.jobs.lock() else {
                return;
            };
            jobs.claim_next_queued().unwrap_or_default()
        };

        let Some(job) = next_job else {
            let (lock, cvar) = &shared.work_notify;
            if let Ok(guard) = lock.lock() {
                let _ = cvar.wait_timeout(guard, Duration::from_millis(25));
            }
            continue;
        };

        execute_job(&shared, job);
    }
}

fn housekeeper_loop(shared: Arc<SharedState>) {
    while !shared.shutdown.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(25));
        if shared.shutdown.load(Ordering::Relaxed) {
            break;
        }

        // Flush rate-limited `pub/jobs.db` snapshot with `fsync`+`rename` OUTSIDE `jobs` mutex (`G-ACK`).
        publish_jobs_snapshot_rate_limited(&shared);

        // Evict idle Zone 2A VMs/sessions (§5.5).
        let _evicted = shared.transport.evict_idle();
    }
}

fn execute_job(shared: &SharedState, job: QueuedJob) {
    let outcome: Result<Option<u64>, TypedError> = match job.payload {
        JobPayload::OpenPending { .. } => run_open_pending(shared, job.job_id),
        JobPayload::OpenSample {
            binary_sha256,
            file_size,
        } => run_open_sample(shared, job.job_id, binary_sha256, file_size),
        JobPayload::ViewMiss {
            slice_sha256,
            entry_va,
            kind,
        } => run_view_miss(shared, slice_sha256, entry_va, kind),
        JobPayload::DecompT3 {
            slice_sha256,
            entry_va,
        } => run_decomp_t3(shared, slice_sha256, entry_va),
        JobPayload::Claim {
            fn_id,
            slice_sha256,
            base_rev,
            idempotency_key,
            value,
            propose_human,
        } => run_claim(
            shared,
            fn_id,
            slice_sha256,
            base_rev,
            idempotency_key,
            value,
            propose_human,
        ),
        JobPayload::RetractClaim {
            slice_sha256,
            claim_id,
        } => run_retract_claim(shared, slice_sha256, claim_id),
        JobPayload::Check { claim_id, mode } => run_check(shared, claim_id, mode),
        JobPayload::DecompT2Batch {
            slice_sha256,
            entry_vas,
        } => run_decomp_t2_batch(shared, slice_sha256, &entry_vas),
        JobPayload::ViewDeep {
            slice_sha256,
            entry_va,
        } => run_view_deep(shared, slice_sha256, entry_va),
        JobPayload::Preanalyze { slice_sha256 } => run_preanalyze(shared, slice_sha256),
    };

    if let Ok(mut jobs) = shared.jobs.lock() {
        match outcome {
            Ok(result_id) => {
                let _ = jobs.mark_done(job.job_id, result_id);
            }
            Err(err) => {
                let _ = jobs.mark_failed(job.job_id, err);
            }
        }
    }
    // Rate-limited staging (`§4.2` 50 ms) with `fsync`+`rename` performed OUTSIDE `shared.jobs`
    // and serialized by `jobs_publish_lock` so `G-ACK <= 15 ms` and snapshots stay monotonic.
    publish_jobs_snapshot_rate_limited(shared);
    shared.notify_job_terminal(job.job_id);
}

// ===========================================================================
// §8.2 Routing Implementations
// ===========================================================================

fn run_open_pending(shared: &SharedState, job_id: JobId) -> Result<Option<u64>, TypedError> {
    let fd_opt = shared
        .pending_open_fds
        .lock()
        .ok()
        .and_then(|mut m| m.remove(&job_id));
    let Some(fd) = fd_opt else {
        // The daemon restarted before the caller's FD could be copied to disk.
        return Err(TypedError::new(ErrorCode::DaemonUnavailable, 1));
    };

    let stored = shared
        .samples
        .ingest_from_fd(fd)
        .map_err(|e| e.to_typed_error())?;

    // Persist `OpenSample` payload immediately so a subsequent `SIGKILL` recovers cleanly (INV-JOB-1).
    if let Ok(mut jobs) = shared.jobs.lock() {
        let _ = jobs.update_payload(
            job_id,
            &JobPayload::OpenSample {
                binary_sha256: stored.binary_sha256,
                file_size: stored.size,
            },
        );
    }

    run_open_sample(shared, job_id, stored.binary_sha256, stored.size)
}

fn run_open_sample(
    shared: &SharedState,
    job_id: JobId,
    binary_sha256: BinarySha256,
    file_size: u64,
) -> Result<Option<u64>, TypedError> {
    let sample_path = shared.samples.binary_path(&binary_sha256);
    if !sample_path.is_file() {
        return Err(TypedError::new(ErrorCode::NotFound, 1));
    }

    // Step 1: SliceScan in Zone 2A (`w-native`) — `lysed` never parses binary formats (INV-OPEN-3).
    let scan_resp = shared.transport.send_request(
        binary_sha256,
        &sample_path,
        &WorkerRequest::SliceScan {
            binary_sha256,
            file_size,
        },
    )?;

    let (scan_format, slices) = match scan_resp {
        WorkerResponse::ZipContainerDetected => {
            return run_open_mobile_container(
                shared,
                job_id,
                binary_sha256,
                file_size,
                &sample_path,
            );
        }
        WorkerResponse::SliceTable { format, slices } => {
            if slices.is_empty() {
                return Err(TypedError::new(ErrorCode::Unsupported, 1));
            }
            (format, slices)
        }
        WorkerResponse::Error(err) => return Err(err),
        _ => return Err(TypedError::new(ErrorCode::WorkerFailed, 100)),
    };

    let mut job_slice_set = false;
    index_native_slices(
        shared,
        job_id,
        binary_sha256,
        &sample_path,
        file_size,
        scan_format,
        slices,
        None,
        &mut job_slice_set,
    )?;

    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn index_native_slices(
    shared: &SharedState,
    job_id: JobId,
    binary_sha256: BinarySha256,
    sample_path: &Path,
    file_size: u64,
    scan_format: TargetFormatIsa,
    slices: Vec<SliceRecord>,
    mobile_container: Option<(BinarySha256, &MobileContainerFacts, Option<Sha256>)>,
    job_slice_set: &mut bool,
) -> Result<(), TypedError> {
    if shared
        .check_capability(Operation::Index, Some(scan_format))
        .is_err()
        || shared
            .check_capability(Operation::Disasm, Some(scan_format))
            .is_err()
    {
        return Err(TypedError::new(
            ErrorCode::Unsupported,
            scan_format.as_u8() as u64,
        ));
    }

    let tier = shared.transport.isolation_tier();
    let claims_db = shared.config.claims_db_path();

    // Step 2: Validate every slice range with checked arithmetic, store immutable slice copies,
    // run AnalyzeT0T1 in Zone 2A, populate `facts.db`, render `idx/` + `.asm`, and publish!
    for slice_rec in slices {
        let stored_slice = shared
            .samples
            .extract_slice(binary_sha256, file_size, slice_rec.offset, slice_rec.length)
            .map_err(|e| e.to_typed_error())?;

        if !*job_slice_set {
            *job_slice_set = true;
            if let Ok(mut jobs) = shared.jobs.lock() {
                let _ = jobs.update_slice(job_id, stored_slice.slice_sha256);
            }
        }

        let t0t1_resp = shared.transport.send_request(
            binary_sha256,
            sample_path,
            &WorkerRequest::AnalyzeT0T1 {
                slice_sha256: stored_slice.slice_sha256,
                slice_id: slice_rec.slice_id,
                slice_offset: slice_rec.offset,
                slice_len: slice_rec.length,
            },
        )?;

        let facts = match t0t1_resp {
            WorkerResponse::T0T1Result(f) => f,
            WorkerResponse::Error(err) => return Err(err),
            _ => return Err(TypedError::new(ErrorCode::WorkerFailed, 101)),
        };

        let format = facts.format;
        let data_model = lyse_render::DataModel::for_target(format);

        let ws_arc = shared.get_or_open_workspace(stored_slice.slice_sha256)?;
        let (t3_candidates, t2_candidates) = {
            let mut ws = ws_arc
                .lock()
                .map_err(|_| TypedError::new(ErrorCode::Internal, 102))?;
            // INV-GEN-3 & S19: load ClaimsOverlay AFTER Zone 2A RPC completes, WHILE holding the
            // per-workspace lock, and enforce monotonic `claims_seq`. Never publish an empty
            // overlay if `claims.db` exists but cannot be read/parsed.
            let (claims_seq, overlay) = load_claims_overlay_checked(
                &claims_db,
                &stored_slice.slice_sha256,
                data_model,
                101,
            )?;
            let effective_claims_seq = claims_seq.max(ws.current_claims_seq());
            ws.ingest_t0_t1_and_publish(
                binary_sha256,
                slice_rec.slice_id,
                &facts,
                &overlay,
                effective_claims_seq,
                tier,
            )
            .map_err(|_| TypedError::new(ErrorCode::Internal, 103))?;

            if let Some((container_sha256, container_facts, slice_basename_sha256)) =
                mobile_container
            {
                ws.record_mobile_container_facts(
                    container_sha256,
                    container_facts,
                    slice_basename_sha256,
                    effective_claims_seq,
                    tier,
                )
                .map_err(|_| TypedError::new(ErrorCode::Internal, 104))?;
            }

            let t3 = if shared.config.enable_background_t3
                && shared.transport.t3_provisioned() != Some(false)
                && shared
                    .check_capability(Operation::DecompDeep, Some(format))
                    .is_ok()
            {
                ws.rank_app_functions_by_centrality().unwrap_or_default()
            } else {
                Vec::new()
            };
            let t2 = if shared.config.bg_t2
                && shared
                    .check_capability(Operation::DecompFast, Some(format))
                    .is_ok()
            {
                ws.select_top_app_fns_for_bg_t2(BG_T2_MAX_FNS)
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            (t3, t2)
        };

        // The decoded `T0T1Facts` frame (token streams, xrefs, strings) is now in
        // `facts.db`. Drop it and hand its freed pages back to the OS so `lysed` RSS
        // falls back to its idle baseline instead of holding the peak ingest heap.
        drop(facts);
        crate::util::release_allocator_pages();

        // Background T2 warm-up: batches of `BG_T2_BATCH` functions by centrality and
        // size, claimed only while no foreground job is queued or running.
        if !t2_candidates.is_empty()
            && let Ok(mut jobs) = shared.jobs.lock()
        {
            for chunk in t2_candidates.chunks(BG_T2_BATCH) {
                let mut args = Vec::with_capacity(1 + chunk.len() * 8);
                args.push(b'B');
                for va in chunk {
                    args.extend_from_slice(&va.to_le_bytes());
                }
                let key = job_key(JobKind::DecompT2, Some(&stored_slice.slice_sha256), &args);
                let payload = JobPayload::DecompT2Batch {
                    slice_sha256: stored_slice.slice_sha256,
                    entry_vas: chunk.to_vec(),
                };
                let _ = jobs.enqueue_or_coalesce(
                    JobKind::DecompT2,
                    Some(stored_slice.slice_sha256),
                    key,
                    PRIORITY_BACKGROUND_T2,
                    &payload,
                );
            }
            shared.wake_workers();
        }

        // §8.2 Rule 3 & 4: queue non-blocking background T3 jobs for application functions
        // ordered by call-graph centrality; library functions are excluded.
        if !t3_candidates.is_empty()
            && let Ok(mut jobs) = shared.jobs.lock()
        {
            for va in t3_candidates {
                let key = job_key(
                    JobKind::DecompT3,
                    Some(&stored_slice.slice_sha256),
                    &va.to_le_bytes(),
                );
                let payload = JobPayload::DecompT3 {
                    slice_sha256: stored_slice.slice_sha256,
                    entry_va: va,
                };
                let _ = jobs.enqueue_or_coalesce(
                    JobKind::DecompT3,
                    Some(stored_slice.slice_sha256),
                    key,
                    PRIORITY_BACKGROUND,
                    &payload,
                );
            }
            shared.wake_workers();
        }
    }

    Ok(())
}

fn run_open_mobile_container(
    shared: &SharedState,
    job_id: JobId,
    binary_sha256: BinarySha256,
    file_size: u64,
    sample_path: &Path,
) -> Result<Option<u64>, TypedError> {
    // Step 1: Try InspectApk first; on `Unsupported` or `SizeLimitExceeded`, fall back to
    // InspectIpa. Any other error (including FairplayEncrypted, SampleHashMismatch, etc.)
    // fails closed immediately.
    let apk_res = shared.transport.send_request(
        binary_sha256,
        sample_path,
        &WorkerRequest::InspectApk {
            binary_sha256,
            file_size,
        },
    );
    let fallback_to_ipa = |err: TypedError| {
        matches!(
            err.code,
            ErrorCode::Unsupported | ErrorCode::SizeLimitExceeded
        )
    };
    let facts = match apk_res {
        Ok(WorkerResponse::MobileContainerResult(f)) => {
            if f.kind != ContainerKind::Apk {
                return Err(TypedError::new(ErrorCode::WorkerFailed, 105));
            }
            *f
        }
        Ok(WorkerResponse::Error(err)) | Err(err) if fallback_to_ipa(err) => {
            let ipa_resp = shared.transport.send_request(
                binary_sha256,
                sample_path,
                &WorkerRequest::InspectIpa {
                    binary_sha256,
                    file_size,
                },
            )?;
            match ipa_resp {
                WorkerResponse::MobileContainerResult(f) => {
                    if f.kind != ContainerKind::Ipa {
                        return Err(TypedError::new(ErrorCode::WorkerFailed, 106));
                    }
                    *f
                }
                WorkerResponse::Error(err) => return Err(err),
                _ => return Err(TypedError::new(ErrorCode::WorkerFailed, 107)),
            }
        }
        Ok(WorkerResponse::Error(err)) | Err(err) => return Err(err),
        Ok(_) => return Err(TypedError::new(ErrorCode::WorkerFailed, 108)),
    };

    // Step 2: Enforce container indexing capability.
    let container_target = match facts.kind {
        ContainerKind::Apk => TargetFormatIsa::AndroidApk,
        ContainerKind::Ipa => TargetFormatIsa::IosIpa,
    };
    if shared
        .check_capability(Operation::Index, Some(container_target))
        .is_err()
    {
        return Err(TypedError::new(
            ErrorCode::Unsupported,
            container_target.as_u8() as u64,
        ));
    }

    let tier = shared.transport.isolation_tier();
    let claims_db = shared.config.claims_db_path();

    // Step 3: Container with zero embedded native slices (e.g. pure DEX/Kotlin APK).
    if facts.embedded_slices.is_empty() {
        let container_slice = SliceSha256(*binary_sha256.as_sha256());
        if let Ok(mut jobs) = shared.jobs.lock() {
            let _ = jobs.update_slice(job_id, container_slice);
        }
        let ws_arc = shared.get_or_open_workspace(container_slice)?;
        let mut ws = ws_arc
            .lock()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 105))?;
        let (claims_seq, overlay) = load_claims_overlay_checked(
            &claims_db,
            &container_slice,
            lyse_render::DataModel::Lp64,
            105,
        )?;
        let effective_claims_seq = claims_seq.max(ws.current_claims_seq());
        ws.ingest_mobile_container_only_and_publish(
            binary_sha256,
            &facts,
            &overlay,
            effective_claims_seq,
            tier,
        )
        .map_err(|_| TypedError::new(ErrorCode::Internal, 106))?;
        return Ok(None);
    }

    // Step 4: Extract each embedded native slice (primary FIRST so `job.slice_sha256` points at
    // the primary native slice), verify its SHA-256 in `SampleStore`, and run standard native
    // SliceScan + AnalyzeT0T1 + mobile container fact recording.
    let mut ordered_slices = facts.embedded_slices.clone();
    ordered_slices.sort_by_key(|s| !s.is_primary);

    let max_sample_bytes = shared.samples.max_sample_bytes();
    let chunk_max = MAX_SLICE_CHUNK_BYTES as u32;
    let mut primary_job_slice_set = false;

    for slice_meta in &ordered_slices {
        if slice_meta.uncompressed_size == 0 {
            return Err(TypedError::new(ErrorCode::InvalidRequest, 109));
        }
        if slice_meta.uncompressed_size > max_sample_bytes {
            return Err(TypedError::new(
                ErrorCode::SizeLimitExceeded,
                max_sample_bytes,
            ));
        }
        let hard_cap = slice_meta.uncompressed_size.min(max_sample_bytes);
        let mut buf = Vec::with_capacity((hard_cap as usize).min(1024 * 1024));
        let mut offset: u64 = 0;

        loop {
            let resp = shared.transport.send_request(
                binary_sha256,
                sample_path,
                &WorkerRequest::ExtractContainerSlice {
                    kind: facts.kind,
                    entry_index: slice_meta.entry_index,
                    offset,
                    max_len: chunk_max,
                },
            )?;
            let (bytes, eof) = match resp {
                WorkerResponse::SliceChunk { bytes, eof } => (bytes, eof),
                WorkerResponse::Error(err) => return Err(err),
                _ => return Err(TypedError::new(ErrorCode::WorkerFailed, 109)),
            };
            if bytes.is_empty() && !eof {
                // Guard against infinite loop from a non-advancing worker.
                return Err(TypedError::new(ErrorCode::WorkerFailed, 110));
            }
            let next_offset = offset
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| TypedError::new(ErrorCode::SizeLimitExceeded, hard_cap))?;
            if next_offset > hard_cap {
                return Err(TypedError::new(ErrorCode::SizeLimitExceeded, hard_cap));
            }
            buf.extend_from_slice(&bytes);
            offset = next_offset;
            if eof {
                break;
            }
        }

        if offset != slice_meta.uncompressed_size {
            return Err(TypedError::new(ErrorCode::WorkerFailed, 111));
        }

        let stored = shared
            .samples
            .store_extracted_slice(&buf, slice_meta.sha256)
            .map_err(|e| e.to_typed_error())?;

        let extracted_bin = BinarySha256(*stored.slice_sha256.as_sha256());
        let native_scan = shared.transport.send_request(
            extracted_bin,
            &stored.path,
            &WorkerRequest::SliceScan {
                binary_sha256: extracted_bin,
                file_size: stored.size,
            },
        )?;
        let (native_format, native_slices) = match native_scan {
            WorkerResponse::SliceTable { format, slices } => {
                if slices.is_empty() {
                    return Err(TypedError::new(ErrorCode::Unsupported, 2));
                }
                (format, slices)
            }
            WorkerResponse::Error(err) => return Err(err),
            _ => return Err(TypedError::new(ErrorCode::WorkerFailed, 112)),
        };

        index_native_slices(
            shared,
            job_id,
            extracted_bin,
            &stored.path,
            stored.size,
            native_format,
            native_slices,
            Some((binary_sha256, &facts, Some(slice_meta.basename_sha256))),
            &mut primary_job_slice_set,
        )?;
    }

    Ok(None)
}

/// Open the workspace of `slice_sha256` for one function and return it with the
/// sample's `binary_sha256` and the slice's data model. Fails `NotFound(not_found)`
/// without a workspace and `NotFound(entry_va)` without the function; internal errors
/// use `internal..=internal + 2`.
fn open_fn_workspace(
    shared: &SharedState,
    slice_sha256: SliceSha256,
    entry_va: u64,
    not_found: u64,
    internal: u64,
) -> Result<
    (
        Arc<Mutex<WorkspaceStore>>,
        BinarySha256,
        lyse_render::DataModel,
    ),
    TypedError,
> {
    if !shared.workspace_exists_on_disk(slice_sha256) {
        return Err(TypedError::new(ErrorCode::NotFound, not_found));
    }
    let ws_arc = shared.get_or_open_workspace(slice_sha256)?;
    let (binary_sha256, data_model) = {
        let ws = ws_arc
            .lock()
            .map_err(|_| TypedError::new(ErrorCode::Internal, internal))?;
        if !ws
            .has_function(entry_va)
            .map_err(|_| TypedError::new(ErrorCode::Internal, internal + 1))?
        {
            return Err(TypedError::new(ErrorCode::NotFound, entry_va));
        }
        let bin = ws
            .binary_sha256()
            .map_err(|_| TypedError::new(ErrorCode::Internal, internal + 2))?
            .unwrap_or(BinarySha256(*slice_sha256.as_sha256()));
        (bin, ws.data_model().unwrap_or_default())
    };
    Ok((ws_arc, binary_sha256, data_model))
}

fn run_view_miss(
    shared: &SharedState,
    slice_sha256: SliceSha256,
    entry_va: u64,
    kind: FnRenderKind,
) -> Result<Option<u64>, TypedError> {
    let (ws_arc, binary_sha256, data_model) =
        open_fn_workspace(shared, slice_sha256, entry_va, 2, 110)?;

    match kind {
        FnRenderKind::Asm => {
            let tier = shared.transport.isolation_tier();
            let claims_db = shared.config.claims_db_path();
            let mut ws = ws_arc
                .lock()
                .map_err(|_| TypedError::new(ErrorCode::Internal, 113))?;
            // INV-GEN-3 & S19: load ClaimsOverlay WHILE holding the per-workspace lock and enforce
            // monotonic `claims_seq`. Never publish an empty overlay if `claims.db` is unreadable.
            let (claims_seq, overlay) =
                load_claims_overlay_checked(&claims_db, &slice_sha256, data_model, 113)?;
            let effective_claims_seq = claims_seq.max(ws.current_claims_seq());
            ws.rerender_fn_asm(entry_va, &overlay, effective_claims_seq, tier)
                .map_err(|_| TypedError::new(ErrorCode::NotFound, entry_va))?;
            Ok(None)
        }
        FnRenderKind::C => {
            let route = shared
                .c_route(shared.workspace_target_format(slice_sha256))
                .map_err(|_| TypedError::new(ErrorCode::Unsupported, 118))?;
            let (engine, tokens) = match route {
                CRoute::T3Only => (
                    RenderEngine::Ghidra,
                    request_t3_tokens(shared, binary_sha256, slice_sha256, entry_va)?,
                ),
                CRoute::T2 { t3_fallback } => {
                    match request_t2_tokens(shared, binary_sha256, slice_sha256, entry_va) {
                        Ok((engine, tokens)) if !tokens.is_empty() || !t3_fallback => {
                            (engine, tokens)
                        }
                        Err(err) if !t3_fallback => return Err(err),
                        // T2 failed, timed out, or produced no tokens: retry on T3 and keep
                        // the T2 outcome when T3 has nothing better.
                        t2 => {
                            match request_t3_tokens(shared, binary_sha256, slice_sha256, entry_va) {
                                Ok(tokens) if !tokens.is_empty() => (RenderEngine::Ghidra, tokens),
                                _ => t2?,
                            }
                        }
                    }
                }
            };
            // INV-GEN-3 & S19: the overlay is loaded AFTER the long-running Zone 2A RPC.
            publish_c_tokens(
                shared,
                &ws_arc,
                slice_sha256,
                data_model,
                entry_va,
                engine,
                &tokens,
                116,
            )?;
            Ok(None)
        }
    }
}

/// One `DecompileT2` round trip to `w-kuna`.
fn request_t2_tokens(
    shared: &SharedState,
    binary_sha256: BinarySha256,
    slice_sha256: SliceSha256,
    entry_va: u64,
) -> Result<(RenderEngine, Vec<lyse_proto::token::Token>), TypedError> {
    let sample_path = shared.samples.binary_path(&binary_sha256);
    let resp = shared.transport.send_request(
        binary_sha256,
        &sample_path,
        &WorkerRequest::DecompileT2 {
            slice_sha256,
            entry_va,
        },
    )?;
    match resp {
        WorkerResponse::DecompileResult {
            entry_va: got,
            engine,
            tokens,
        } => {
            if got != entry_va {
                return Err(TypedError::new(ErrorCode::WorkerFailed, 114));
            }
            Ok((engine, tokens))
        }
        WorkerResponse::Error(err) => Err(err),
        _ => Err(TypedError::new(ErrorCode::WorkerFailed, 115)),
    }
}

/// One `DecompileT3` round trip to `w-ghidra`; only a `Ghidra` result for `entry_va`
/// is accepted.
fn request_t3_tokens(
    shared: &SharedState,
    binary_sha256: BinarySha256,
    slice_sha256: SliceSha256,
    entry_va: u64,
) -> Result<Vec<lyse_proto::token::Token>, TypedError> {
    let sample_path = shared.samples.binary_path(&binary_sha256);
    let resp = shared.transport.send_request(
        binary_sha256,
        &sample_path,
        &WorkerRequest::DecompileT3 {
            slice_sha256,
            entry_va,
        },
    )?;
    match resp {
        WorkerResponse::DecompileResult {
            entry_va: got,
            engine: RenderEngine::Ghidra,
            tokens,
        } if got == entry_va => Ok(tokens),
        WorkerResponse::Error(err) => Err(err),
        _ => Err(TypedError::new(ErrorCode::WorkerFailed, 123)),
    }
}

/// Store and publish one decompiled C token stream. Locks the workspace FIRST, then
/// loads the ClaimsOverlay under that lock with a monotonic `claims_seq` (INV-GEN-3,
/// S19). A T3 (`Ghidra`) result raises `c_need_gen` (§8.2 Rule 3). An empty token
/// stream is a worker failure (`WorkerFailed(119)`); other errors use `Internal(detail)`
/// and `Internal(detail + 1)`.
#[allow(clippy::too_many_arguments)]
fn publish_c_tokens(
    shared: &SharedState,
    ws_arc: &Mutex<WorkspaceStore>,
    slice_sha256: SliceSha256,
    data_model: lyse_render::DataModel,
    entry_va: u64,
    engine: RenderEngine,
    tokens: &[lyse_proto::token::Token],
    detail: u64,
) -> Result<(), TypedError> {
    if tokens.is_empty() {
        return Err(TypedError::new(ErrorCode::WorkerFailed, 119));
    }
    let tier = shared.transport.isolation_tier();
    let claims_db = shared.config.claims_db_path();
    let mut ws = ws_arc
        .lock()
        .map_err(|_| TypedError::new(ErrorCode::Internal, detail))?;
    let (claims_seq, overlay) =
        load_claims_overlay_checked(&claims_db, &slice_sha256, data_model, detail)?;
    let effective_claims_seq = claims_seq.max(ws.current_claims_seq());
    ws.publish_decompiled_fn(
        entry_va,
        engine,
        tokens,
        &overlay,
        effective_claims_seq,
        tier,
        engine == RenderEngine::Ghidra,
        true,
    )
    .map_err(|_| TypedError::new(ErrorCode::Internal, detail + 1))?;
    Ok(())
}

/// `true` when `entry_va` already has T3 (`Ghidra`) C tokens cached.
fn has_t3_c_tokens(
    ws_arc: &Mutex<WorkspaceStore>,
    entry_va: u64,
    detail: u64,
) -> Result<bool, TypedError> {
    let ws = ws_arc
        .lock()
        .map_err(|_| TypedError::new(ErrorCode::Internal, detail))?;
    Ok(ws
        .load_cached_tokens(entry_va, FnRenderKind::C)
        .map_err(|_| TypedError::new(ErrorCode::Internal, detail))?
        .is_some_and(|c| c.engine == RenderEngine::Ghidra))
}

/// Background T2 warm-up of several functions in one `DecompileT2Batch` round trip,
/// published as one generation. Library functions and functions that already have
/// C tokens (from a view miss or T3 in the meantime) are skipped.
fn run_decomp_t2_batch(
    shared: &SharedState,
    slice_sha256: SliceSha256,
    entry_vas: &[u64],
) -> Result<Option<u64>, TypedError> {
    if !shared.workspace_exists_on_disk(slice_sha256) {
        return Err(TypedError::new(ErrorCode::NotFound, 4));
    }
    let ws_arc = shared.get_or_open_workspace(slice_sha256)?;
    let needs_c = |ws: &WorkspaceStore, va: u64| -> Result<bool, TypedError> {
        let is_app = ws
            .is_library_function(va)
            .map_err(|_| TypedError::new(ErrorCode::Internal, 130))?
            == Some(false);
        Ok(is_app
            && ws
                .load_cached_tokens(va, FnRenderKind::C)
                .map_err(|_| TypedError::new(ErrorCode::Internal, 131))?
                .is_none())
    };

    let (binary_sha256, data_model, todo) = {
        let ws = ws_arc
            .lock()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 132))?;
        let mut todo = Vec::with_capacity(entry_vas.len());
        for &va in entry_vas {
            if !todo.contains(&va) && needs_c(&ws, va)? {
                todo.push(va);
            }
        }
        let bin = ws
            .binary_sha256()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 133))?
            .unwrap_or(BinarySha256(*slice_sha256.as_sha256()));
        (bin, ws.data_model().unwrap_or_default(), todo)
    };
    if todo.is_empty() {
        return Ok(None);
    }

    let sample_path = shared.samples.binary_path(&binary_sha256);
    let resp = shared.transport.send_request(
        binary_sha256,
        &sample_path,
        &WorkerRequest::DecompileT2Batch {
            slice_sha256,
            entry_vas: todo.clone(),
        },
    )?;
    let (engine, results) = match resp {
        WorkerResponse::DecompileBatchResult { engine, results } => (engine, results),
        WorkerResponse::Error(err) => return Err(err),
        _ => return Err(TypedError::new(ErrorCode::WorkerFailed, 134)),
    };
    if results.iter().any(|r| !todo.contains(&r.entry_va)) {
        return Err(TypedError::new(ErrorCode::WorkerFailed, 135));
    }

    let tier = shared.transport.isolation_tier();
    let claims_db = shared.config.claims_db_path();
    let mut ws = ws_arc
        .lock()
        .map_err(|_| TypedError::new(ErrorCode::Internal, 136))?;
    // INV-GEN-3 & S19: load ClaimsOverlay AFTER the Zone 2A RPC, WHILE holding the
    // per-workspace lock, and enforce monotonic `claims_seq`.
    let (claims_seq, overlay) =
        load_claims_overlay_checked(&claims_db, &slice_sha256, data_model, 136)?;
    let effective_claims_seq = claims_seq.max(ws.current_claims_seq());
    let mut batch: Vec<(u64, &[lyse_proto::token::Token])> = Vec::with_capacity(results.len());
    for r in &results {
        if needs_c(&ws, r.entry_va)? {
            batch.push((r.entry_va, &r.tokens));
        }
    }
    if batch.is_empty() {
        return Ok(None);
    }
    match ws.publish_decompiled_fns_batch(
        engine,
        &batch,
        &overlay,
        effective_claims_seq,
        tier,
        false,
        true,
    ) {
        Ok(_) | Err(crate::facts::FactsError::NotFound) => Ok(None),
        Err(_) => Err(TypedError::new(ErrorCode::Internal, 137)),
    }
}

fn run_decomp_t3(
    shared: &SharedState,
    slice_sha256: SliceSha256,
    entry_va: u64,
) -> Result<Option<u64>, TypedError> {
    if !shared.workspace_exists_on_disk(slice_sha256) {
        return Err(TypedError::new(ErrorCode::NotFound, 3));
    }

    let ws_arc = shared.get_or_open_workspace(slice_sha256)?;
    let (binary_sha256, data_model, is_lib) = {
        let ws = ws_arc
            .lock()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 120))?;
        let Some(is_lib) = ws
            .is_library_function(entry_va)
            .map_err(|_| TypedError::new(ErrorCode::Internal, 121))?
        else {
            return Err(TypedError::new(ErrorCode::NotFound, entry_va));
        };
        let bin = ws
            .binary_sha256()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 122))?
            .unwrap_or(BinarySha256(*slice_sha256.as_sha256()));
        let dm = ws.data_model().unwrap_or_default();
        (bin, dm, is_lib)
    };

    // §8.2 Rule 4: library functions are skipped by background T3. A function that an
    // explicit `ViewDeep` or a `T2 -> T3` fallback already decompiled is skipped too.
    if is_lib || has_t3_c_tokens(&ws_arc, entry_va, 126)? {
        return Ok(None);
    }

    let tokens = request_t3_tokens(shared, binary_sha256, slice_sha256, entry_va)?;
    publish_c_tokens(
        shared,
        &ws_arc,
        slice_sha256,
        data_model,
        entry_va,
        RenderEngine::Ghidra,
        &tokens,
        124,
    )?;
    Ok(None)
}

/// Explicit T3 (`ViewDeep`) of one function, library functions included.
fn run_view_deep(
    shared: &SharedState,
    slice_sha256: SliceSha256,
    entry_va: u64,
) -> Result<Option<u64>, TypedError> {
    let (ws_arc, binary_sha256, data_model) =
        open_fn_workspace(shared, slice_sha256, entry_va, 5, 180)?;
    if has_t3_c_tokens(&ws_arc, entry_va, 183)? {
        return Ok(None);
    }
    let tokens = request_t3_tokens(shared, binary_sha256, slice_sha256, entry_va)?;
    publish_c_tokens(
        shared,
        &ws_arc,
        slice_sha256,
        data_model,
        entry_va,
        RenderEngine::Ghidra,
        &tokens,
        184,
    )?;
    Ok(None)
}

/// Opt-in eager T2 (`Preanalyze`): decompile up to [`PREANALYZE_MAX_FNS`] application
/// functions without cached C, in [`PREANALYZE_BATCH`]-function `DecompileT2Batch`
/// round trips ordered by centrality and size. A failed batch does not stop the run;
/// the job fails only when every batch failed. Daemon shutdown ends the run with
/// `DaemonUnavailable`; a later `Preanalyze` skips the functions already done.
fn run_preanalyze(
    shared: &SharedState,
    slice_sha256: SliceSha256,
) -> Result<Option<u64>, TypedError> {
    if !shared.workspace_exists_on_disk(slice_sha256) {
        return Err(TypedError::new(ErrorCode::NotFound, 6));
    }
    let ws_arc = shared.get_or_open_workspace(slice_sha256)?;
    let todo = ws_arc
        .lock()
        .map_err(|_| TypedError::new(ErrorCode::Internal, 190))?
        .select_top_app_fns_for_bg_t2(PREANALYZE_MAX_FNS)
        .map_err(|_| TypedError::new(ErrorCode::Internal, 191))?;

    let mut first_err = None;
    let mut ok_batches = 0usize;
    for chunk in todo.chunks(PREANALYZE_BATCH) {
        if shared.shutdown.load(Ordering::Relaxed) {
            return Err(TypedError::new(ErrorCode::DaemonUnavailable, 5));
        }
        match run_decomp_t2_batch(shared, slice_sha256, chunk) {
            Ok(_) => ok_batches += 1,
            Err(err) => {
                first_err.get_or_insert(err);
            }
        }
    }
    match first_err {
        Some(err) if ok_batches == 0 => Err(err),
        _ => Ok(None),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_claim(
    shared: &SharedState,
    fn_id: FnId,
    slice_sha256: SliceSha256,
    base_rev: u64,
    idempotency_key: Sha256,
    value: lyse_proto::claim::ClaimValue,
    propose_human: bool,
) -> Result<Option<u64>, TypedError> {
    value
        .validate()
        .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 1))?;

    // Validate authoritative workspace identity from `facts.db` `meta` and retrieve
    // `fn.fn_content_hash` for `fn_id.entry_va` (S4, S2, S17).
    let (auth_bin, auth_slice_id, auth_slice_sha, fn_content_hash) =
        shared.validate_claim_workspace_identity(&fn_id, slice_sha256)?;
    let auth_fn_id = FnId {
        binary_sha256: auth_bin,
        slice_id: auth_slice_id,
        entry_va: fn_id.entry_va,
    };

    // §4.4: write-time mechanical checks in Zone 2A for `sig`, `type`, `const`.
    let (tier, mech_check) = if value.kind().supports_mech_check() {
        let sample_path = shared.samples.binary_path(&auth_fn_id.binary_sha256);
        if sample_path.is_file() {
            match shared.transport.send_request(
                auth_fn_id.binary_sha256,
                &sample_path,
                &WorkerRequest::MechCheck {
                    slice_sha256: auth_slice_sha,
                    entry_va: auth_fn_id.entry_va,
                    claim_kind: value.kind(),
                    value: value.clone(),
                },
            ) {
                Ok(WorkerResponse::MechCheckResult(res)) => {
                    let t = if res.passed {
                        SubmittableClaimTier::Evidenced
                    } else {
                        SubmittableClaimTier::Guess
                    };
                    (t, Some(res))
                }
                Ok(WorkerResponse::Error(e)) if e.code == ErrorCode::Unsupported => {
                    (SubmittableClaimTier::Guess, None)
                }
                Ok(WorkerResponse::Error(e)) => return Err(e),
                Err(e) if e.code == ErrorCode::Unsupported => (SubmittableClaimTier::Guess, None),
                Err(e) => return Err(e),
                Ok(_) => return Err(TypedError::new(ErrorCode::WorkerFailed, 130)),
            }
        } else {
            (SubmittableClaimTier::Guess, None)
        }
    } else {
        (SubmittableClaimTier::Guess, None)
    };

    // Forward typed `TrustRequest::SubmitClaim` to `lyse-trustd` over `trustd.sock` (INV-AUTH-1, S17, S25).
    // Only `impl` claims carry a `LyseFnHashV1` function hash; `const` claims use `RangeV1` computed in Zone 2B.
    let claimed_fn_hash = if matches!(value, lyse_proto::claim::ClaimValue::Impl(_)) {
        fn_content_hash
    } else {
        None
    };
    let trust_req = TrustRequest::SubmitClaim(Box::new(SubmitClaimRequest {
        fn_id: auth_fn_id,
        slice_sha256: auth_slice_sha,
        base_rev,
        idempotency_key,
        value: value.clone(),
        claimed_fn_hash,
        tier,
        mech_check,
        propose_human,
    }));

    let trust_resp = send_trust_request(&shared.config.trust_sock_path, &trust_req)?;
    let (claim_id, committed_seq) = match trust_resp {
        TrustResponse::ClaimCommitted {
            claim_id,
            claims_seq,
            ..
        } => (claim_id, claims_seq),
        TrustResponse::Error(err) => return Err(err),
        _ => return Err(TypedError::new(ErrorCode::Internal, 131)),
    };

    // INV-GEN-3: wait until `trust-pub/claims.db` snapshot covers `committed_seq`,
    // then publish a workspace generation with `MANIFEST.claims_seq >= committed_seq`
    // BEFORE marking the claim job `done`!
    let claims_db = shared.config.claims_db_path();
    let observed_seq =
        wait_for_claims_seq(&claims_db, committed_seq, shared.config.claims_sync_timeout)
            .map_err(|_| TypedError::new(ErrorCode::Internal, 132))?;
    if observed_seq < committed_seq {
        return Err(TypedError::new(ErrorCode::Timeout, committed_seq));
    }

    if shared.workspace_exists_on_disk(auth_slice_sha) {
        let ws_arc = shared.get_or_open_workspace(auth_slice_sha)?;
        let mut ws = ws_arc
            .lock()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 133))?;
        let dm = ws.data_model().unwrap_or_default();
        let (overlay_seq, overlay) = load_claims_overlay(&claims_db, &auth_slice_sha, dm)
            .map_err(|_| TypedError::new(ErrorCode::Internal, 134))?;
        let effective_seq = overlay_seq.max(observed_seq).max(ws.current_claims_seq());
        let affected_fn = match value.kind() {
            ClaimKind::Type => None,
            _ => Some(auth_fn_id.entry_va),
        };
        ws.apply_claims_and_publish(
            affected_fn,
            &overlay,
            effective_seq,
            shared.transport.isolation_tier(),
            shared.config.rerender_cached_fn_on_claim,
        )
        .map_err(|_| TypedError::new(ErrorCode::Internal, 135))?;
    }

    Ok(Some(claim_id))
}

fn run_retract_claim(
    shared: &SharedState,
    slice_sha256: SliceSha256,
    claim_id: u64,
) -> Result<Option<u64>, TypedError> {
    shared.validate_retract_workspace_identity(slice_sha256, claim_id)?;

    let claims_db = shared.config.claims_db_path();
    let target_info = lookup_claim_target(&claims_db, claim_id).ok().flatten();

    let trust_resp = send_trust_request(
        &shared.config.trust_sock_path,
        &TrustRequest::RetractClaim { claim_id },
    )?;
    let committed_seq = match trust_resp {
        TrustResponse::ClaimRetracted { claims_seq, .. } => claims_seq,
        TrustResponse::Error(err) => return Err(err),
        _ => return Err(TypedError::new(ErrorCode::Internal, 140)),
    };

    let observed_seq =
        wait_for_claims_seq(&claims_db, committed_seq, shared.config.claims_sync_timeout)
            .map_err(|_| TypedError::new(ErrorCode::Internal, 141))?;
    if observed_seq < committed_seq {
        return Err(TypedError::new(ErrorCode::Timeout, committed_seq));
    }

    if shared.workspace_exists_on_disk(slice_sha256) {
        let ws_arc = shared.get_or_open_workspace(slice_sha256)?;
        let mut ws = ws_arc
            .lock()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 142))?;
        let dm = ws.data_model().unwrap_or_default();
        let (overlay_seq, overlay) = load_claims_overlay(&claims_db, &slice_sha256, dm)
            .map_err(|_| TypedError::new(ErrorCode::Internal, 143))?;
        let effective_seq = overlay_seq.max(observed_seq).max(ws.current_claims_seq());
        let affected_fn = match target_info {
            Some((_, _, ClaimKind::Type)) | None => None,
            Some((_, va, _)) => Some(va),
        };
        ws.apply_claims_and_publish(
            affected_fn,
            &overlay,
            effective_seq,
            shared.transport.isolation_tier(),
            shared.config.rerender_cached_fn_on_claim,
        )
        .map_err(|_| TypedError::new(ErrorCode::Internal, 144))?;
    }

    Ok(Some(claim_id))
}

fn run_check(
    shared: &SharedState,
    claim_id: u64,
    mode: CheckMode,
) -> Result<Option<u64>, TypedError> {
    let claims_db = shared.config.claims_db_path();
    let claim_target = lookup_claim_target(&claims_db, claim_id).ok().flatten();
    let _fn_content_hash = claim_target.and_then(|(slice_sha256, entry_va, _)| {
        if !shared.workspace_exists_on_disk(slice_sha256) {
            return None;
        }
        let ws_arc = shared.get_or_open_workspace(slice_sha256).ok()?;
        let ws = ws_arc.lock().ok()?;
        ws.fn_content_hash(entry_va).ok().flatten()
    });

    // §5.6: `lysed` forwards ONLY `claim_id` and `mode` to `lyse-trustd`.
    let trust_resp = send_trust_request(
        &shared.config.trust_sock_path,
        &TrustRequest::RequestCheck { claim_id, mode },
    )?;
    let (committed_seq, verdict) = match trust_resp {
        TrustResponse::CheckCompleted {
            claims_seq,
            verdict,
            ..
        } => (claims_seq, verdict),
        TrustResponse::Error(err) => return Err(err),
        _ => return Err(TypedError::new(ErrorCode::Internal, 150)),
    };

    let observed_seq =
        wait_for_claims_seq(&claims_db, committed_seq, shared.config.claims_sync_timeout)
            .map_err(|_| TypedError::new(ErrorCode::Internal, 151))?;

    if let Some((slice_sha256, _, _)) =
        claim_target.or_else(|| lookup_claim_target(&claims_db, claim_id).ok().flatten())
        && shared.workspace_exists_on_disk(slice_sha256)
    {
        let ws_arc = shared.get_or_open_workspace(slice_sha256)?;
        let mut ws = ws_arc
            .lock()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 152))?;
        let dm = ws.data_model().unwrap_or_default();
        let (overlay_seq, overlay) =
            load_claims_overlay_checked(&claims_db, &slice_sha256, dm, 153)?;
        let effective_seq = overlay_seq.max(observed_seq).max(ws.current_claims_seq());
        ws.sync_claims_seq_and_publish(&overlay, effective_seq, shared.transport.isolation_tier())
            .map_err(|_| TypedError::new(ErrorCode::Internal, 154))?;
    }

    // Encode §3.8 check exit code in `result_id` for `lyse check --wait` fallback.
    let exit_code: u64 = match verdict {
        Verdict::Pass => 0,
        Verdict::Unsupported => 4,
        Verdict::Fail => 10,
        Verdict::Inconclusive(_) => 11,
    };
    Ok(Some(exit_code))
}

/// Load `ClaimsOverlay` from `trust-pub/claims.db`, returning an empty overlay ONLY when
/// `claims.db` does not exist yet (`NotFound`). If `claims.db` exists and cannot be opened
/// or parsed, return `E_INTEGRITY_FAILURE` so we never publish an empty overlay stamped with
/// a non-zero `claims_seq` (S19).
fn load_claims_overlay_checked(
    claims_db: &Path,
    slice_sha256: &SliceSha256,
    data_model: lyse_render::DataModel,
    err_detail: u64,
) -> Result<(u64, lyse_render::ClaimsOverlay), TypedError> {
    match fs::metadata(claims_db) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok((0, lyse_render::ClaimsOverlay::new(data_model)));
        }
        Err(_) => return Err(TypedError::new(ErrorCode::IntegrityFailure, err_detail)),
        Ok(meta) if !meta.is_file() => {
            return Err(TypedError::new(ErrorCode::IntegrityFailure, err_detail));
        }
        Ok(_) => {}
    }
    load_claims_overlay(claims_db, slice_sha256, data_model)
        .map_err(|_| TypedError::new(ErrorCode::IntegrityFailure, err_detail))
}

fn send_trust_request(sock_path: &Path, req: &TrustRequest) -> Result<TrustResponse, TypedError> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|_| TypedError::new(ErrorCode::DaemonUnavailable, 2))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    write_frame(&mut stream, req).map_err(|_| TypedError::new(ErrorCode::DaemonUnavailable, 3))?;
    read_frame::<_, TrustResponse>(&mut stream, MAX_FRAME_LEN)
        .map_err(|_| TypedError::new(ErrorCode::DaemonUnavailable, 4))
}

#[cfg(test)]
mod run_trace_tests {
    use super::*;
    use crate::zone3::test_support::MockVmBackend;
    use lyse_proto::attest::IsolationTier;
    use lyse_proto::claim::ClaimTier;
    use lyse_proto::wire::{
        SegKind, SegRecord, T0T1Facts, TraceBackendKind, TraceBreakpoint, TraceEndReason,
        TraceScript,
    };
    use lyse_render::ClaimsOverlay;
    use lyse_trace_dap::mock::{MOCK_CANARY, MockAdapterConfig};
    use lyse_vmm::zone3::GuestArch;

    struct StubZone2A;

    impl Zone2ATransport for StubZone2A {
        fn isolation_tier(&self) -> lyse_proto::attest::IsolationTier {
            IsolationTier::MicrovmStrict
        }
        fn prove_capabilities(&self) -> CapabilityMatrix {
            CapabilityMatrix::wave1_default()
        }
        fn send_request(
            &self,
            _b: BinarySha256,
            _p: &Path,
            _r: &WorkerRequest,
        ) -> Result<WorkerResponse, TypedError> {
            Err(TypedError::new(ErrorCode::WorkerFailed, 0))
        }
    }

    pub(super) struct Tmp(pub(super) PathBuf);
    impl Tmp {
        pub(super) fn new(tag: &str) -> Self {
            let p = PathBuf::from(format!("/tmp/ldr-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub(super) fn host_elf() -> TargetFormatIsa {
        match GuestArch::host().unwrap() {
            GuestArch::Aarch64 => TargetFormatIsa::ElfAarch64,
            GuestArch::X86_64 => TargetFormatIsa::ElfX86_64,
        }
    }

    /// Publish a one-segment ELF workspace and its immutable sample copy.
    pub(super) fn make_workspace(state: &Path) -> SliceSha256 {
        let bytes = b"\x7fELF lyse zone3 daemon test sample";
        let slice = SliceSha256::digest(bytes);
        fs::create_dir_all(state.join("samples")).unwrap();
        fs::write(state.join("samples").join(slice.to_string()), bytes).unwrap();
        let facts = T0T1Facts {
            format: host_elf(),
            segs: vec![SegRecord {
                va: 0,
                size: 0x2000,
                file_off: 0,
                file_size: 0x2000,
                perms: 0b101,
                kind: SegKind::Code,
                slice_offset: 0,
            }],
            fns: Vec::new(),
            calls: Vec::new(),
            xrefs: Vec::new(),
            strs: Vec::new(),
            imps: Vec::new(),
            syms: Vec::new(),
            asm_streams: Vec::new(),
            fn_imms: Vec::new(),
            fn_algos: Vec::new(),
            fn_profiles: Vec::new(),
            fn_bounds: Vec::new(),
        };
        let mut ws = WorkspaceStore::open(state, slice, Duration::ZERO).unwrap();
        ws.ingest_t0_t1_and_publish(
            BinarySha256::digest(bytes),
            SliceId::Thin,
            &facts,
            &ClaimsOverlay::default(),
            0,
            IsolationTier::MicrovmStrict,
        )
        .unwrap();
        slice
    }

    fn trace_req(slice: SliceSha256) -> DaemonRequest {
        DaemonRequest::RunTrace(Zone3TraceRequest {
            slice_sha256: slice,
            backend: TraceBackendKind::Auto,
            script: TraceScript {
                stop_on_entry: true,
                breakpoints: vec![TraceBreakpoint { va: 0x1100 }],
                max_stops: 4,
                max_wall_ms: 5_000,
                mem_probes: Vec::new(),
                max_reg_snapshots: 1,
            },
            wait: true,
        })
    }

    fn send_trace(sock: &Path, req: &DaemonRequest) -> RunTraceResponse {
        let mut s = UnixStream::connect(sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write_frame(&mut s, req).unwrap();
        read_frame(&mut s, MAX_FRAME_LEN).unwrap()
    }

    pub(super) fn send_generic(sock: &Path, req: &DaemonRequest) -> DaemonResponse {
        let mut s = UnixStream::connect(sock).unwrap();
        write_frame(&mut s, req).unwrap();
        read_frame(&mut s, MAX_FRAME_LEN).unwrap()
    }

    pub(super) fn job_rows(state: &Path) -> i64 {
        let conn = rusqlite::Connection::open(state.join("daemon/jobs.db")).unwrap();
        conn.query_row("SELECT COUNT(*) FROM job", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn run_trace_over_lysed_sock_end_to_end_with_mock_zone3() {
        let tmp = Tmp::new("e2e");
        let state = tmp.0.as_path();
        let slice = make_workspace(state);

        let mut adapter = MockAdapterConfig::new("/run/lyse/target");
        adapter.load_base = 0x5555_0000;
        adapter.stdout = vec![format!("{MOCK_CANARY} hello\n")];
        adapter.exit_code = 0;
        let backend = Arc::new(MockVmBackend::new(state.join("vms"), adapter));
        let mut cfg = DaemonConfig::new(state.to_path_buf());
        cfg.enable_background_t3 = false;
        cfg.zone3 = Some(Arc::new(Zone3Service::new(vec![backend.clone()])));
        let daemon = LyseDaemon::start(cfg, Arc::new(StubZone2A)).unwrap();

        let caps =
            CapabilityMatrix::from_tsv(&fs::read_to_string(state.join("pub/caps.tsv")).unwrap())
                .unwrap();
        let host = current_host_os_isa().unwrap();
        let run_cell = caps.lookup(CapabilityKey {
            host,
            guest: host.default_guest(),
            target: host_elf(),
            op: Operation::Run,
        });
        assert_eq!(run_cell.level, SupportLevel::Supported);

        let resp = send_trace(daemon.sock_path(), &trace_req(slice));
        let RunTraceResponse::TraceCompleted(done) = resp else {
            panic!("expected TraceCompleted, got {resp:?}");
        };
        assert_eq!(done.slice_sha256, slice);
        let s = &done.summary;
        assert_eq!(s.end, TraceEndReason::Exited);
        assert_eq!(s.stops.len(), 2);
        // image_base 0 from facts.db plus the mock's load base gives the slide.
        assert_eq!(s.stops[1].va, Some(0x1100));
        assert_eq!(s.stops[1].pc, 0x5555_1100);
        assert_eq!(s.max_tier.into_claim_tier(), ClaimTier::Evidenced);
        assert_eq!(s.evidence_zone, 3);
        let blob_dir = state.join("ws").join(slice.to_string()).join("blob");
        for o in &s.outputs {
            let bytes = fs::read(blob_dir.join(o.sha256.to_hex())).unwrap();
            assert_eq!(Sha256::digest(&bytes), o.sha256);
        }
        assert!(!format!("{done:?}").contains(MOCK_CANARY));
        assert!(backend.launched.lock().unwrap().iter().all(|d| !d.exists()));

        // Unknown workspace, legacy Wave 1 `Run`, and no job rows.
        let unknown = send_trace(daemon.sock_path(), &trace_req(SliceSha256::digest(b"none")));
        assert_eq!(
            unknown,
            RunTraceResponse::Error(TypedError::new(ErrorCode::NotFound, 14))
        );
        let legacy = send_generic(
            daemon.sock_path(),
            &DaemonRequest::Run {
                slice_sha256: slice,
                entry_va: 0x1100,
            },
        );
        assert!(matches!(legacy, DaemonResponse::Unsupported { .. }));
        daemon.stop();
        assert_eq!(job_rows(state), 0);
    }

    #[test]
    fn run_trace_without_provisioned_zone3_is_unsupported() {
        let tmp = Tmp::new("unprov");
        let state = tmp.0.as_path();
        let slice = make_workspace(state);
        let mut cfg = DaemonConfig::new(state.to_path_buf());
        cfg.enable_background_t3 = false;
        let daemon = LyseDaemon::start(cfg, Arc::new(StubZone2A)).unwrap();

        let caps =
            CapabilityMatrix::from_tsv(&fs::read_to_string(state.join("pub/caps.tsv")).unwrap())
                .unwrap();
        assert!(
            caps.iter()
                .filter(|(k, _)| k.op == Operation::Run)
                .all(|(_, c)| c.level == SupportLevel::Unsupported)
        );
        for slice in [slice, SliceSha256::digest(b"missing")] {
            let resp = send_trace(daemon.sock_path(), &trace_req(slice));
            assert!(
                matches!(resp, RunTraceResponse::Unsupported { .. }),
                "expected Unsupported, got {resp:?}"
            );
        }
        daemon.stop();
        assert_eq!(job_rows(state), 0);
    }

    #[test]
    fn transfer_claims_reads_authoritative_fn_hashes_from_both_facts_dbs() {
        use lyse_proto::wire::{FnRecord, TransferClaimsResponse};

        let tmp = Tmp::new("transfer");
        let state = tmp.0.as_path();

        let h_shared = FnContentHash {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256::digest(b"shared-fn-hash"),
        };
        let h_only_src = FnContentHash {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256::digest(b"only-src-hash"),
        };

        let make_ws = |label: &[u8], fns: Vec<FnRecord>| -> SliceSha256 {
            let slice = SliceSha256::digest(label);
            let facts = T0T1Facts {
                format: host_elf(),
                segs: vec![SegRecord {
                    va: 0x400000,
                    size: 0x2000,
                    file_off: 0,
                    file_size: 0x2000,
                    perms: 0b101,
                    kind: SegKind::Code,
                    slice_offset: 0,
                }],
                fns,
                calls: Vec::new(),
                xrefs: Vec::new(),
                strs: Vec::new(),
                imps: Vec::new(),
                syms: Vec::new(),
                asm_streams: Vec::new(),
                fn_imms: Vec::new(),
                fn_algos: Vec::new(),
                fn_profiles: Vec::new(),
                fn_bounds: Vec::new(),
            };
            let mut ws = WorkspaceStore::open(state, slice, Duration::ZERO).unwrap();
            ws.ingest_t0_t1_and_publish(
                BinarySha256::digest(label),
                SliceId::Thin,
                &facts,
                &ClaimsOverlay::default(),
                0,
                IsolationTier::MicrovmStrict,
            )
            .unwrap();
            slice
        };

        let src_slice = make_ws(
            b"src-bin-for-transfer",
            vec![
                FnRecord {
                    entry_va: 0x401000,
                    size: 32,
                    is_lib: false,
                    lib_safe_token: None,
                    fn_content_hash: h_shared,
                    block_count: 2,
                    sym: None,
                    sym_safe_token: None,
                    flags: 0,
                },
                FnRecord {
                    entry_va: 0x401100,
                    size: 16,
                    is_lib: false,
                    lib_safe_token: None,
                    fn_content_hash: h_only_src,
                    block_count: 1,
                    sym: None,
                    sym_safe_token: None,
                    flags: 0,
                },
            ],
        );
        let dst_slice = make_ws(
            b"dst-bin-for-transfer",
            vec![FnRecord {
                entry_va: 0x501000,
                size: 32,
                is_lib: false,
                lib_safe_token: None,
                fn_content_hash: h_shared,
                block_count: 2,
                sym: None,
                sym_safe_token: None,
                flags: 0,
            }],
        );

        // Mock `trustd.sock` capturing the forwarded `TrustRequest::TransferClaims`.
        fs::create_dir_all(state.join("run")).unwrap();
        let trust_sock = state.join("run/trustd.sock");
        let trust_listener = UnixListener::bind(&trust_sock).unwrap();
        let mock_trust = thread::spawn(move || {
            let (mut s, _) = trust_listener.accept().unwrap();
            let req: TrustRequest = read_frame(&mut s, MAX_FRAME_LEN).unwrap();
            let TrustRequest::TransferClaims(treq) = req else {
                panic!("expected TrustRequest::TransferClaims, got {req:?}");
            };
            let reply = TrustResponse::TransferCompleted(TransferClaimsResponse {
                src_slice_sha256: treq.src_slice_sha256,
                dst_slice_sha256: treq.dst_slice_sha256,
                claims_seq: 0,
                dry_run: treq.dry_run,
                matched_fns: 1,
                transferred_claims: 1,
                downgraded_from_verified: 0,
                downgraded_from_human: 0,
                skipped_ambiguous: 0,
                skipped_unmatched: 1,
                skipped_existing: 0,
                skipped_refuted: 0,
                skipped_invalid_hash: 0,
            });
            write_frame(&mut s, &reply).unwrap();
            *treq
        });

        let mut cfg = DaemonConfig::new(state.to_path_buf());
        cfg.enable_background_t3 = false;
        let daemon = LyseDaemon::start(cfg, Arc::new(StubZone2A)).unwrap();

        let mut stream = UnixStream::connect(daemon.sock_path()).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        write_frame(
            &mut stream,
            &DaemonRequest::TransferClaims {
                src_slice_sha256: src_slice,
                dst_slice_sha256: dst_slice,
                dry_run: true,
            },
        )
        .unwrap();
        let resp: TransferClaimsDaemonResponse = read_frame(&mut stream, MAX_FRAME_LEN).unwrap();
        let TransferClaimsDaemonResponse::TransferCompleted(summary) = resp else {
            panic!("expected TransferCompleted, got {resp:?}");
        };
        assert!(summary.dry_run);
        assert_eq!(summary.matched_fns, 1);
        assert_eq!(summary.transferred_claims, 1);
        assert_eq!(summary.skipped_unmatched, 1);

        let forwarded = mock_trust.join().unwrap();
        assert_eq!(forwarded.src_slice_sha256, src_slice);
        assert_eq!(forwarded.dst_slice_sha256, dst_slice);
        assert!(forwarded.dry_run);
        assert_eq!(forwarded.src_fns.len(), 2);
        assert_eq!(forwarded.src_fns[0].fn_id.entry_va, 0x401000);
        assert_eq!(forwarded.src_fns[0].fn_content_hash, h_shared);
        assert_eq!(forwarded.src_fns[1].fn_id.entry_va, 0x401100);
        assert_eq!(forwarded.src_fns[1].fn_content_hash, h_only_src);
        assert_eq!(forwarded.dst_fns.len(), 1);
        assert_eq!(forwarded.dst_fns[0].fn_id.entry_va, 0x501000);
        assert_eq!(forwarded.dst_fns[0].fn_content_hash, h_shared);

        daemon.stop();
    }
}

#[cfg(test)]
mod sleigh_dispatch_tests {
    use super::run_trace_tests::{Tmp, host_elf, job_rows, make_workspace, send_generic};
    use super::*;
    use lyse_proto::attest::IsolationTier;
    use lyse_proto::wire::{
        EvalArg, EvalFnResult, EvalMode, EvalStatus, SolveGoal, SolveInputSpec, SolveMode,
        SolveStatus, SolveTransformResult, SolveUnknownReason, SolvedArg,
    };

    /// A Zone 2A transport that records every request and answers with `reply`.
    struct SleighZone2A {
        provisioned: bool,
        reply: Mutex<Option<WorkerResponse>>,
        seen: Mutex<Vec<(BinarySha256, WorkerRequest)>>,
    }

    impl SleighZone2A {
        fn new(provisioned: bool) -> Arc<Self> {
            Arc::new(Self {
                provisioned,
                reply: Mutex::new(None),
                seen: Mutex::new(Vec::new()),
            })
        }

        fn answer(&self, resp: WorkerResponse) {
            *self.reply.lock().unwrap() = Some(resp);
        }

        fn calls(&self) -> usize {
            self.seen.lock().unwrap().len()
        }
    }

    impl Zone2ATransport for SleighZone2A {
        fn isolation_tier(&self) -> IsolationTier {
            IsolationTier::MicrovmStrict
        }
        fn prove_capabilities(&self) -> CapabilityMatrix {
            CapabilityMatrix::wave1_default()
        }
        fn sleigh_provisioned(&self) -> bool {
            self.provisioned
        }
        fn send_request(
            &self,
            b: BinarySha256,
            _p: &Path,
            r: &WorkerRequest,
        ) -> Result<WorkerResponse, TypedError> {
            self.seen.lock().unwrap().push((b, r.clone()));
            self.reply
                .lock()
                .unwrap()
                .clone()
                .ok_or(TypedError::new(ErrorCode::WorkerFailed, 0))
        }
    }

    fn solve_req(slice: SliceSha256) -> SolveTransformRequest {
        SolveTransformRequest {
            slice_sha256: slice,
            entry_va: 0x1100,
            mode: SolveMode::Invert,
            inputs: vec![SolveInputSpec::SymBuf { arg_idx: 0, len: 4 }],
            goal: SolveGoal::RetEq(0),
            max_steps: 10_000,
            timeout_ms: 1_000,
        }
    }

    fn sat(bytes: &[u8]) -> SolveTransformResult {
        SolveTransformResult {
            status: SolveStatus::Sat,
            unknown_reason: SolveUnknownReason::None,
            stages: Vec::new(),
            solutions: vec![SolvedArg {
                arg_idx: 0,
                bytes: bytes.to_vec(),
            }],
            verified_forward: true,
            insns_lifted: 12,
            stages_inverted: 0,
            elapsed_ms: 1,
        }
    }

    fn eval_req(slice: SliceSha256) -> EvalFnRequest {
        EvalFnRequest {
            slice_sha256: slice,
            entry_va: 0x1100,
            mode: EvalMode::Call,
            args: vec![EvalArg::Buf(vec![0; 4]), EvalArg::U64(4)],
            taps: Vec::new(),
            captures: Vec::new(),
            max_insns: 10_000,
        }
    }

    fn eval_ok() -> EvalFnResult {
        EvalFnResult {
            status: EvalStatus::Ok,
            detail_va: 0,
            ret: 7,
            insns: 42,
            out_bufs: vec![(0, vec![1, 2, 3, 4])],
            mem_diffs: Vec::new(),
            tap_hits: Vec::new(),
            probe: None,
        }
    }

    fn start(state: &Path, z: &Arc<SleighZone2A>, enable_eval: bool) -> LyseDaemon {
        let mut cfg = DaemonConfig::new(state.to_path_buf());
        cfg.enable_background_t3 = false;
        cfg.enable_eval = enable_eval;
        LyseDaemon::start(cfg, Arc::clone(z) as Arc<dyn Zone2ATransport>).unwrap()
    }

    fn published_cell(state: &Path, op: Operation) -> SupportLevel {
        let caps =
            CapabilityMatrix::from_tsv(&fs::read_to_string(state.join("pub/caps.tsv")).unwrap())
                .unwrap();
        let host = current_host_os_isa().unwrap();
        caps.lookup(CapabilityKey {
            host,
            guest: host.default_guest(),
            target: host_elf(),
            op,
        })
        .level
    }

    fn unsupported() -> DaemonResponse {
        DaemonResponse::Unsupported {
            reasons: Vec::new(),
        }
    }

    #[test]
    fn without_w_sleigh_both_operations_are_unsupported_and_start_nothing() {
        let tmp = Tmp::new("sleigh-none");
        let state = tmp.0.as_path();
        let slice = make_workspace(state);
        let z = SleighZone2A::new(false);
        // Even `--enable-eval` cannot enable `eval-fn` without the worker.
        let daemon = start(state, &z, true);
        let wave1 = CapabilityMatrix::wave1_default().to_tsv();
        assert_eq!(
            fs::read_to_string(state.join("pub/caps.tsv")).unwrap(),
            wave1,
            "caps.tsv is unchanged without w-sleigh"
        );
        for s in [slice, SliceSha256::digest(b"missing")] {
            let sock = daemon.sock_path();
            let solve = send_generic(sock, &DaemonRequest::SolveTransform(solve_req(s)));
            assert_eq!(solve, unsupported());
            let eval = send_generic(sock, &DaemonRequest::EvalFn(eval_req(s)));
            assert_eq!(eval, unsupported());
        }
        assert_eq!(z.calls(), 0);
        daemon.stop();
        assert_eq!(job_rows(state), 0);
    }

    #[test]
    fn strict_static_mode_solves_but_never_evaluates() {
        let tmp = Tmp::new("sleigh-static");
        let state = tmp.0.as_path();
        let slice = make_workspace(state);
        let z = SleighZone2A::new(true);
        let daemon = start(state, &z, false);
        assert_eq!(
            published_cell(state, Operation::SolveTransform),
            SupportLevel::Supported
        );
        assert_eq!(
            published_cell(state, Operation::EvalFn),
            SupportLevel::Unsupported
        );
        let sock = daemon.sock_path();

        z.answer(WorkerResponse::SolveTransform(Box::new(sat(b"KEY!"))));
        let resp = send_generic(sock, &DaemonRequest::SolveTransform(solve_req(slice)));
        assert_eq!(resp, DaemonResponse::SolveTransform(Box::new(sat(b"KEY!"))));
        {
            let seen = z.seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            // The slice's own Zone 2A session (INV-2A-1) gets the request unchanged.
            assert_eq!(seen[0].0, BinarySha256(*slice.as_sha256()));
            assert_eq!(seen[0].1, WorkerRequest::SolveTransform(solve_req(slice)));
        }

        // `eval-fn` is refused before Zone 2A is reached.
        let eval = send_generic(sock, &DaemonRequest::EvalFn(eval_req(slice)));
        assert_eq!(eval, unsupported());
        assert_eq!(z.calls(), 1);

        // A result that does not answer the request never reaches the client.
        z.answer(WorkerResponse::SolveTransform(Box::new(sat(b"TOO-LONG"))));
        let resp = send_generic(sock, &DaemonRequest::SolveTransform(solve_req(slice)));
        assert_eq!(
            resp,
            DaemonResponse::Error(TypedError::new(
                ErrorCode::WorkerFailed,
                sleigh_detail::MISMATCH
            ))
        );
        z.answer(WorkerResponse::EvalFn(Box::new(eval_ok())));
        let resp = send_generic(sock, &DaemonRequest::SolveTransform(solve_req(slice)));
        assert_eq!(
            resp,
            DaemonResponse::Error(TypedError::new(
                ErrorCode::WorkerFailed,
                sleigh_detail::KIND
            ))
        );
        // A typed Zone 2A error passes through.
        let typed = TypedError::new(ErrorCode::Unsupported, 11);
        z.answer(WorkerResponse::Error(typed));
        let resp = send_generic(sock, &DaemonRequest::SolveTransform(solve_req(slice)));
        assert_eq!(resp, DaemonResponse::Error(typed));

        // An unknown workspace is `not found`; nothing is sent.
        let before = z.calls();
        let missing = SliceSha256::digest(b"missing");
        let resp = send_generic(sock, &DaemonRequest::SolveTransform(solve_req(missing)));
        assert_eq!(
            resp,
            DaemonResponse::Error(TypedError::new(
                ErrorCode::NotFound,
                sleigh_detail::NO_WORKSPACE
            ))
        );
        assert_eq!(z.calls(), before);
        daemon.stop();
        assert_eq!(job_rows(state), 0, "solver queries never touch jobs.db");
    }

    #[test]
    fn enable_eval_runs_eval_fn_on_zone_2a() {
        let tmp = Tmp::new("sleigh-eval");
        let state = tmp.0.as_path();
        let slice = make_workspace(state);
        let z = SleighZone2A::new(true);
        let daemon = start(state, &z, true);
        assert_eq!(
            published_cell(state, Operation::EvalFn),
            SupportLevel::Supported
        );
        let sock = daemon.sock_path();
        z.answer(WorkerResponse::EvalFn(Box::new(eval_ok())));
        let resp = send_generic(sock, &DaemonRequest::EvalFn(eval_req(slice)));
        assert_eq!(resp, DaemonResponse::EvalFn(Box::new(eval_ok())));
        assert_eq!(
            z.seen.lock().unwrap()[0].1,
            WorkerRequest::EvalFn(eval_req(slice))
        );
        // An output buffer for a non-buffer argument does not answer the request.
        let mut bad = eval_ok();
        bad.out_bufs[0].0 = 1;
        z.answer(WorkerResponse::EvalFn(Box::new(bad)));
        let resp = send_generic(sock, &DaemonRequest::EvalFn(eval_req(slice)));
        assert_eq!(
            resp,
            DaemonResponse::Error(TypedError::new(
                ErrorCode::WorkerFailed,
                sleigh_detail::MISMATCH
            ))
        );
        daemon.stop();
        assert_eq!(job_rows(state), 0);
    }
}
