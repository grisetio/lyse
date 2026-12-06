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
use std::time::Duration;

use lyse_proto::attest::{CheckMode, Verdict};
use lyse_proto::caps::{
    CapabilityKey, CapabilityMatrix, DegradedReason, HostOsIsa, Operation, SupportLevel,
    TargetFormatIsa,
};
use lyse_proto::claim::{ClaimKind, SubmittableClaimTier};
use lyse_proto::id::{
    BinarySha256, FnContentHash, FnId, JobId, JobKind, Sha256, SliceId, SliceSha256, job_key,
};
use lyse_proto::manifest::{FnRenderKind, RenderEngine};
use lyse_proto::scm::recv_with_fd;
use lyse_proto::wire::{
    DaemonRequest, DaemonResponse, ErrorCode, MAX_FRAME_LEN, SubmitClaimRequest, TrustRequest,
    TrustResponse, TypedError, WireCodec, WorkerRequest, WorkerResponse, read_frame, write_frame,
};

use crate::claims_reader::{load_claims_overlay, lookup_claim_target, wait_for_claims_seq};
use crate::facts::{DEFAULT_FACTS_PUBLISH_INTERVAL, WorkspaceStore};
use crate::jobs::{
    DEFAULT_JOBS_PUBLISH_INTERVAL, JobPayload, JobStore, PRIORITY_BACKGROUND,
    PRIORITY_INTERACTIVE, QueuedJob,
};
use crate::samples::{DEFAULT_MAX_SAMPLE_BYTES, SampleStore};
use crate::util::{ensure_dir_mode, fill_random, is_regular_file_fd, poll_listener_readable};
use crate::zone2a::{Zone2ATransport, publish_caps_tsv};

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
}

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
    samples: SampleStore,
    workspaces: Mutex<HashMap<SliceSha256, Arc<Mutex<WorkspaceStore>>>>,
    pending_open_fds: Mutex<HashMap<JobId, OwnedFd>>,
    transport: Arc<dyn Zone2ATransport>,
    work_notify: (Mutex<u64>, Condvar),
    shutdown: AtomicBool,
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
    pub fn start(
        config: DaemonConfig,
        transport: Arc<dyn Zone2ATransport>,
    ) -> io::Result<Self> {
        if let Some(parent) = config.sock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_dir_mode(parent, 0o755)?;
        }
        let _ = fs::remove_file(&config.sock_path);
        let listener = UnixListener::bind(&config.sock_path)?;
        fs::set_permissions(&config.sock_path, Permissions::from_mode(0o660))?;
        Self::start_with_listener(config, transport, listener, true)
    }

    /// Start `lysed` using a pre-bound or socket-activated [`UnixListener`].
    pub fn start_with_listener(
        config: DaemonConfig,
        transport: Arc<dyn Zone2ATransport>,
        listener: UnixListener,
        owns_sock_file: bool,
    ) -> io::Result<Self> {
        ensure_dir_mode(&config.state_dir.join("daemon"), 0o700)?;
        ensure_dir_mode(&config.state_dir.join("pub"), 0o755)?;
        ensure_dir_mode(&config.state_dir.join("ws"), 0o755)?;

        // INV-CAP-1 & INV-TIER-1: prove sandbox tier and publish `pub/caps.tsv` at startup.
        let caps = transport.prove_capabilities();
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

        listener.set_nonblocking(true)?;

        let sock_path = config.sock_path.clone();
        let worker_count = config.worker_threads.max(1);

        let shared = Arc::new(SharedState {
            config,
            caps,
            jobs: Mutex::new(jobs),
            samples,
            workspaces: Mutex::new(HashMap::new()),
            pending_open_fds: Mutex::new(HashMap::new()),
            transport,
            work_notify: (Mutex::new(0), Condvar::new()),
            shutdown: AtomicBool::new(false),
        });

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

    let resp = dispatch_request(&shared, req, maybe_fd);
    let _ = write_frame(&mut stream, &resp);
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

        DaemonRequest::JobStatus { job_id } => {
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
                match jobs.enqueue_or_coalesce(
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
                }
            };

            if !coalesced
                && let Ok(mut map) = shared.pending_open_fds.lock()
            {
                map.insert(job_id, fd);
            }
            shared.wake_workers();
            DaemonResponse::JobAccepted { job_id, coalesced }
        }

        DaemonRequest::ViewMiss {
            slice_sha256,
            entry_va,
            kind,
            ..
        } => {
            let (op, job_kind) = match kind {
                FnRenderKind::C => (Operation::DecompFast, JobKind::DecompT2),
                FnRenderKind::Asm => (Operation::Disasm, JobKind::RenderAsm),
            };
            let target = shared.workspace_target_format(slice_sha256);
            if let Err(reasons) = shared.check_capability(op, target) {
                return DaemonResponse::Unsupported { reasons };
            }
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
        let staged = shared
            .jobs
            .try_lock()
            .ok()
            .and_then(|mut jobs| jobs.stage_snapshot_rate_limited().ok().flatten());
        if let Some(s) = staged {
            let _ = s.finalize();
        }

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
    };

    let staged = if let Ok(mut jobs) = shared.jobs.lock() {
        match outcome {
            Ok(result_id) => {
                let _ = jobs.mark_done(job.job_id, result_id);
            }
            Err(err) => {
                let _ = jobs.mark_failed(job.job_id, err);
            }
        }
        // Rate-limited staging (`§4.2` 50 ms) with `fsync`+`rename` performed OUTSIDE the mutex
        // so `lysed.sock` acknowledgements stay well under `G-ACK <= 15 ms`!
        jobs.stage_snapshot_rate_limited().ok().flatten()
    } else {
        None
    };
    if let Some(s) = staged {
        let _ = s.finalize();
    }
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
        WorkerResponse::SliceTable { format, slices } => {
            if slices.is_empty() {
                return Err(TypedError::new(ErrorCode::Unsupported, 1));
            }
            (format, slices)
        }
        WorkerResponse::Error(err) => return Err(err),
        _ => return Err(TypedError::new(ErrorCode::WorkerFailed, 100)),
    };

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
    let mut primary_slice: Option<SliceSha256> = None;

    // Step 2: Validate every slice range with checked arithmetic, store immutable slice copies,
    // run AnalyzeT0T1 in Zone 2A, populate `facts.db`, render `idx/` + `.asm`, and publish!
    for slice_rec in slices {
        let stored_slice = shared
            .samples
            .extract_slice(binary_sha256, file_size, slice_rec.offset, slice_rec.length)
            .map_err(|e| e.to_typed_error())?;

        if primary_slice.is_none() {
            primary_slice = Some(stored_slice.slice_sha256);
            if let Ok(mut jobs) = shared.jobs.lock() {
                let _ = jobs.update_slice(job_id, stored_slice.slice_sha256);
            }
        }

        let t0t1_resp = shared.transport.send_request(
            binary_sha256,
            &sample_path,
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

        let data_model = match facts.format {
            lyse_proto::caps::TargetFormatIsa::PeX86_64 => lyse_render::DataModel::Llp64,
            _ => lyse_render::DataModel::Lp64,
        };

        let ws_arc = shared.get_or_open_workspace(stored_slice.slice_sha256)?;
        let t3_candidates = {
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

            if shared.config.enable_background_t3
                && shared
                    .check_capability(Operation::DecompDeep, Some(facts.format))
                    .is_ok()
            {
                ws.rank_app_functions_by_centrality().unwrap_or_default()
            } else {
                Vec::new()
            }
        };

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

    Ok(None)
}

fn run_view_miss(
    shared: &SharedState,
    slice_sha256: SliceSha256,
    entry_va: u64,
    kind: FnRenderKind,
) -> Result<Option<u64>, TypedError> {
    if !shared.workspace_exists_on_disk(slice_sha256) {
        return Err(TypedError::new(ErrorCode::NotFound, 2));
    }

    let ws_arc = shared.get_or_open_workspace(slice_sha256)?;
    let (binary_sha256, data_model) = {
        let ws = ws_arc
            .lock()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 110))?;
        if !ws
            .has_function(entry_va)
            .map_err(|_| TypedError::new(ErrorCode::Internal, 111))?
        {
            return Err(TypedError::new(ErrorCode::NotFound, entry_va));
        }
        let bin = ws
            .binary_sha256()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 112))?
            .unwrap_or(BinarySha256(*slice_sha256.as_sha256()));
        let dm = ws.data_model().unwrap_or_default();
        (bin, dm)
    };

    let tier = shared.transport.isolation_tier();
    let claims_db = shared.config.claims_db_path();

    match kind {
        FnRenderKind::Asm => {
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
            let sample_path = shared.samples.binary_path(&binary_sha256);
            let resp = shared.transport.send_request(
                binary_sha256,
                &sample_path,
                &WorkerRequest::DecompileT2 {
                    slice_sha256,
                    entry_va,
                },
            )?;
            let (engine, tokens) = match resp {
                WorkerResponse::DecompileResult {
                    entry_va: got,
                    engine,
                    tokens,
                } => {
                    if got != entry_va {
                        return Err(TypedError::new(ErrorCode::WorkerFailed, 114));
                    }
                    (engine, tokens)
                }
                WorkerResponse::Error(err) => return Err(err),
                _ => return Err(TypedError::new(ErrorCode::WorkerFailed, 115)),
            };

            let mut ws = ws_arc
                .lock()
                .map_err(|_| TypedError::new(ErrorCode::Internal, 116))?;
            // INV-GEN-3 & S19: load ClaimsOverlay AFTER the long-running Zone 2A RPC completes,
            // WHILE holding the per-workspace lock, and enforce monotonic `claims_seq`!
            let (claims_seq, overlay) =
                load_claims_overlay_checked(&claims_db, &slice_sha256, data_model, 116)?;
            let effective_claims_seq = claims_seq.max(ws.current_claims_seq());
            ws.publish_decompiled_fn(
                entry_va,
                engine,
                &tokens,
                &overlay,
                effective_claims_seq,
                tier,
                false,
                true,
            )
            .map_err(|_| TypedError::new(ErrorCode::Internal, 117))?;
            Ok(None)
        }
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

    // §8.2 Rule 4: library functions are skipped by background T3.
    if is_lib {
        return Ok(None);
    }

    let sample_path = shared.samples.binary_path(&binary_sha256);
    let resp = shared.transport.send_request(
        binary_sha256,
        &sample_path,
        &WorkerRequest::DecompileT3 {
            slice_sha256,
            entry_va,
        },
    )?;

    let tokens = match resp {
        WorkerResponse::DecompileResult {
            entry_va: got,
            engine: RenderEngine::Ghidra,
            tokens,
        } if got == entry_va => tokens,
        WorkerResponse::Error(err) => return Err(err),
        _ => return Err(TypedError::new(ErrorCode::WorkerFailed, 123)),
    };

    let tier = shared.transport.isolation_tier();
    let claims_db = shared.config.claims_db_path();

    // §8.2 Rule 3 & INV-GEN-3 & S19: lock workspace FIRST, load ClaimsOverlay while holding the
    // workspace lock, enforce monotonic `claims_seq`, raise `c_need_gen`, and publish!
    let mut ws = ws_arc
        .lock()
        .map_err(|_| TypedError::new(ErrorCode::Internal, 124))?;
    let (claims_seq, overlay) =
        load_claims_overlay_checked(&claims_db, &slice_sha256, data_model, 124)?;
    let effective_claims_seq = claims_seq.max(ws.current_claims_seq());
    ws.publish_decompiled_fn(
        entry_va,
        RenderEngine::Ghidra,
        &tokens,
        &overlay,
        effective_claims_seq,
        tier,
        true,
        true,
    )
    .map_err(|_| TypedError::new(ErrorCode::Internal, 125))?;
    Ok(None)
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

    if let Some((slice_sha256, _, _)) = claim_target
        .or_else(|| lookup_claim_target(&claims_db, claim_id).ok().flatten())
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
        ws.sync_claims_seq_and_publish(
            &overlay,
            effective_seq,
            shared.transport.isolation_tier(),
        )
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
