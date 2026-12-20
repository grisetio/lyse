#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(any(test, debug_assertions, feature = "local-guest-test"))]
use std::ffi::{OsStr, OsString};
#[cfg(any(test, debug_assertions, feature = "local-guest-test"))]
use std::process::{Child, Command, Stdio};

use lyse_proto::attest::IsolationTier;
use lyse_proto::caps::CapabilityMatrix;
use lyse_proto::id::{BinarySha256, Sha256};
use lyse_proto::wire::{
    ErrorCode, MAX_FRAME_LEN, TypedError, WorkerRequest, WorkerResponse, read_frame, write_frame,
};
use lyse_render::{PublishMode, write_atomic};
use lyse_vmm::{
    DEFAULT_SCRATCH_QUOTA_MIB, DEFAULT_VSOCK_PORT, DiskAttachment, FileSource, KernelFormat,
    Sandbox, VmHandle, VmSpec, VmZone, VsockEndpoint,
};

use crate::util::ensure_dir_mode;

pub const DEFAULT_MAX_LIVE_VMS: usize = 4;

pub const DEFAULT_VM_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

pub const DEFAULT_VM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

pub const DEFAULT_WORKER_RPC_TIMEOUT: Duration = Duration::from_secs(120);

static SOCK_SEQ: AtomicU64 = AtomicU64::new(0);

pub trait Zone2ATransport: Send + Sync {
    fn isolation_tier(&self) -> IsolationTier;

    fn prove_capabilities(&self) -> CapabilityMatrix;

    fn send_request(
        &self,
        binary_sha256: BinarySha256,
        sample_path: &Path,
        req: &WorkerRequest,
    ) -> Result<WorkerResponse, TypedError>;

    fn t3_provisioned(&self) -> Option<bool> {
        None
    }

    fn sleigh_provisioned(&self) -> bool {
        false
    }

    fn evict_idle(&self) -> Vec<BinarySha256> {
        Vec::new()
    }

    fn active_sessions(&self) -> Vec<BinarySha256> {
        Vec::new()
    }

    fn shutdown_all(&self) {}
}

pub fn publish_caps_tsv(state_dir: &Path, matrix: &CapabilityMatrix) -> io::Result<PathBuf> {
    let pub_dir = state_dir.join("pub");
    ensure_dir_mode(&pub_dir, 0o755)?;
    let tsv = matrix.to_tsv();
    write_atomic(&pub_dir, "caps.tsv", tsv.as_bytes(), PublishMode::ReadOnly)
}

fn accept_with_timeout(listener: &UnixListener, timeout: Duration) -> io::Result<UnixStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                return Ok(stream);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for Zone 2A guest connection",
                    ));
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    }
}

fn exchange_worker_frame(
    stream: &mut UnixStream,
    req: &WorkerRequest,
    rpc_timeout: Duration,
) -> Result<WorkerResponse, TypedError> {
    let _ = stream.set_read_timeout(Some(rpc_timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    write_frame(stream, req).map_err(|_| TypedError::new(ErrorCode::WorkerFailed, 10))?;
    read_frame::<_, WorkerResponse>(stream, MAX_FRAME_LEN)
        .map_err(|_| TypedError::new(ErrorCode::WorkerFailed, 11))
}

fn unique_vm_socket_path(sock_dir: &Path, _binary_sha256: &BinarySha256) -> PathBuf {
    let seq = SOCK_SEQ.fetch_add(1, Ordering::Relaxed);
    let candidate = sock_dir.join(format!("v{}-{seq}.sock", std::process::id()));
    if candidate.as_os_str().len() <= 96 {
        return candidate;
    }
    let short_dir = PathBuf::from(format!("/tmp/lyse-vmm-{}", std::process::id()));
    let _ = ensure_dir_mode(&short_dir, 0o700);
    short_dir.join(format!("v{seq}.sock"))
}

#[derive(Debug, Clone)]
pub struct VmmZone2AConfig {
    pub sock_dir: PathBuf,
    pub kernel_path: PathBuf,
    pub kernel_format: KernelFormat,
    pub initramfs_path: Option<PathBuf>,
    pub rootfs_path: Option<PathBuf>,
    pub rootfs_sha256: Option<Sha256>,
    pub cmdline: String,
    pub vcpus: u8,
    pub ram_mib: u32,
    pub scratch_quota_mib: u32,
    pub vsock_port: u32,
    pub max_live_vms: usize,
    pub idle_timeout: Duration,
    pub connect_timeout: Duration,
    pub rpc_timeout: Duration,
    pub sleigh_provisioned: bool,
}

impl VmmZone2AConfig {
    pub fn new(sock_dir: PathBuf, kernel_path: PathBuf) -> Self {
        Self {
            sock_dir,
            kernel_path,
            kernel_format: KernelFormat::default_for_host(),
            initramfs_path: None,
            rootfs_path: None,
            rootfs_sha256: None,
            cmdline: "quiet panic=-1".to_string(),
            vcpus: 2,
            ram_mib: 512,
            scratch_quota_mib: DEFAULT_SCRATCH_QUOTA_MIB,
            vsock_port: DEFAULT_VSOCK_PORT,
            max_live_vms: DEFAULT_MAX_LIVE_VMS,
            idle_timeout: DEFAULT_VM_IDLE_TIMEOUT,
            connect_timeout: DEFAULT_VM_CONNECT_TIMEOUT,
            rpc_timeout: DEFAULT_WORKER_RPC_TIMEOUT,
            sleigh_provisioned: false,
        }
    }
}

struct LiveVmmSession {
    handle: VmHandle,
    stream: UnixStream,
    sock_path: PathBuf,
    last_used: Instant,
}

impl Drop for LiveVmmSession {
    fn drop(&mut self) {
        let _ = self.handle.kill_and_wait();
        let _ = fs::remove_file(&self.sock_path);
    }
}

pub struct VmmZone2A {
    sandbox: Box<dyn Sandbox + Send + Sync>,
    config: VmmZone2AConfig,
    sessions: Mutex<HashMap<BinarySha256, Arc<Mutex<LiveVmmSession>>>>,
}

impl VmmZone2A {
    pub fn new(
        sandbox: Box<dyn Sandbox + Send + Sync>,
        config: VmmZone2AConfig,
    ) -> io::Result<Self> {
        ensure_dir_mode(&config.sock_dir, 0o700)?;
        Ok(Self {
            sandbox,
            config,
            sessions: Mutex::new(HashMap::new()),
        })
    }

    fn launch_session(
        &self,
        binary_sha256: BinarySha256,
        sample_path: &Path,
    ) -> Result<LiveVmmSession, TypedError> {
        let sock_path = unique_vm_socket_path(&self.config.sock_dir, &binary_sha256);
        let _ = fs::remove_file(&sock_path);
        let listener =
            UnixListener::bind(&sock_path).map_err(|_| TypedError::new(ErrorCode::Internal, 20))?;
        let _ = fs::set_permissions(&sock_path, Permissions::from_mode(0o600));

        let rootfs = match (&self.config.rootfs_path, self.config.rootfs_sha256) {
            (Some(p), Some(h)) => Some(DiskAttachment {
                block_id: "vda".to_string(),
                source: FileSource::Path(p.clone()),
                expected_sha256: Some(h),
            }),
            _ => None,
        };

        let sample = Some(DiskAttachment {
            block_id: "vdb".to_string(),
            source: FileSource::Path(sample_path.to_path_buf()),
            expected_sha256: Some(*binary_sha256.as_sha256()),
        });

        let spec = VmSpec {
            zone: VmZone::Zone2A,
            binary_sha256: Some(binary_sha256),
            vcpus: self.config.vcpus,
            ram_mib: self.config.ram_mib,
            kernel: FileSource::Path(self.config.kernel_path.clone()),
            kernel_format: self.config.kernel_format,
            initramfs: self
                .config
                .initramfs_path
                .as_ref()
                .map(|p| FileSource::Path(p.clone())),
            cmdline: self.config.cmdline.clone(),
            rootfs,
            sample,
            vsock: VsockEndpoint::new(self.config.vsock_port, &sock_path),
            scratch_quota_mib: self.config.scratch_quota_mib,
            #[cfg(debug_assertions)]
            debug_console_stdout: false,
        };

        let mut handle = self.sandbox.launch(&spec).map_err(|e| {
            let _ = fs::remove_file(&sock_path);
            match e {
                lyse_vmm::LaunchError::Refused(_) => TypedError::new(ErrorCode::TierUnavailable, 1),
                lyse_vmm::LaunchError::HashMismatch { .. } => {
                    TypedError::new(ErrorCode::SampleHashMismatch, 1)
                }
                _ => TypedError::new(ErrorCode::WorkerFailed, 21),
            }
        })?;

        let stream = match accept_with_timeout(&listener, self.config.connect_timeout) {
            Ok(s) => s,
            Err(_) => {
                let _ = handle.kill_and_wait();
                let _ = fs::remove_file(&sock_path);
                return Err(TypedError::new(ErrorCode::Timeout, 22));
            }
        };

        Ok(LiveVmmSession {
            handle,
            stream,
            sock_path,
            last_used: Instant::now(),
        })
    }

    fn get_or_launch_session(
        &self,
        binary_sha256: BinarySha256,
        sample_path: &Path,
    ) -> Result<Arc<Mutex<LiveVmmSession>>, TypedError> {
        let mut map = self
            .sessions
            .lock()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 23))?;

        if let Some(existing) = map.get(&binary_sha256) {
            let alive = existing
                .try_lock()
                .map(|mut s| s.handle.try_wait().ok().flatten().is_none())
                .unwrap_or(true);
            if alive {
                return Ok(Arc::clone(existing));
            }
            map.remove(&binary_sha256);
        }

        while map.len() >= self.config.max_live_vms.max(1) {
            let lru_key = map
                .iter()
                .filter_map(|(k, v)| v.try_lock().ok().map(|s| (*k, s.last_used)))
                .min_by_key(|&(_, ts)| ts)
                .map(|(k, _)| k);
            match lru_key {
                Some(k) => {
                    map.remove(&k);
                }
                None => break,
            }
        }

        let session = Arc::new(Mutex::new(self.launch_session(binary_sha256, sample_path)?));
        map.insert(binary_sha256, Arc::clone(&session));
        Ok(session)
    }
}

impl Zone2ATransport for VmmZone2A {
    fn isolation_tier(&self) -> IsolationTier {
        self.sandbox.tier()
    }

    fn sleigh_provisioned(&self) -> bool {
        self.config.sleigh_provisioned
    }

    fn prove_capabilities(&self) -> CapabilityMatrix {
        match self.sandbox.prove() {
            Ok(proof) => match proof.tier {
                IsolationTier::MicrovmStrict => CapabilityMatrix::wave1_default(),
                IsolationTier::ProcessJailedDegraded => {
                    CapabilityMatrix::wave1_default().with_process_jailed_degraded()
                }
            },
            Err(_) => CapabilityMatrix::new(),
        }
    }

    fn send_request(
        &self,
        binary_sha256: BinarySha256,
        sample_path: &Path,
        req: &WorkerRequest,
    ) -> Result<WorkerResponse, TypedError> {
        let session = self.get_or_launch_session(binary_sha256, sample_path)?;
        let mut guard = session
            .lock()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 24))?;
        let res = exchange_worker_frame(&mut guard.stream, req, self.config.rpc_timeout);
        guard.last_used = Instant::now();
        if res.is_err() {
            drop(guard);
            if let Ok(mut map) = self.sessions.lock() {
                map.remove(&binary_sha256);
            }
        }
        res
    }

    fn evict_idle(&self) -> Vec<BinarySha256> {
        let mut evicted = Vec::new();
        let Ok(mut map) = self.sessions.lock() else {
            return evicted;
        };
        let idle_limit = self.config.idle_timeout;
        let to_remove: Vec<BinarySha256> = map
            .iter()
            .filter_map(|(&k, v)| {
                v.try_lock().ok().and_then(|s| {
                    if s.last_used.elapsed() >= idle_limit {
                        Some(k)
                    } else {
                        None
                    }
                })
            })
            .collect();
        for k in to_remove {
            map.remove(&k);
            evicted.push(k);
        }
        evicted
    }

    fn active_sessions(&self) -> Vec<BinarySha256> {
        self.sessions
            .lock()
            .map(|m| m.keys().copied().collect())
            .unwrap_or_default()
    }

    fn shutdown_all(&self) {
        if let Ok(mut map) = self.sessions.lock() {
            map.clear();
        }
    }
}

impl Drop for VmmZone2A {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

#[cfg(any(test, debug_assertions, feature = "local-guest-test"))]
#[derive(Debug, Clone)]
pub struct LocalGuestConfig {
    pub sock_dir: PathBuf,
    pub lyse_guest_bin: PathBuf,
    pub w_native_bin: PathBuf,
    pub w_kuna_bin: Option<PathBuf>,
    pub w_ghidra_bin: Option<PathBuf>,
    pub w_dex_bin: Option<PathBuf>,
    pub w_apple_bin: Option<PathBuf>,
    pub w_sleigh_bin: Option<PathBuf>,
    pub sleigh_dir: Option<PathBuf>,
    pub w_native_args: Vec<OsString>,
    pub w_kuna_args: Vec<OsString>,
    pub w_ghidra_args: Vec<OsString>,
    pub w_sleigh_args: Vec<OsString>,
    isolation_tier: IsolationTier,
    pub max_live_vms: usize,
    pub idle_timeout: Duration,
    pub connect_timeout: Duration,
    pub rpc_timeout: Duration,
}

#[cfg(any(test, debug_assertions, feature = "local-guest-test"))]
impl LocalGuestConfig {
    pub fn new(sock_dir: PathBuf, lyse_guest_bin: PathBuf, w_native_bin: PathBuf) -> Self {
        let w_sleigh_bin = sibling_executable(&w_native_bin, "w-sleigh");
        Self {
            sock_dir,
            lyse_guest_bin,
            w_native_bin,
            w_kuna_bin: None,
            w_ghidra_bin: None,
            w_dex_bin: None,
            w_apple_bin: None,
            w_sleigh_bin,
            sleigh_dir: std::env::var_os("LYSE_SLEIGH_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            w_native_args: Vec::new(),
            w_kuna_args: Vec::new(),
            w_ghidra_args: Vec::new(),
            w_sleigh_args: Vec::new(),
            isolation_tier: IsolationTier::ProcessJailedDegraded,
            max_live_vms: DEFAULT_MAX_LIVE_VMS,
            idle_timeout: DEFAULT_VM_IDLE_TIMEOUT,
            connect_timeout: DEFAULT_VM_CONNECT_TIMEOUT,
            rpc_timeout: DEFAULT_WORKER_RPC_TIMEOUT,
        }
    }

    pub fn isolation_tier(&self) -> IsolationTier {
        self.isolation_tier
    }

    fn w_sleigh_extra_args(&self) -> Vec<OsString> {
        let mut args = self.w_sleigh_args.clone();
        if let Some(dir) = &self.sleigh_dir
            && !args.iter().any(|a| a == "--sleigh-dir")
        {
            args.push("--sleigh-dir".into());
            args.push(dir.clone().into_os_string());
        }
        args
    }

    pub fn with_isolation_tier_for_test_only(mut self, tier: IsolationTier) -> Self {
        self.isolation_tier = tier;
        self
    }
}

#[cfg(any(test, debug_assertions, feature = "local-guest-test"))]
fn sibling_executable(bin: &Path, name: &str) -> Option<PathBuf> {
    let candidate = bin.parent()?.join(name);
    let meta = fs::metadata(&candidate).ok()?;
    (meta.is_file() && meta.permissions().mode() & 0o111 != 0).then_some(candidate)
}

#[cfg(any(test, debug_assertions, feature = "local-guest-test"))]
struct LiveLocalGuestSession {
    child: Child,
    stream: UnixStream,
    sock_path: PathBuf,
    session_dir: PathBuf,
    last_used: Instant,
}

#[cfg(any(test, debug_assertions, feature = "local-guest-test"))]
impl Drop for LiveLocalGuestSession {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.sock_path);
        let _ = fs::remove_dir_all(&self.session_dir);
    }
}

#[cfg(any(test, debug_assertions, feature = "local-guest-test"))]
pub struct LocalGuestZone2A {
    config: LocalGuestConfig,
    sessions: Mutex<HashMap<BinarySha256, Arc<Mutex<LiveLocalGuestSession>>>>,
}

#[cfg(any(test, debug_assertions, feature = "local-guest-test"))]
impl LocalGuestZone2A {
    pub fn new(config: LocalGuestConfig) -> io::Result<Self> {
        ensure_dir_mode(&config.sock_dir, 0o700)?;
        Ok(Self {
            config,
            sessions: Mutex::new(HashMap::new()),
        })
    }

    fn push_worker(
        cmd: &mut Command,
        flag: &str,
        bin: &Path,
        extra: &[OsString],
        sample_path: &Path,
    ) {
        let arg_flag = format!("{flag}-arg");
        cmd.arg(flag).arg(bin);
        for a in extra
            .iter()
            .map(OsString::as_os_str)
            .chain([OsStr::new("--sample"), sample_path.as_os_str()])
        {
            cmd.arg(&arg_flag).arg(a);
        }
    }

    fn launch_session(
        &self,
        binary_sha256: BinarySha256,
        sample_path: &Path,
    ) -> Result<LiveLocalGuestSession, TypedError> {
        let seq = SOCK_SEQ.fetch_add(1, Ordering::Relaxed);
        let session_dir = self
            .config
            .sock_dir
            .join(format!("s{}-{seq}", std::process::id()));
        ensure_dir_mode(&session_dir, 0o700)
            .map_err(|_| TypedError::new(ErrorCode::Internal, 30))?;

        let sock_path = unique_vm_socket_path(&self.config.sock_dir, &binary_sha256);
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).map_err(|_| {
            let _ = fs::remove_dir_all(&session_dir);
            TypedError::new(ErrorCode::Internal, 31)
        })?;
        let _ = fs::set_permissions(&sock_path, Permissions::from_mode(0o600));

        let scratch_dir = session_dir.join("scratch");
        let _ = ensure_dir_mode(&scratch_dir, 0o700);

        let mut cmd = Command::new(&self.config.lyse_guest_bin);
        cmd.arg("--zone")
            .arg("2a")
            .arg("--unix-sock")
            .arg(&sock_path)
            .arg("--no-jail-for-test")
            .arg("--scratch")
            .arg(&scratch_dir);
        Self::push_worker(
            &mut cmd,
            "--w-native",
            &self.config.w_native_bin,
            &self.config.w_native_args,
            sample_path,
        );
        if let Some(ref w_kuna) = self.config.w_kuna_bin {
            Self::push_worker(
                &mut cmd,
                "--w-kuna",
                w_kuna,
                &self.config.w_kuna_args,
                sample_path,
            );
        }
        if let Some(ref w_ghidra) = self.config.w_ghidra_bin {
            Self::push_worker(
                &mut cmd,
                "--w-ghidra",
                w_ghidra,
                &self.config.w_ghidra_args,
                sample_path,
            );
        }
        if let Some(ref w_sleigh) = self.config.w_sleigh_bin {
            Self::push_worker(
                &mut cmd,
                "--w-sleigh",
                w_sleigh,
                &self.config.w_sleigh_extra_args(),
                sample_path,
            );
        }
        if let Some(ref w_dex) = self.config.w_dex_bin {
            cmd.arg("--w-dex")
                .arg(w_dex)
                .arg("--w-dex-arg")
                .arg("--wire")
                .arg("--w-dex-arg")
                .arg("--sample")
                .arg("--w-dex-arg")
                .arg(sample_path);
        }
        if let Some(ref w_apple) = self.config.w_apple_bin {
            cmd.arg("--w-apple")
                .arg(w_apple)
                .arg("--w-apple-arg")
                .arg("--wire")
                .arg("--w-apple-arg")
                .arg("--sample")
                .arg("--w-apple-arg")
                .arg(sample_path);
        }

        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let mut child = cmd.spawn().map_err(|_| {
            let _ = fs::remove_file(&sock_path);
            let _ = fs::remove_dir_all(&session_dir);
            TypedError::new(ErrorCode::WorkerFailed, 35)
        })?;

        let stream = match accept_with_timeout(&listener, self.config.connect_timeout) {
            Ok(s) => s,
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(&sock_path);
                let _ = fs::remove_dir_all(&session_dir);
                return Err(TypedError::new(ErrorCode::Timeout, 36));
            }
        };

        Ok(LiveLocalGuestSession {
            child,
            stream,
            sock_path,
            session_dir,
            last_used: Instant::now(),
        })
    }

    fn get_or_launch_session(
        &self,
        binary_sha256: BinarySha256,
        sample_path: &Path,
    ) -> Result<Arc<Mutex<LiveLocalGuestSession>>, TypedError> {
        let mut map = self
            .sessions
            .lock()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 37))?;

        if let Some(existing) = map.get(&binary_sha256) {
            let alive = existing
                .try_lock()
                .map(|mut s| s.child.try_wait().ok().flatten().is_none())
                .unwrap_or(true);
            if alive {
                return Ok(Arc::clone(existing));
            }
            map.remove(&binary_sha256);
        }

        while map.len() >= self.config.max_live_vms.max(1) {
            let lru_key = map
                .iter()
                .filter_map(|(k, v)| v.try_lock().ok().map(|s| (*k, s.last_used)))
                .min_by_key(|&(_, ts)| ts)
                .map(|(k, _)| k);
            match lru_key {
                Some(k) => {
                    map.remove(&k);
                }
                None => break,
            }
        }

        let session = Arc::new(Mutex::new(self.launch_session(binary_sha256, sample_path)?));
        map.insert(binary_sha256, Arc::clone(&session));
        Ok(session)
    }
}

#[cfg(any(test, debug_assertions, feature = "local-guest-test"))]
impl Zone2ATransport for LocalGuestZone2A {
    fn isolation_tier(&self) -> IsolationTier {
        self.config.isolation_tier
    }

    fn t3_provisioned(&self) -> Option<bool> {
        Some(self.config.w_ghidra_bin.is_some())
    }

    fn sleigh_provisioned(&self) -> bool {
        self.config.w_sleigh_bin.is_some()
    }

    fn prove_capabilities(&self) -> CapabilityMatrix {
        let base = CapabilityMatrix::wave1_default();
        match self.config.isolation_tier {
            IsolationTier::MicrovmStrict => base,
            IsolationTier::ProcessJailedDegraded => base.with_process_jailed_degraded(),
        }
    }

    fn send_request(
        &self,
        binary_sha256: BinarySha256,
        sample_path: &Path,
        req: &WorkerRequest,
    ) -> Result<WorkerResponse, TypedError> {
        let session = self.get_or_launch_session(binary_sha256, sample_path)?;
        let mut guard = session
            .lock()
            .map_err(|_| TypedError::new(ErrorCode::Internal, 38))?;
        let res = exchange_worker_frame(&mut guard.stream, req, self.config.rpc_timeout);
        guard.last_used = Instant::now();
        if res.is_err() {
            drop(guard);
            if let Ok(mut map) = self.sessions.lock() {
                map.remove(&binary_sha256);
            }
        }
        res
    }

    fn evict_idle(&self) -> Vec<BinarySha256> {
        let mut evicted = Vec::new();
        let Ok(mut map) = self.sessions.lock() else {
            return evicted;
        };
        let idle_limit = self.config.idle_timeout;
        let to_remove: Vec<BinarySha256> = map
            .iter()
            .filter_map(|(&k, v)| {
                v.try_lock().ok().and_then(|s| {
                    if s.last_used.elapsed() >= idle_limit {
                        Some(k)
                    } else {
                        None
                    }
                })
            })
            .collect();
        for k in to_remove {
            map.remove(&k);
            evicted.push(k);
        }
        evicted
    }

    fn active_sessions(&self) -> Vec<BinarySha256> {
        self.sessions
            .lock()
            .map(|m| m.keys().copied().collect())
            .unwrap_or_default()
    }

    fn shutdown_all(&self) {
        if let Ok(mut map) = self.sessions.lock() {
            map.clear();
        }
    }
}

#[cfg(any(test, debug_assertions, feature = "local-guest-test"))]
impl Drop for LocalGuestZone2A {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

#[cfg(test)]
mod local_guest_tests {
    use super::*;

    #[test]
    fn workers_are_passed_directly_with_their_arguments() {
        let mut cmd = Command::new("/bin/lyse-guest");
        LocalGuestZone2A::push_worker(
            &mut cmd,
            "--w-kuna",
            Path::new("/bin/w-kuna"),
            &["--kuna-bin".into(), "/opt/kuna it's".into()],
            Path::new("/state/samples/ab cd"),
        );
        LocalGuestZone2A::push_worker(
            &mut cmd,
            "--w-native",
            Path::new("/bin/w-native"),
            &[],
            Path::new("/s"),
        );
        let args: Vec<&OsStr> = cmd.get_args().collect();
        let want: [&str; 14] = [
            "--w-kuna",
            "/bin/w-kuna",
            "--w-kuna-arg",
            "--kuna-bin",
            "--w-kuna-arg",
            "/opt/kuna it's",
            "--w-kuna-arg",
            "--sample",
            "--w-kuna-arg",
            "/state/samples/ab cd",
            "--w-native",
            "/bin/w-native",
            "--w-native-arg",
            "--sample",
        ];
        assert_eq!(args[..14], want.map(OsStr::new));
        assert_eq!(args[14..], [OsStr::new("--w-native-arg"), OsStr::new("/s")]);
    }

    fn make_file(path: &Path, mode: u32) {
        fs::write(path, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn w_sleigh_is_discovered_next_to_w_native_and_gets_sample_and_sleigh_dir() {
        let dir = std::env::temp_dir().join(format!(
            "lyse-z2a-sleigh-{}-{}",
            std::process::id(),
            SOCK_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let native = dir.join("w-native");
        make_file(&native, 0o755);
        let new =
            || LocalGuestConfig::new(dir.join("sock"), dir.join("lyse-guest"), native.clone());

        let cfg = new();
        assert_eq!(cfg.w_sleigh_bin, None);
        let sleigh = dir.join("w-sleigh");
        make_file(&sleigh, 0o644);
        assert_eq!(new().w_sleigh_bin, None);
        fs::create_dir_all(dir.join("w-sleigh.d")).unwrap();
        assert_eq!(sibling_executable(&native, "w-sleigh.d"), None);

        make_file(&sleigh, 0o755);
        let mut cfg = new();
        assert_eq!(cfg.w_sleigh_bin.as_deref(), Some(sleigh.as_path()));
        cfg.sleigh_dir = Some(PathBuf::from("/opt/sleigh specs"));
        cfg.w_sleigh_args = vec!["--lockdown".into()];
        let z = LocalGuestZone2A::new(cfg.clone()).unwrap();
        assert!(z.sleigh_provisioned());

        let mut cmd = Command::new("/bin/lyse-guest");
        LocalGuestZone2A::push_worker(
            &mut cmd,
            "--w-sleigh",
            &sleigh,
            &cfg.w_sleigh_extra_args(),
            Path::new("/state/samples/s"),
        );
        let args: Vec<&OsStr> = cmd.get_args().collect();
        let want = [
            "--w-sleigh",
            sleigh.to_str().unwrap(),
            "--w-sleigh-arg",
            "--lockdown",
            "--w-sleigh-arg",
            "--sleigh-dir",
            "--w-sleigh-arg",
            "/opt/sleigh specs",
            "--w-sleigh-arg",
            "--sample",
            "--w-sleigh-arg",
            "/state/samples/s",
        ];
        assert_eq!(args, want.map(OsStr::new));

        let mut explicit = cfg.clone();
        explicit.w_sleigh_args = vec!["--sleigh-dir".into(), "/explicit".into()];
        assert_eq!(
            explicit.w_sleigh_extra_args(),
            vec![OsString::from("--sleigh-dir"), OsString::from("/explicit")]
        );

        cfg.w_sleigh_bin = None;
        assert!(!LocalGuestZone2A::new(cfg).unwrap().sleigh_provisioned());
        fs::remove_dir_all(&dir).unwrap();
    }
}
