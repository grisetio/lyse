//! Zone 2B ephemeral verifier launch interface, minimal privilege-dropping spawner
//! protocol (§5.3, §5.6, INV-1A-2, INV-2B-1..4, INV-TIER-2), and `Zone2BRunner` trait.
//!
//! `lyse-trustd` links NO VMM code (`INV-1A-2`). Instead, it communicates over an
//! inherited Unix socketpair with `lyse-trust-spawner`, which accepts a closed set
//! of three minimal message types (`SpawnVmm`, `KillVm`, `ProveVmm`), drops
//! privileges to `lyse-verify`, enforces host confinement (`nix/seatbelt-vmm.sb`
//! on macOS, `PR_SET_NO_NEW_PRIVS` + `--apply-confinement` on Linux), and execs
//! `lyse-vmm`. The spawner reads NO target bytes and has NO access to signing keys.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use lyse_proto::attest::IsolationTier;
use lyse_proto::id::Sha256;
use lyse_proto::scm::{recv_with_fd, send_with_fd};
use lyse_proto::wire::{
    ErrorCode, MAX_FRAME_LEN, TypedError, TypedVerdict, WorkerRequest, WorkerResponse, read_frame,
    write_frame,
};

/// Default vsock port matching `lyse_vmm::sandbox::DEFAULT_VSOCK_PORT`.
pub const DEFAULT_VSOCK_PORT: u32 = 5000;

/// Single-byte `SCM_RIGHTS` tags used to pass the three read-only FDs to the spawner.
const FD_TAG_KERNEL: u8 = b'K';
const FD_TAG_ROOTFS: u8 = b'R';
const FD_TAG_SAMPLE: u8 = b'S';

/// Fixed child file descriptor slots handed to `lyse-vmm` across `execv`.
pub const CHILD_KERNEL_FD: RawFd = 3;
pub const CHILD_ROOTFS_FD: RawFd = 4;
pub const CHILD_SAMPLE_FD: RawFd = 5;

/// Maximum wire size of one spawner request frame.
const MAX_SPAWN_REQ_LEN: usize = 8192;

/// Maximum stdout bytes read from `lyse-vmm --prove`.
const MAX_PROVE_STDOUT_BYTES: usize = 8192;

/// Request parameters for spawning one ephemeral Zone 2B `lyse-vmm` process (§5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnVmmRequest {
    pub vsock_path: PathBuf,
    pub vsock_port: u32,
    pub binary_sha256: Sha256,
    pub rootfs_sha256: Sha256,
    pub vcpus: u8,
    pub ram_mib: u32,
    pub scratch_mib: u32,
    pub timeout_secs: u32,
}

/// Closed message set accepted by `lyse-trust-spawner` over the control socketpair.
///
/// The spawner reads zero target bytes and has zero access to signing keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpawnerRequest {
    /// Tag 1: followed by 3 `SCM_RIGHTS` FDs (`K` = kernel, `R` = rootfs, `S` = sample).
    SpawnVmm(SpawnVmmRequest),
    /// Tag 2: unconditionally `SIGKILL` and reap a tracked ephemeral VM child PID (`INV-2B-1`).
    KillVm { pid: i32 },
    /// Tag 3: execute `lyse-vmm --prove` as `lyse-verify` and return proven tier (`INV-TIER-2`).
    ProveVmm,
}

impl SpawnerRequest {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut body = Vec::with_capacity(128);
        match self {
            Self::SpawnVmm(req) => {
                let path_str = req.vsock_path.to_str().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 vsock path")
                })?;
                let path_bytes = path_str.as_bytes();
                if path_bytes.is_empty() || path_bytes.len() > 1024 || path_bytes.contains(&0) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid vsock path",
                    ));
                }
                body.push(1u8);
                body.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
                body.extend_from_slice(path_bytes);
                body.extend_from_slice(&req.vsock_port.to_le_bytes());
                body.extend_from_slice(req.binary_sha256.as_bytes());
                body.extend_from_slice(req.rootfs_sha256.as_bytes());
                body.push(req.vcpus);
                body.extend_from_slice(&req.ram_mib.to_le_bytes());
                body.extend_from_slice(&req.scratch_mib.to_le_bytes());
                body.extend_from_slice(&req.timeout_secs.to_le_bytes());
            }
            Self::KillVm { pid } => {
                body.push(2u8);
                body.extend_from_slice(&pid.to_le_bytes());
            }
            Self::ProveVmm => {
                body.push(3u8);
            }
        }

        let mut frame = Vec::with_capacity(4 + body.len());
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(&body);
        Ok(frame)
    }

    /// Decode one spawner request frame. Returns `Ok(None)` on clean EOF.
    pub fn decode_opt(stream: &mut UnixStream) -> io::Result<Option<Self>> {
        let mut len_buf = [0u8; 4];
        match stream.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 || len > MAX_SPAWN_REQ_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid spawner request length",
            ));
        }
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body)?;

        match body[0] {
            1u8 => {
                let mut pos = 1usize;
                if pos + 4 > body.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated path len",
                    ));
                }
                let path_len = u32::from_le_bytes([
                    body[pos],
                    body[pos + 1],
                    body[pos + 2],
                    body[pos + 3],
                ]) as usize;
                pos += 4;
                // Remaining fixed tail: vsock_port(4) + bin_sha(32) + rootfs_sha(32)
                // + vcpus(1) + ram_mib(4) + scratch_mib(4) + timeout_secs(4) = 81 bytes.
                if path_len == 0 || path_len > 1024 || pos + path_len + 81 != body.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed SpawnVmm frame",
                    ));
                }
                let path_slice = &body[pos..pos + path_len];
                if path_slice.contains(&0) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "NUL in vsock path",
                    ));
                }
                let path_str = core::str::from_utf8(path_slice).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 vsock path")
                })?;
                pos += path_len;

                let vsock_port = u32::from_le_bytes([
                    body[pos],
                    body[pos + 1],
                    body[pos + 2],
                    body[pos + 3],
                ]);
                pos += 4;
                let bin_arr: [u8; 32] = body[pos..pos + 32].try_into().expect("32 bytes");
                pos += 32;
                let rootfs_arr: [u8; 32] = body[pos..pos + 32].try_into().expect("32 bytes");
                pos += 32;
                let vcpus = body[pos];
                pos += 1;
                let ram_mib = u32::from_le_bytes([
                    body[pos],
                    body[pos + 1],
                    body[pos + 2],
                    body[pos + 3],
                ]);
                pos += 4;
                let scratch_mib = u32::from_le_bytes([
                    body[pos],
                    body[pos + 1],
                    body[pos + 2],
                    body[pos + 3],
                ]);
                pos += 4;
                let timeout_secs = u32::from_le_bytes([
                    body[pos],
                    body[pos + 1],
                    body[pos + 2],
                    body[pos + 3],
                ]);

                Ok(Some(Self::SpawnVmm(SpawnVmmRequest {
                    vsock_path: PathBuf::from(path_str),
                    vsock_port,
                    binary_sha256: Sha256::from_bytes(bin_arr),
                    rootfs_sha256: Sha256::from_bytes(rootfs_arr),
                    vcpus,
                    ram_mib,
                    scratch_mib,
                    timeout_secs,
                })))
            }
            2u8 => {
                if body.len() != 5 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed KillVm frame",
                    ));
                }
                let pid = i32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                Ok(Some(Self::KillVm { pid }))
            }
            3u8 => {
                if body.len() != 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed ProveVmm frame",
                    ));
                }
                Ok(Some(Self::ProveVmm))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown spawner message tag",
            )),
        }
    }
}

/// Closed response returned by `lyse-trust-spawner` to `lyse-trustd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpawnerResponse {
    Started { pid: i32 },
    Killed,
    Proven { tier: IsolationTier },
    Failed { errno: i32 },
}

impl SpawnerResponse {
    pub fn write_to(&self, stream: &mut UnixStream) -> io::Result<()> {
        let mut buf = [0u8; 5];
        match self {
            Self::Started { pid } => {
                buf[0] = 1;
                buf[1..5].copy_from_slice(&pid.to_le_bytes());
            }
            Self::Killed => {
                buf[0] = 2;
            }
            Self::Proven { tier } => {
                buf[0] = 3;
                buf[1..5].copy_from_slice(&i32::from(tier.as_u8()).to_le_bytes());
            }
            Self::Failed { errno } => {
                buf[0] = 4;
                buf[1..5].copy_from_slice(&errno.to_le_bytes());
            }
        }
        stream.write_all(&buf)?;
        stream.flush()
    }

    pub fn read_from(stream: &mut UnixStream) -> io::Result<Self> {
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf)?;
        let val = i32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]);
        match buf[0] {
            1 => Ok(Self::Started { pid: val }),
            2 => Ok(Self::Killed),
            3 => {
                let tier = u8::try_from(val)
                    .ok()
                    .and_then(IsolationTier::from_u8)
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid isolation tier byte")
                    })?;
                Ok(Self::Proven { tier })
            }
            4 => Ok(Self::Failed { errno: val }),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid spawner response tag",
            )),
        }
    }
}

/// Input bundle prepared by `lyse-trustd` for one ephemeral Zone 2B check (§5.6).
#[derive(Debug, Clone)]
pub struct Zone2BCheckInput {
    /// Per-check Unix socket path inside `<state>/trust-v2b/<nonce_hex>.sock`.
    pub vsock_path: PathBuf,
    /// Optional target GID (`lyse-verify`) applied via `chown` to the per-check socket (S15).
    pub vsock_gid: Option<u32>,
    /// Path to trusted guest kernel inside `<state>/trust/`.
    pub kernel_path: PathBuf,
    /// Path to trusted verifier rootfs image inside `<state>/trust/`.
    pub verifier_image_path: PathBuf,
    /// Path to trustd's own opaque copy of the sample inside `<state>/trust/samples/`.
    pub sample_copy_path: PathBuf,
    /// Verified SHA-256 of the target sample copy (`INV-2B-3`).
    pub binary_sha256: Sha256,
    /// Verified SHA-256 of the verifier rootfs image (`INV-2B-3`, `INV-VMM-3`).
    pub rootfs_sha256: Sha256,
    /// Typed `WorkerRequest::VerifyCheck` message containing nonce, seed, identity, claim, policy.
    pub request: WorkerRequest,
    /// Expected 256-bit nonce bound to this per-check channel (INV-2B-2, INV-ATT-2).
    pub expected_nonce: [u8; 32],
    /// Hard wall-clock timeout for the check.
    pub timeout: Duration,
}

/// Injectable Zone 2B execution backend for `lyse-trustd`.
///
/// Production uses [`SpawnerZone2BRunner`] (which talks to `lyse-trust-spawner` -> `lyse-vmm`);
/// unit and integration tests can inject mock or real-socket runners.
pub trait Zone2BRunner: Send + Sync {
    /// Isolation tier proven by Zone 1A itself (INV-TIER-2).
    fn isolation_tier(&self) -> IsolationTier;

    /// True when this runner requires production `verify_uid != trust_uid` separation
    /// for `IsolationTier::MicrovmStrict` (false only for injected test runners).
    fn requires_verify_uid_separation(&self) -> bool {
        false
    }

    /// Launch one ephemeral Zone 2B verifier, send `input.request` ONLY over its per-check
    /// channel, receive one `TypedVerdict`, and destroy the verifier (INV-2B-1, INV-2B-2).
    fn run_check(&self, input: &Zone2BCheckInput) -> Result<TypedVerdict, TypedError>;
}

/// Send `ProveVmm` over a `lyse-trust-spawner` control socketpair and return the proven tier.
pub fn prove_vmm_on_stream(control: &mut UnixStream) -> io::Result<IsolationTier> {
    let encoded = SpawnerRequest::ProveVmm.encode()?;
    control.write_all(&encoded)?;
    control.flush()?;
    match SpawnerResponse::read_from(control)? {
        SpawnerResponse::Proven { tier } => Ok(tier),
        SpawnerResponse::Failed { errno } => Err(io::Error::from_raw_os_error(errno)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected spawner response to ProveVmm: {other:?}"),
        )),
    }
}

/// Production `Zone2BRunner` backed by a `lyse-trust-spawner` child over a Unix socketpair.
pub struct SpawnerZone2BRunner {
    isolation_tier: IsolationTier,
    control: Mutex<UnixStream>,
    enforce_verify_uid_separation: bool,
    expected_peer_uid: u32,
    verify_gid: Option<u32>,
    vcpus: u8,
    ram_mib: u32,
    scratch_mib: u32,
    vsock_port: u32,
}

impl SpawnerZone2BRunner {
    /// Production constructor (`INV-TIER-2`): runs `ProveVmm` through `lyse-trust-spawner`
    /// -> `lyse-vmm --prove` and sets `isolation_tier` strictly from that proof result.
    ///
    /// Refuses `IsolationTier::MicrovmStrict` whenever `verify_uid` is unset or equals `trust_uid`.
    pub fn connect_and_prove(
        mut control: UnixStream,
        trust_uid: u32,
        verify_uid: Option<u32>,
    ) -> io::Result<Self> {
        let tier = prove_vmm_on_stream(&mut control)?;
        if tier == IsolationTier::MicrovmStrict {
            match verify_uid {
                Some(vuid) if vuid != trust_uid => {}
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "refusing microvm-strict: verify_uid must be set and distinct from trust_uid (INV-TIER-2)",
                    ));
                }
            }
        }
        Ok(Self {
            isolation_tier: tier,
            control: Mutex::new(control),
            enforce_verify_uid_separation: true,
            expected_peer_uid: verify_uid.unwrap_or(trust_uid),
            verify_gid: None,
            vcpus: 2,
            ram_mib: 512,
            scratch_mib: 1024,
            vsock_port: DEFAULT_VSOCK_PORT,
        })
    }

    /// Explicit test-only constructor bypassing startup `ProveVmm` and `verify_uid` separation.
    pub fn new_for_test(isolation_tier: IsolationTier, control: UnixStream) -> Self {
        // SAFETY: `geteuid` has no preconditions.
        let current_uid = unsafe { libc::geteuid() } as u32;
        Self {
            isolation_tier,
            control: Mutex::new(control),
            enforce_verify_uid_separation: false,
            expected_peer_uid: current_uid,
            verify_gid: None,
            vcpus: 2,
            ram_mib: 512,
            scratch_mib: 1024,
            vsock_port: DEFAULT_VSOCK_PORT,
        }
    }

    /// Override the expected peer UID checked on accepted per-check Zone 2B connections (`INV-2B-4`).
    pub fn with_expected_peer_uid(mut self, expected_peer_uid: u32) -> Self {
        self.expected_peer_uid = expected_peer_uid;
        self
    }

    /// Configure the target `verify_gid` group ownership applied to per-check sockets (S15).
    pub fn with_verify_gid(mut self, verify_gid: Option<u32>) -> Self {
        self.verify_gid = verify_gid;
        self
    }

    pub fn with_resources(mut self, vcpus: u8, ram_mib: u32, scratch_mib: u32) -> Self {
        self.vcpus = vcpus;
        self.ram_mib = ram_mib;
        self.scratch_mib = scratch_mib;
        self
    }

    /// Ask `lyse-trust-spawner` to `SIGKILL` and reap a tracked child PID (`INV-2B-1`).
    pub fn kill_vm(&self, pid: i32) -> io::Result<()> {
        let mut ctrl = self
            .control
            .lock()
            .map_err(|_| io::Error::other("spawner control mutex poisoned"))?;
        send_kill_vm(&mut ctrl, pid)
    }

    /// Run `ProveVmm` on an existing spawner connection.
    pub fn prove_vmm(&self) -> io::Result<IsolationTier> {
        let mut ctrl = self
            .control
            .lock()
            .map_err(|_| io::Error::other("spawner control mutex poisoned"))?;
        prove_vmm_on_stream(&mut ctrl)
    }
}

fn send_kill_vm(ctrl: &mut UnixStream, pid: i32) -> io::Result<()> {
    let encoded = SpawnerRequest::KillVm { pid }.encode()?;
    ctrl.write_all(&encoded)?;
    ctrl.flush()?;
    match SpawnerResponse::read_from(ctrl)? {
        SpawnerResponse::Killed => Ok(()),
        SpawnerResponse::Failed { errno } => Err(io::Error::from_raw_os_error(errno)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected spawner response to KillVm: {other:?}"),
        )),
    }
}

impl Zone2BRunner for SpawnerZone2BRunner {
    fn isolation_tier(&self) -> IsolationTier {
        self.isolation_tier
    }

    fn requires_verify_uid_separation(&self) -> bool {
        self.enforce_verify_uid_separation
    }

    fn run_check(&self, input: &Zone2BCheckInput) -> Result<TypedVerdict, TypedError> {
        // Open all three files O_RDONLY from trustd's own directories (INV-2B-3).
        let kernel_file = File::open(&input.kernel_path)
            .map_err(|_| TypedError::new(ErrorCode::Internal, 101))?;
        let rootfs_file = File::open(&input.verifier_image_path)
            .map_err(|_| TypedError::new(ErrorCode::Internal, 102))?;
        let sample_file = File::open(&input.sample_copy_path)
            .map_err(|_| TypedError::new(ErrorCode::Internal, 103))?;

        // Bind per-check Unix socket inside `<state>/trust-v2b/` (INV-2B-2, INV-2B-4, S15).
        if let Some(parent) = input.vsock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|_| TypedError::new(ErrorCode::Internal, 104))?;
        }
        let _ = fs::remove_file(&input.vsock_path);
        let listener = UnixListener::bind(&input.vsock_path)
            .map_err(|_| TypedError::new(ErrorCode::Internal, 104))?;

        struct SocketCleanup(PathBuf);
        impl Drop for SocketCleanup {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let _sock_guard = SocketCleanup(input.vsock_path.clone());

        let target_gid = input.vsock_gid.or(self.verify_gid);
        crate::crypto::set_group_and_mode(&input.vsock_path, target_gid, 0o660)
            .map_err(|_| TypedError::new(ErrorCode::Internal, 107))?;
        listener
            .set_nonblocking(true)
            .map_err(|_| TypedError::new(ErrorCode::Internal, 105))?;

        let timeout_secs = input.timeout.as_secs().clamp(1, 3600) as u32;
        let spawn_req = SpawnVmmRequest {
            vsock_path: input.vsock_path.clone(),
            vsock_port: self.vsock_port,
            binary_sha256: input.binary_sha256,
            rootfs_sha256: input.rootfs_sha256,
            vcpus: self.vcpus,
            ram_mib: self.ram_mib,
            scratch_mib: self.scratch_mib,
            timeout_secs,
        };

        let pid = {
            let mut ctrl = self
                .control
                .lock()
                .map_err(|_| TypedError::new(ErrorCode::Internal, 106))?;
            let encoded = SpawnerRequest::SpawnVmm(spawn_req)
                .encode()
                .map_err(|_| TypedError::new(ErrorCode::Internal, 113))?;
            ctrl.write_all(&encoded)
                .and_then(|()| ctrl.flush())
                .map_err(|_| TypedError::new(ErrorCode::WorkerFailed, 114))?;
            send_with_fd(&ctrl, &[FD_TAG_KERNEL], kernel_file.as_fd())
                .map_err(|_| TypedError::new(ErrorCode::WorkerFailed, 110))?;
            send_with_fd(&ctrl, &[FD_TAG_ROOTFS], rootfs_file.as_fd())
                .map_err(|_| TypedError::new(ErrorCode::WorkerFailed, 111))?;
            send_with_fd(&ctrl, &[FD_TAG_SAMPLE], sample_file.as_fd())
                .map_err(|_| TypedError::new(ErrorCode::WorkerFailed, 112))?;
            match SpawnerResponse::read_from(&mut ctrl)
                .map_err(|_| TypedError::new(ErrorCode::WorkerFailed, 115))?
            {
                SpawnerResponse::Started { pid } => pid,
                SpawnerResponse::Failed { errno } => {
                    return Err(TypedError::new(ErrorCode::WorkerFailed, errno as u64));
                }
                _ => return Err(TypedError::new(ErrorCode::WorkerFailed, 116)),
            }
        };

        // Ensure the ephemeral Zone 2B VM is unconditionally destroyed via the spawner
        // on exit (avoids cross-UID EPERM when `lyse-trust` != `lyse-verify`, INV-2B-1).
        struct VmKillGuard<'a> {
            control: &'a Mutex<UnixStream>,
            pid: i32,
        }
        impl Drop for VmKillGuard<'_> {
            fn drop(&mut self) {
                if self.pid > 0
                    && let Ok(mut ctrl) = self.control.lock()
                {
                    let _ = send_kill_vm(&mut ctrl, self.pid);
                }
            }
        }
        let _vm_guard = VmKillGuard {
            control: &self.control,
            pid,
        };

        // Wait for the single connection from Zone 2B within `input.timeout`.
        let deadline = Instant::now() + input.timeout;
        let mut conn = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(TypedError::new(ErrorCode::Timeout, 120));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return Err(TypedError::new(ErrorCode::WorkerFailed, 121)),
            }
        };

        // S24 / INV-2B-4: Verify kernel peer UID strictly equals `expected_peer_uid`
        // (`lyse-verify`, or `trust_uid` when `verify_uid` is unset) BEFORE writing
        // the nonce and seed to the channel.
        let peer = lyse_proto::scm::peer_uid(&conn)
            .map_err(|_| TypedError::new(ErrorCode::Unauthorized, 126))?;
        if peer != self.expected_peer_uid {
            return Err(TypedError::new(ErrorCode::Unauthorized, u64::from(peer)));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TypedError::new(ErrorCode::Timeout, 122));
        }
        let _ = conn.set_nonblocking(false);
        let _ = conn.set_read_timeout(Some(remaining));
        let _ = conn.set_write_timeout(Some(remaining));

        write_frame(&mut conn, &input.request)
            .map_err(|_| TypedError::new(ErrorCode::WorkerFailed, 123))?;

        let resp: WorkerResponse = read_frame(&mut conn, MAX_FRAME_LEN)
            .map_err(|_| TypedError::new(ErrorCode::WorkerFailed, 124))?;

        match resp {
            WorkerResponse::TypedVerdict(v) => Ok(v),
            WorkerResponse::Error(err) => Err(err),
            _ => Err(TypedError::new(ErrorCode::WorkerFailed, 125)),
        }
    }
}

/// Configuration for the minimal `lyse-trust-spawner` binary (§5.3).
#[derive(Debug, Clone)]
pub struct SpawnerConfig {
    /// Fixed executable path of `lyse-vmm`.
    pub vmm_path: PathBuf,
    /// Required parent directory for per-check vsock paths (`<state>/trust-v2b`).
    pub allowed_vsock_dir: Option<PathBuf>,
    /// Target unprivileged UID (`lyse-verify`) to drop to before `execv`.
    pub verify_uid: Option<u32>,
    /// Target unprivileged GID (`lyse-verify`) to drop to before `execv`.
    pub verify_gid: Option<u32>,
    /// Require host confinement (`nix/seatbelt-vmm.sb` on macOS, Landlock+seccomp on Linux).
    pub require_confinement: bool,
    /// Path to `nix/seatbelt-vmm.sb` on macOS.
    pub seatbelt_profile: Option<PathBuf>,
    /// Optional explicit directory containing `libkrun` (Seatbelt `LIBKRUN_DIR` and `--libkrun-dir`).
    pub libkrun_dir: Option<PathBuf>,
    /// Optional explicit directory containing `libiconv` (Seatbelt `LIBICONV_DIR`).
    pub libiconv_dir: Option<PathBuf>,
    /// Optional guest kernel path passed to `lyse-vmm --prove --kernel`.
    pub probe_kernel: Option<PathBuf>,
    /// Optional guest initramfs path passed to `lyse-vmm --prove --initramfs`.
    pub probe_initramfs: Option<PathBuf>,
}

/// Build the exact `lyse-vmm --run-vm` CLI argument list matching `crates/lyse-vmm/src/main.rs`.
pub fn build_vmm_run_args(
    req: &SpawnVmmRequest,
    vsock_sock: &Path,
    apply_linux_confinement: bool,
    verify_confinement: bool,
    libkrun_dir: Option<&Path>,
) -> Vec<String> {
    let bin_hex = req.binary_sha256.to_hex();
    let rootfs_hex = req.rootfs_sha256.to_hex();
    let mut args = vec![
        "--run-vm".to_string(),
        "--zone".to_string(),
        "2b".to_string(),
        "--binary-sha256".to_string(),
        bin_hex.clone(),
        "--kernel-fd".to_string(),
        CHILD_KERNEL_FD.to_string(),
        "--rootfs-fd".to_string(),
        CHILD_ROOTFS_FD.to_string(),
        "--rootfs-sha256".to_string(),
        rootfs_hex,
        "--sample-fd".to_string(),
        CHILD_SAMPLE_FD.to_string(),
        "--sample-sha256".to_string(),
        bin_hex,
        "--vsock-port".to_string(),
        req.vsock_port.to_string(),
        "--vsock-sock".to_string(),
        vsock_sock.to_string_lossy().into_owned(),
        "--scratch-quota-mib".to_string(),
        req.scratch_mib.to_string(),
        "--vcpus".to_string(),
        req.vcpus.to_string(),
        "--ram-mib".to_string(),
        req.ram_mib.to_string(),
    ];
    if let Some(dir) = libkrun_dir {
        args.push("--libkrun-dir".to_string());
        args.push(dir.to_string_lossy().into_owned());
    }
    if apply_linux_confinement {
        args.push("--apply-confinement".to_string());
    }
    if verify_confinement {
        args.push("--verify-confinement".to_string());
    }
    args
}

/// Build the exact `lyse-vmm --prove` CLI argument list matching `crates/lyse-vmm/src/main.rs`.
pub fn build_vmm_prove_args(config: &SpawnerConfig) -> Vec<String> {
    let mut args = vec!["--prove".to_string()];
    if let Some(ref p) = config.seatbelt_profile {
        args.push("--seatbelt-profile".to_string());
        args.push(p.to_string_lossy().into_owned());
    }
    if let Some(ref d) = config.libkrun_dir {
        args.push("--libkrun-dir".to_string());
        args.push(d.to_string_lossy().into_owned());
    }
    if let Some(ref d) = config.libiconv_dir {
        args.push("--libiconv-dir".to_string());
        args.push(d.to_string_lossy().into_owned());
    }
    if let Some(ref k) = config.probe_kernel {
        args.push("--kernel".to_string());
        args.push(k.to_string_lossy().into_owned());
    }
    if let Some(ref i) = config.probe_initramfs {
        args.push("--initramfs".to_string());
        args.push(i.to_string_lossy().into_owned());
    }
    if !config.require_confinement {
        args.push("--no-confinement".to_string());
    }
    args
}

#[cfg(target_os = "macos")]
fn canonicalize_for_seatbelt(path: &Path) -> io::Result<PathBuf> {
    if path.exists() {
        return fs::canonicalize(path);
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && !parent.as_os_str().is_empty()
        && parent.exists()
    {
        return Ok(fs::canonicalize(parent)?.join(name));
    }
    Ok(path.to_path_buf())
}

#[cfg(target_os = "macos")]
fn normalize_store_root(p: &Path) -> PathBuf {
    if p.file_name().is_some_and(|n| n == "lib")
        && let Some(parent) = p.parent()
    {
        return parent.to_path_buf();
    }
    p.to_path_buf()
}

#[cfg(target_os = "macos")]
fn otool_find_dep_dir(binary: &Path, needle: &str) -> Option<PathBuf> {
    let out = std::process::Command::new("/usr/bin/otool")
        .arg("-L")
        .arg(binary)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines().skip(1) {
        let path_str = line.split_whitespace().next()?;
        if path_str.contains(needle) {
            let p = Path::new(path_str);
            if let Some(lib_dir) = p.parent() {
                return Some(normalize_store_root(lib_dir));
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn discover_macos_lib_dirs(
    vmm_bin: &Path,
    explicit_libkrun: Option<&Path>,
    explicit_libiconv: Option<&Path>,
) -> (PathBuf, PathBuf) {
    let libkrun_dir = if let Some(p) = explicit_libkrun {
        normalize_store_root(p)
    } else if let Ok(v) = std::env::var("LYSE_LIBKRUN_DIR")
        && !v.trim().is_empty()
    {
        normalize_store_root(Path::new(v.trim()))
    } else if let Ok(v) = std::env::var("LIBKRUN_LIB_DIR")
        && !v.trim().is_empty()
    {
        normalize_store_root(Path::new(v.trim()))
    } else if let Some(found) = otool_find_dep_dir(vmm_bin, "libkrun") {
        found
    } else {
        PathBuf::from("/usr/lib")
    };

    let libiconv_dir = if let Some(p) = explicit_libiconv {
        normalize_store_root(p)
    } else if let Ok(v) = std::env::var("LYSE_LIBICONV_DIR")
        && !v.trim().is_empty()
    {
        normalize_store_root(Path::new(v.trim()))
    } else if let Some(found) = ["lib/libkrun.1.dylib", "lib/libkrun.dylib", "libkrun.1.dylib"]
        .iter()
        .find_map(|rel| {
            let cand = libkrun_dir.join(rel);
            cand.exists()
                .then(|| otool_find_dep_dir(&cand, "libiconv"))
                .flatten()
        })
    {
        found
    } else if let Some(found) = otool_find_dep_dir(vmm_bin, "libiconv") {
        found
    } else {
        PathBuf::from("/usr/lib")
    };

    (libkrun_dir, libiconv_dir)
}

/// Shared active-child registry + watchdog state for `lyse-trust-spawner`.
struct WatchdogState {
    /// Active spawned VM child PIDs mapped to their unconditional kill deadline.
    children: HashMap<i32, Instant>,
    shutdown: bool,
}

/// Safely terminate (if still alive) and reap a tracked child PID.
///
/// MUST be called while holding `WatchdogState` mutex so no PID reuse race can occur.
fn kill_and_reap_pid(pid: i32) {
    if pid <= 0 {
        return;
    }
    let mut status: libc::c_int = 0;
    // First check if the child already exited without sending a signal.
    // SAFETY: `pid` is a tracked child of this spawner that has not yet been reaped.
    let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    if rc == pid {
        return;
    }
    if rc < 0 {
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if err == libc::ECHILD {
            return;
        }
    }
    // Still running: unconditionally SIGKILL and reap.
    // SAFETY: `pid` is still a live un-reaped child of this process.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    loop {
        let w = unsafe { libc::waitpid(pid, &mut status, 0) };
        if w < 0 {
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::EINTR {
                continue;
            }
        }
        break;
    }
}

/// Non-blockingly reap any tracked children that have already exited.
fn reap_exited_tracked(state: &mut WatchdogState) {
    let pids: Vec<i32> = state.children.keys().copied().collect();
    for pid in pids {
        let mut status: libc::c_int = 0;
        // SAFETY: `pid` is a tracked child of this process.
        let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if rc == pid
            || (rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
        {
            state.children.remove(&pid);
        }
    }
}

fn run_watchdog_thread(shared: Arc<(Mutex<WatchdogState>, Condvar)>) {
    let (lock, cvar) = &*shared;
    let mut state = match lock.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };

    loop {
        let now = Instant::now();
        let expired: Vec<i32> = state
            .children
            .iter()
            .filter_map(|(&pid, &deadline)| (deadline <= now).then_some(pid))
            .collect();
        for pid in expired {
            kill_and_reap_pid(pid);
            state.children.remove(&pid);
        }

        if state.shutdown {
            let remaining: Vec<i32> = state.children.keys().copied().collect();
            for pid in remaining {
                kill_and_reap_pid(pid);
                state.children.remove(&pid);
            }
            return;
        }

        if let Some(&next_deadline) = state.children.values().min() {
            let wait_for = next_deadline.saturating_duration_since(Instant::now());
            let (guard, _) = match cvar.wait_timeout(state, wait_for) {
                Ok(r) => r,
                Err(e) => e.into_inner(),
            };
            state = guard;
        } else {
            state = match cvar.wait(state) {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
        }
    }
}

/// Main loop of `lyse-trust-spawner`: accepts ONLY `SpawnVmm` (+ 3 read-only FDs),
/// `KillVm`, and `ProveVmm` over the inherited Unix socketpair `control_fd` (§5.3).
///
/// Enforces per-VM wall-clock `timeout_secs` in a background watchdog thread and
/// kills all live VM children on control EOF (e.g. if `lyse-trustd` crashes).
/// The spawner NEVER reads from the sample, rootfs, or kernel FDs and has NO access
/// to signing keys or `host.secret`.
pub fn run_spawner_loop(control_fd: RawFd, config: &SpawnerConfig) -> io::Result<()> {
    // SAFETY: `control_fd` is the inherited Unix socketpair descriptor passed by `lyse-trustd`.
    let mut control = unsafe { UnixStream::from_raw_fd(control_fd) };

    let shared = Arc::new((
        Mutex::new(WatchdogState {
            children: HashMap::new(),
            shutdown: false,
        }),
        Condvar::new(),
    ));
    let watchdog_shared = Arc::clone(&shared);
    let watchdog = thread::Builder::new()
        .name("lyse-spawner-watchdog".into())
        .spawn(move || run_watchdog_thread(watchdog_shared))?;

    let loop_res = (|| -> io::Result<()> {
        loop {
            let Some(req) = SpawnerRequest::decode_opt(&mut control)? else {
                return Ok(()); // Clean EOF from `lyse-trustd`
            };

            match req {
                SpawnerRequest::SpawnVmm(spawn_req) => {
                    let Some(kernel_fd) = recv_tagged_fd(&control, FD_TAG_KERNEL)? else {
                        return Ok(());
                    };
                    let Some(rootfs_fd) = recv_tagged_fd(&control, FD_TAG_ROOTFS)? else {
                        return Ok(());
                    };
                    let Some(sample_fd) = recv_tagged_fd(&control, FD_TAG_SAMPLE)? else {
                        return Ok(());
                    };

                    if let Ok(mut st) = shared.0.lock() {
                        reap_exited_tracked(&mut st);
                    }

                    if let Some(ref allowed_dir) = config.allowed_vsock_dir
                        && !vsock_path_within_dir(&spawn_req.vsock_path, allowed_dir)
                    {
                        drop(kernel_fd);
                        drop(rootfs_fd);
                        drop(sample_fd);
                        SpawnerResponse::Failed {
                            errno: libc::EACCES,
                        }
                        .write_to(&mut control)?;
                        continue;
                    }

                    match spawn_vmm_child(config, &spawn_req, &kernel_fd, &rootfs_fd, &sample_fd) {
                        Ok(pid) => {
                            // Immediately drop our copies of the 3 FDs so the spawner holds no target FDs.
                            drop(kernel_fd);
                            drop(rootfs_fd);
                            drop(sample_fd);
                            let timeout =
                                Duration::from_secs(u64::from(spawn_req.timeout_secs.clamp(1, 3600)));
                            if let Ok(mut st) = shared.0.lock() {
                                st.children.insert(pid, Instant::now() + timeout);
                                shared.1.notify_one();
                            }
                            SpawnerResponse::Started { pid }.write_to(&mut control)?;
                        }
                        Err(err) => {
                            drop(kernel_fd);
                            drop(rootfs_fd);
                            drop(sample_fd);
                            let errno = err.raw_os_error().unwrap_or(libc::EIO);
                            SpawnerResponse::Failed { errno }.write_to(&mut control)?;
                        }
                    }
                }
                SpawnerRequest::KillVm { pid } => {
                    let killed = if let Ok(mut st) = shared.0.lock() {
                        if st.children.remove(&pid).is_some() {
                            kill_and_reap_pid(pid);
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if killed {
                        SpawnerResponse::Killed.write_to(&mut control)?;
                    } else {
                        SpawnerResponse::Failed { errno: libc::ESRCH }.write_to(&mut control)?;
                    }
                }
                SpawnerRequest::ProveVmm => match prove_vmm_child(config) {
                    Ok(tier) => SpawnerResponse::Proven { tier }.write_to(&mut control)?,
                    Err(err) => {
                        let errno = err.raw_os_error().unwrap_or(libc::ENOTSUP);
                        SpawnerResponse::Failed { errno }.write_to(&mut control)?;
                    }
                },
            }
        }
    })();

    // Unconditionally kill & reap any live ephemeral VMs before exiting (even if trustd crashed).
    if let Ok(mut st) = shared.0.lock() {
        st.shutdown = true;
        shared.1.notify_all();
    }
    let _ = watchdog.join();

    loop_res
}

fn vsock_path_within_dir(vsock_path: &Path, allowed_dir: &Path) -> bool {
    if vsock_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    if vsock_path.starts_with(allowed_dir) {
        return true;
    }
    // Also tolerate symlink-resolved parent comparison (e.g. /tmp vs /private/tmp on macOS).
    if let (Ok(canon_allowed), Some(parent)) = (fs::canonicalize(allowed_dir), vsock_path.parent())
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        return canon_parent == canon_allowed || canon_parent.starts_with(&canon_allowed);
    }
    false
}

fn recv_tagged_fd(control: &UnixStream, expected_tag: u8) -> io::Result<Option<OwnedFd>> {
    let mut tag = [0u8; 1];
    let (n, maybe_fd) = recv_with_fd(control, &mut tag)?;
    if n == 0 {
        return Ok(None);
    }
    if n != 1 || tag[0] != expected_tag {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected spawner FD tag",
        ));
    }
    let fd = maybe_fd.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing SCM_RIGHTS descriptor in spawner request",
        )
    })?;
    Ok(Some(fd))
}

/// Drop privileges to `lyse-verify` UID/GID and set `PR_SET_NO_NEW_PRIVS` (Linux).
///
/// Async-signal-safe: intended for use between `fork()` and `execv()`.
unsafe fn child_drop_privileges(drop_uid: Option<u32>, drop_gid: Option<u32>) {
    if let Some(gid) = drop_gid {
        let cur_euid = unsafe { libc::geteuid() };
        let cur_egid = unsafe { libc::getegid() };
        if cur_egid != gid || cur_euid == 0 {
            if cur_euid == 0 {
                let _ = unsafe { libc::setgroups(0, core::ptr::null()) };
            }
            if unsafe { libc::setgid(gid) } != 0 || unsafe { libc::getegid() } != gid {
                unsafe { libc::_exit(124) };
            }
        }
    }
    if let Some(uid) = drop_uid {
        let cur_euid = unsafe { libc::geteuid() };
        if cur_euid != uid
            && (unsafe { libc::setuid(uid) } != 0 || unsafe { libc::geteuid() } != uid)
        {
            unsafe { libc::_exit(125) };
        }
    }
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            unsafe { libc::_exit(126) };
        }
    }
}

fn spawn_vmm_child(
    config: &SpawnerConfig,
    req: &SpawnVmmRequest,
    kernel_fd: &OwnedFd,
    rootfs_fd: &OwnedFd,
    sample_fd: &OwnedFd,
) -> io::Result<i32> {
    // Prepare all CStrings BEFORE fork so the child does zero heap allocations.
    let mut args: Vec<CString> = Vec::with_capacity(32);
    let exec_target: CString;

    #[cfg(target_os = "macos")]
    let vsock_for_vmm: PathBuf = if config.require_confinement {
        canonicalize_for_seatbelt(&req.vsock_path)?
    } else {
        req.vsock_path.clone()
    };
    #[cfg(not(target_os = "macos"))]
    let vsock_for_vmm: PathBuf = req.vsock_path.clone();

    #[cfg(target_os = "macos")]
    let vmm_run_args = build_vmm_run_args(
        req,
        &vsock_for_vmm,
        false,
        config.require_confinement,
        config.libkrun_dir.as_deref(),
    );
    #[cfg(not(target_os = "macos"))]
    let vmm_run_args = build_vmm_run_args(
        req,
        &vsock_for_vmm,
        config.require_confinement,
        config.require_confinement,
        config.libkrun_dir.as_deref(),
    );

    #[cfg(target_os = "macos")]
    {
        if config.require_confinement {
            let profile = config.seatbelt_profile.as_ref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "macOS Seatbelt profile (nix/seatbelt-vmm.sb) is required when confinement is enabled",
                )
            })?;
            if !profile.exists() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("Seatbelt profile not found: {}", profile.display()),
                ));
            }
            let canon_profile = canonicalize_for_seatbelt(profile)?;
            let canon_vmm = canonicalize_for_seatbelt(&config.vmm_path)?;
            let (libkrun_dir, libiconv_dir) = discover_macos_lib_dirs(
                &canon_vmm,
                config.libkrun_dir.as_deref(),
                config.libiconv_dir.as_deref(),
            );
            let canon_libkrun = canonicalize_for_seatbelt(&libkrun_dir)?;
            let canon_libiconv = canonicalize_for_seatbelt(&libiconv_dir)?;

            exec_target = CString::new("/usr/bin/sandbox-exec").expect("static cstr");
            args.push(exec_target.clone());
            args.push(CString::new("-f").expect("static cstr"));
            args.push(path_to_cstr(&canon_profile)?);
            for (k, v) in [
                ("VMM_BIN", canon_vmm.to_string_lossy().into_owned()),
                ("LIBKRUN_DIR", canon_libkrun.to_string_lossy().into_owned()),
                (
                    "LIBICONV_DIR",
                    canon_libiconv.to_string_lossy().into_owned(),
                ),
                ("KERNEL_PATH", "/dev/null".to_string()),
                ("VSOCK_SOCK", vsock_for_vmm.to_string_lossy().into_owned()),
            ] {
                args.push(CString::new("-D").expect("static cstr"));
                args.push(
                    CString::new(format!("{k}={v}")).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "NUL in Seatbelt param")
                    })?,
                );
            }
            args.push(path_to_cstr(&canon_vmm)?);
        } else {
            let vmm_cstr = path_to_cstr(&config.vmm_path)?;
            exec_target = vmm_cstr.clone();
            args.push(vmm_cstr);
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        let vmm_cstr = path_to_cstr(&config.vmm_path)?;
        exec_target = vmm_cstr.clone();
        args.push(vmm_cstr);
    }

    for arg in &vmm_run_args {
        args.push(
            CString::new(arg.as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in vmm arg"))?,
        );
    }

    let mut argv: Vec<*const libc::c_char> = args.iter().map(|s| s.as_ptr()).collect();
    argv.push(core::ptr::null());

    let src_k = kernel_fd.as_raw_fd();
    let src_r = rootfs_fd.as_raw_fd();
    let src_s = sample_fd.as_raw_fd();
    let drop_uid = config.verify_uid;
    let drop_gid = config.verify_gid;

    // SAFETY: `fork()` creates a child that executes only async-signal-safe syscalls before `execv`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // --- Child process ---
        // 1. Place the 3 read-only FDs onto fixed slots 3, 4, 5 without FD_CLOEXEC.
        let tmp_k = unsafe { libc::fcntl(src_k, libc::F_DUPFD, 10) };
        let tmp_r = unsafe { libc::fcntl(src_r, libc::F_DUPFD, 10) };
        let tmp_s = unsafe { libc::fcntl(src_s, libc::F_DUPFD, 10) };
        if tmp_k < 0 || tmp_r < 0 || tmp_s < 0 {
            unsafe { libc::_exit(121) };
        }
        if unsafe { libc::dup2(tmp_k, CHILD_KERNEL_FD) } < 0
            || unsafe { libc::dup2(tmp_r, CHILD_ROOTFS_FD) } < 0
            || unsafe { libc::dup2(tmp_s, CHILD_SAMPLE_FD) } < 0
        {
            unsafe { libc::_exit(122) };
        }
        // Explicitly clear FD_CLOEXEC on 3, 4, 5.
        for fd in [CHILD_KERNEL_FD, CHILD_ROOTFS_FD, CHILD_SAMPLE_FD] {
            if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } < 0 {
                unsafe { libc::_exit(123) };
            }
        }

        // Close every descriptor >= 6 so no control socket or stray FD leaks to `lyse-vmm`.
        close_fds_from(6);

        // 2. Drop privileges to `lyse-verify` UID/GID and set PR_SET_NO_NEW_PRIVS on Linux.
        unsafe {
            child_drop_privileges(drop_uid, drop_gid);
        }

        // 3. Execute `lyse-vmm` (wrapped by `sandbox-exec -f nix/seatbelt-vmm.sb` on macOS).
        unsafe {
            libc::execv(exec_target.as_ptr(), argv.as_ptr());
            libc::_exit(127);
        }
    }

    Ok(pid)
}

/// Spawn `lyse-vmm --prove` as `lyse-verify`, read its proof output, and return the proven tier.
fn prove_vmm_child(config: &SpawnerConfig) -> io::Result<IsolationTier> {
    let vmm_cstr = path_to_cstr(&config.vmm_path)?;
    let prove_args = build_vmm_prove_args(config);
    let mut args: Vec<CString> = Vec::with_capacity(prove_args.len() + 1);
    args.push(vmm_cstr.clone());
    for a in &prove_args {
        args.push(
            CString::new(a.as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in prove arg"))?,
        );
    }
    let mut argv: Vec<*const libc::c_char> = args.iter().map(|s| s.as_ptr()).collect();
    argv.push(core::ptr::null());

    let mut fds = [0 as RawFd; 2];
    // SAFETY: `pipe` initializes `fds[0]` (read) and `fds[1]` (write).
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let read_fd = fds[0];
    let write_fd = fds[1];

    let drop_uid = config.verify_uid;
    let drop_gid = config.verify_gid;

    // SAFETY: child executes only async-signal-safe syscalls before `execv`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
        }
        return Err(err);
    }
    if pid == 0 {
        // --- Child process ---
        if unsafe { libc::dup2(write_fd, libc::STDOUT_FILENO) } < 0 {
            unsafe { libc::_exit(121) };
        }
        close_fds_from(3);
        unsafe {
            child_drop_privileges(drop_uid, drop_gid);
            libc::execv(vmm_cstr.as_ptr(), argv.as_ptr());
            libc::_exit(127);
        }
    }

    // --- Parent process ---
    // SAFETY: `write_fd` is closed in parent; `read_fd` is owned and wrapped in `File`.
    unsafe {
        libc::close(write_fd);
    }
    let mut reader = unsafe { File::from_raw_fd(read_fd) };
    let mut stdout_buf = Vec::new();
    let _ = (&mut reader)
        .take(MAX_PROVE_STDOUT_BYTES as u64)
        .read_to_end(&mut stdout_buf);
    drop(reader);

    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `pid` is our direct child process.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        break;
    }

    if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
        return Err(io::Error::from_raw_os_error(libc::ENOTSUP));
    }

    let stdout_str = core::str::from_utf8(&stdout_buf)
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    parse_prove_output(stdout_str, config.require_confinement)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOTSUP))
}

/// Parse `lyse-vmm --prove` stdout and enforce all `Proof::is_strict_complete` flags (S16).
pub fn parse_prove_output(stdout: &str, _require_confinement: bool) -> Option<IsolationTier> {
    let mut tier: Option<IsolationTier> = None;
    let mut hypervisor_available: Option<bool> = None;
    let mut no_libkrunfw: Option<bool> = None;
    let mut host_confinement_active: Option<bool> = None;
    let mut no_inet_in_guest: Option<bool> = None;
    let mut readonly_disks: Option<bool> = None;
    let mut vsock_isolated: Option<bool> = None;

    let parse_bool = |val: &str| match val {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    };

    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("tier=") {
            tier = val.parse::<IsolationTier>().ok();
        } else if let Some(val) = trimmed.strip_prefix("hypervisor_available=") {
            hypervisor_available = parse_bool(val);
        } else if let Some(val) = trimmed.strip_prefix("no_libkrunfw=") {
            no_libkrunfw = parse_bool(val);
        } else if let Some(val) = trimmed.strip_prefix("host_confinement_active=") {
            host_confinement_active = parse_bool(val);
        } else if let Some(val) = trimmed.strip_prefix("no_inet_in_guest=") {
            no_inet_in_guest = parse_bool(val);
        } else if let Some(val) = trimmed.strip_prefix("readonly_disks=") {
            readonly_disks = parse_bool(val);
        } else if let Some(val) = trimmed.strip_prefix("vsock_isolated=") {
            vsock_isolated = parse_bool(val);
        }
    }

    let proven_tier = tier?;
    if proven_tier == IsolationTier::MicrovmStrict {
        // S16: Mirror `lyse_vmm::sandbox::Proof::is_strict_complete`:
        // EVERY ONE of the six strict proof booleans must be explicitly present AND `true`.
        let strict_complete = hypervisor_available == Some(true)
            && no_libkrunfw == Some(true)
            && host_confinement_active == Some(true)
            && no_inet_in_guest == Some(true)
            && readonly_disks == Some(true)
            && vsock_isolated == Some(true);
        if !strict_complete {
            return None;
        }
    }
    Some(proven_tier)
}

fn path_to_cstr(p: &Path) -> io::Result<CString> {
    CString::new(p.to_string_lossy().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))
}

fn close_fds_from(start_fd: RawFd) {
    let max_fd = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    let limit = if max_fd > i64::from(start_fd) && max_fd < 65536 {
        max_fd as RawFd
    } else {
        1024
    };
    for fd in start_fd..limit {
        unsafe {
            libc::close(fd);
        }
    }
}
