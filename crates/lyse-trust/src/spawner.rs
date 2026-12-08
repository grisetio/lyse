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
                let path_len =
                    u32::from_le_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]])
                        as usize;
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

                let vsock_port =
                    u32::from_le_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
                pos += 4;
                let bin_arr: [u8; 32] = body[pos..pos + 32].try_into().expect("32 bytes");
                pos += 32;
                let rootfs_arr: [u8; 32] = body[pos..pos + 32].try_into().expect("32 bytes");
                pos += 32;
                let vcpus = body[pos];
                pos += 1;
                let ram_mib =
                    u32::from_le_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
                pos += 4;
                let scratch_mib =
                    u32::from_le_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
                pos += 4;
                let timeout_secs =
                    u32::from_le_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);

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

    /// True only for the test-only `LocalProcessZone2BRunner`: the runner that a
    /// rootless evaluation stack may use to sign checks on a single-UID install when
    /// `--allow-single-uid-for-test` is given. Production runners keep INV-TIER-3.
    fn permits_single_uid_for_test(&self) -> bool {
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
            fs::create_dir_all(parent).map_err(|_| TypedError::new(ErrorCode::Internal, 104))?;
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
    } else if let Some(found) = [
        "lib/libkrun.1.dylib",
        "lib/libkrun.dylib",
        "libkrun.1.dylib",
    ]
    .iter()
    .find_map(|rel| {
        let cand = libkrun_dir.join(rel);
        cand.exists()
            .then(|| otool_find_dep_dir(&cand, "libiconv"))
            .flatten()
    }) {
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
        if rc == pid || (rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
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
                            let timeout = Duration::from_secs(u64::from(
                                spawn_req.timeout_secs.clamp(1, 3600),
                            ));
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
                args.push(CString::new(format!("{k}={v}")).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "NUL in Seatbelt param")
                })?);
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

// ---------------------------------------------------------------------------
// Test-only local Zone 2B runner
// ---------------------------------------------------------------------------

/// Test-only Zone 2B runner: one `w-verify` process per check on the local host, for
/// rootless evaluation stacks (`lysed --backend local-guest` plus this runner).
///
/// - Its tier is always [`IsolationTier::ProcessJailedDegraded`], never strict
///   (INV-TIER-2): every attestation it produces displays as `verified(degraded)`.
/// - Each check gets a fresh scratch directory under `scratch_root`, removed when the
///   check ends, and a fresh `w-verify` process that is killed with its whole process
///   group afterwards, so no state survives between checks (INV-2B-1).
/// - On Linux with `lyse_jail`, `w-verify` starts under `lyse-jail` and its harness and
///   emulators apply their own `strict-rust` lockdown (INV-2B-5). On macOS (no Landlock/seccomp)
///   or without `lyse_jail`, it runs unjailed with `--no-jail-for-test` (test/eval-only via
///   `local-verify-test`).
/// - `w-verify` gets an empty environment plus `PATH` (to find `clang`), and `TMPDIR` and
///   `HOME` set to the fresh scratch directory. Its stderr is discarded (INV-RED-5).
/// - A configured `clang` is passed as `--clang <path>`. The directories of a configured
///   `clang` and `lld` are put first on that `PATH`, and under `lyse-jail` both are
///   granted `--exec`. `w-verify` compiles with `clang -c` and has no `--lld` flag, so
///   `lld` is reached through `PATH` only.
///
/// Compiled only into unit tests, debug builds, and builds with the `local-verify-test`
/// feature. It is the only runner for which
/// [`Zone2BRunner::permits_single_uid_for_test`] is true.
#[cfg(any(test, debug_assertions, feature = "local-verify-test"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalProcessZone2BRunner {
    /// The `w-verify` binary.
    pub w_verify: PathBuf,
    /// The SLEIGH processor tree passed as `--sleigh-dir`.
    pub sleigh_dir: PathBuf,
    /// Parent of the per-check scratch directories.
    pub scratch_root: PathBuf,
    /// `lyse-jail`, used on Linux only.
    pub lyse_jail: Option<PathBuf>,
    /// The C compiler passed to `w-verify` as `--clang`.
    pub clang: Option<PathBuf>,
    /// The ELF linker whose directory is put first on `w-verify`'s `PATH`.
    pub lld: Option<PathBuf>,
}

#[cfg(any(test, debug_assertions, feature = "local-verify-test"))]
mod local_process {
    use std::ffi::{OsStr, OsString};
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;

    use lyse_proto::hash::hex_encode;

    use super::*;

    /// Grace for `w-verify` to exit after its verdict before its group is killed.
    const EXIT_GRACE: Duration = Duration::from_secs(2);

    static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

    fn failed(detail: u64) -> TypedError {
        TypedError::new(ErrorCode::WorkerFailed, detail)
    }

    /// A per-check scratch directory, removed on drop (INV-2B-1).
    pub(super) struct FreshScratch(PathBuf);

    impl FreshScratch {
        pub(super) fn create(root: &Path, nonce: &[u8; 32]) -> io::Result<FreshScratch> {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(root)?;
            let n = NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed);
            let dir = root.join(format!(
                "check-{}-{}-{n}",
                &hex_encode(nonce)[..16],
                std::process::id()
            ));
            // `create`, not `create_dir_all`: a leftover directory is never reused.
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
            Ok(FreshScratch(dir))
        }

        pub(super) fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for FreshScratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn kill_group(pid: u32) {
        let Ok(pid) = i32::try_from(pid) else { return };
        if pid <= 1 {
            return;
        }
        // SAFETY: plain syscalls on integer arguments. `pid > 1`, so `-pid` names one
        // process group (the child was started with `process_group(0)`), never `-1`.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
            libc::kill(pid, libc::SIGKILL);
        }
    }

    /// True once `pid` has exited, WITHOUT reaping it (`waitid(WNOWAIT)`): the child stays
    /// a zombie, so its PID and process-group ID cannot be reused until `Child::wait()`.
    /// That keeps a later `kill(-pid)` aimed at this check's process tree (INV-2B-1).
    pub(super) fn exited_unreaped(pid: u32) -> bool {
        // `id_t` is `u32` on every supported target, the same type as `Child::id()`.
        let id: libc::id_t = pid;
        loop {
            // SAFETY: an all-zero `siginfo_t` is a valid value of this plain C struct; it is
            // zeroed so `si_pid == 0` reliably means "no state change" under `WNOHANG`.
            let mut info: libc::siginfo_t = unsafe { core::mem::zeroed() };
            // SAFETY: `info` is a valid, writable `siginfo_t`; `WNOWAIT` leaves the child
            // waitable, so this never reaps it.
            let rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    id,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if rc == 0 {
                return siginfo_pid(&info) != 0;
            }
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return false;
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn siginfo_pid(info: &libc::siginfo_t) -> libc::pid_t {
        // SAFETY: `waitid` filled `info` for a `WEXITED` query, so the `si_pid` union arm
        // is the active one (or still zero from initialization).
        unsafe { info.si_pid() }
    }

    #[cfg(not(target_os = "linux"))]
    fn siginfo_pid(info: &libc::siginfo_t) -> libc::pid_t {
        info.si_pid
    }

    impl LocalProcessZone2BRunner {
        /// A runner with the given paths.
        pub fn new(
            w_verify: impl Into<PathBuf>,
            sleigh_dir: impl Into<PathBuf>,
            scratch_root: impl Into<PathBuf>,
            lyse_jail: Option<PathBuf>,
        ) -> Self {
            Self {
                w_verify: w_verify.into(),
                sleigh_dir: sleigh_dir.into(),
                scratch_root: scratch_root.into(),
                lyse_jail,
                clang: None,
                lld: None,
            }
        }

        /// Use this `clang` and `lld` for every check instead of whatever `PATH` holds.
        pub fn with_toolchain(mut self, clang: Option<PathBuf>, lld: Option<PathBuf>) -> Self {
            self.clang = clang;
            self.lld = lld;
            self
        }

        /// The `PATH` given to `w-verify`: the directories of the configured `clang` and
        /// `lld`, in that order and without repeats, then `inherited`.
        pub fn command_path(&self, inherited: Option<&OsStr>) -> Option<OsString> {
            let mut dirs: Vec<PathBuf> = Vec::new();
            for tool in [&self.clang, &self.lld].into_iter().flatten() {
                // A directory containing `:` cannot be expressed in `PATH`; skip it rather
                // than let it split into two entries. `--clang` still names the compiler.
                if let Some(dir) = tool.parent().filter(|d| !d.as_os_str().is_empty())
                    && std::env::join_paths([dir]).is_ok()
                    && !dirs.iter().any(|d| d == dir)
                {
                    dirs.push(dir.to_path_buf());
                }
            }
            if let Some(inherited) = inherited {
                dirs.extend(std::env::split_paths(inherited));
            }
            if dirs.is_empty() {
                return None;
            }
            std::env::join_paths(&dirs).ok()
        }

        /// True when this host runs `w-verify` under `lyse-jail`.
        pub fn jailed(&self) -> bool {
            cfg!(target_os = "linux") && self.lyse_jail.is_some()
        }

        /// The program and arguments for one check.
        pub fn command_argv(
            &self,
            sample: &Path,
            scratch: &Path,
            timeout: Duration,
        ) -> (PathBuf, Vec<OsString>) {
            let mut worker: Vec<OsString> = vec![
                "--sample".into(),
                sample.into(),
                "--sleigh-dir".into(),
                self.sleigh_dir.clone().into(),
                "--scratch".into(),
                scratch.into(),
            ];
            if let Some(clang) = &self.clang {
                worker.extend(["--clang".into(), clang.clone().into()]);
            }
            let Some(jail) = self.lyse_jail.as_ref().filter(|_| self.jailed()) else {
                // macOS local-process runs unjailed (no Landlock/seccomp) and is test/eval-only (`local-verify-test`).
                worker.push("--no-jail-for-test".into());
                return (self.w_verify.clone(), worker);
            };
            // `w-verify` is a jail launcher: it execs itself for the harness and the two
            // emulators (which then lock themselves down to `strict-rust`) and execs
            // `clang` for `impl` claims. `jvm-decompiler` is the profile that permits
            // `execve` of the `--exec` paths; writes stay confined to the scratch dir.
            let cpu = timeout.as_secs() + u64::from(timeout.subsec_nanos() > 0);
            let mut a: Vec<OsString> = vec![
                "--profile".into(),
                "jvm-decompiler".into(),
                "--ro".into(),
                sample.into(),
                "--ro".into(),
                self.sleigh_dir.clone().into(),
                "--rw".into(),
                scratch.into(),
                "--exec".into(),
                self.w_verify.clone().into(),
            ];
            let nix_store = Path::new("/nix/store");
            let nix_toolchain = nix_store.is_dir();
            if nix_toolchain {
                // The toolchain (`clang`, its resource dir, and libraries) lives here.
                a.extend(["--exec".into(), nix_store.into()]);
            }
            for tool in [&self.clang, &self.lld].into_iter().flatten() {
                if !(nix_toolchain && tool.starts_with(nix_store)) {
                    a.extend(["--exec".into(), tool.clone().into()]);
                }
            }
            a.extend([
                "--cpu-s".into(),
                cpu.max(1).to_string().into(),
                "--".into(),
                self.w_verify.clone().into(),
            ]);
            a.extend(worker);
            (jail.clone(), a)
        }
    }

    impl Zone2BRunner for LocalProcessZone2BRunner {
        fn isolation_tier(&self) -> IsolationTier {
            IsolationTier::ProcessJailedDegraded
        }

        fn permits_single_uid_for_test(&self) -> bool {
            true
        }

        #[allow(
            clippy::zombie_processes,
            reason = "the child is always killed and waited on below"
        )]
        fn run_check(&self, input: &Zone2BCheckInput) -> Result<TypedVerdict, TypedError> {
            let WorkerRequest::VerifyCheck { nonce, .. } = &input.request else {
                return Err(TypedError::new(ErrorCode::InvalidRequest, 1));
            };
            if *nonce != input.expected_nonce {
                return Err(TypedError::new(ErrorCode::NonceInvalid, 1));
            }
            let frame = {
                let mut buf = Vec::new();
                write_frame(&mut buf, &input.request)
                    .map_err(|_| TypedError::new(ErrorCode::InvalidRequest, 2))?;
                buf
            };
            let scratch = FreshScratch::create(&self.scratch_root, nonce)
                .map_err(|e| failed(0x100 | u64::from(e.raw_os_error().unwrap_or(0) as u32)))?;
            let (program, args) =
                self.command_argv(&input.sample_copy_path, scratch.path(), input.timeout);
            let mut cmd = Command::new(&program);
            cmd.args(&args).env_clear();
            if let Some(path) = self.command_path(std::env::var_os("PATH").as_deref()) {
                cmd.env("PATH", path);
            }
            cmd.env("TMPDIR", scratch.path())
                .env("HOME", scratch.path())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .process_group(0);
            let mut child = cmd
                .spawn()
                .map_err(|e| failed(0x200 | u64::from(e.raw_os_error().unwrap_or(0) as u32)))?;
            let pid = child.id();
            let (Some(mut stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take())
            else {
                kill_group(pid);
                let _ = child.wait();
                return Err(failed(3));
            };
            // The request is written from its own thread so a worker that never reads
            // stdin cannot block the check past its deadline.
            let _ = thread::Builder::new()
                .name("local-verify-stdin".into())
                .spawn(move || {
                    let _ = stdin.write_all(&frame);
                    let _ = stdin.flush();
                });
            let (tx, rx) = mpsc::channel();
            let _ = thread::Builder::new()
                .name("local-verify-stdout".into())
                .spawn(move || {
                    let _ = tx.send(read_frame::<_, WorkerResponse>(&mut stdout, MAX_FRAME_LEN));
                });
            let outcome = rx.recv_timeout(input.timeout);
            if outcome.is_ok() {
                // Let a well-behaved worker finish its own cleanup first. `exited_unreaped`
                // observes the exit without reaping, unlike `try_wait()`.
                let deadline = Instant::now() + EXIT_GRACE;
                while Instant::now() < deadline && !exited_unreaped(pid) {
                    thread::sleep(Duration::from_millis(5));
                }
            }
            // One check, one process tree (INV-2B-1). The child is still unreaped here (at
            // worst a zombie), so `pid` and its process group cannot have been reused: kill
            // the whole group unconditionally, which also ends any grandchild the worker
            // left behind, then reap.
            kill_group(pid);
            let _ = child.wait();
            drop(scratch);
            match outcome {
                Ok(Ok(WorkerResponse::TypedVerdict(v))) if v.nonce == input.expected_nonce => Ok(v),
                Ok(Ok(WorkerResponse::TypedVerdict(_))) => {
                    Err(TypedError::new(ErrorCode::NonceInvalid, 2))
                }
                Ok(Ok(WorkerResponse::Error(e))) => Err(e),
                Ok(Ok(_)) => Err(failed(4)),
                Ok(Err(_)) => Err(failed(5)),
                Err(_) => Err(TypedError::new(
                    ErrorCode::Timeout,
                    input.timeout.as_millis() as u64,
                )),
            }
        }
    }

    #[cfg(test)]
    mod reap_tests {
        use std::io::BufRead;

        use super::*;

        fn alive(pid: i32) -> bool {
            // SAFETY: signal 0 only checks for existence and permission.
            unsafe { libc::kill(pid, 0) == 0 }
        }

        #[test]
        fn exited_unreaped_never_reaps_and_group_kill_ends_grandchildren() {
            let mut child = Command::new("/bin/sh")
                .args(["-c", "sleep 30 & echo $!; exit 0"])
                .stdout(Stdio::piped())
                .process_group(0)
                .spawn()
                .unwrap();
            let pid = child.id();
            let mut line = String::new();
            std::io::BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            let grandchild: i32 = line.trim().parse().unwrap();

            let deadline = Instant::now() + Duration::from_secs(5);
            while !exited_unreaped(pid) {
                assert!(Instant::now() < deadline, "shell never exited");
                thread::sleep(Duration::from_millis(5));
            }
            // Still unreaped: a second query sees the same exit, and the PID is held.
            assert!(exited_unreaped(pid));
            assert!(alive(pid as i32), "zombie must keep its PID");
            assert!(alive(grandchild), "grandchild outlives the group leader");

            kill_group(pid);
            assert!(child.wait().unwrap().success());
            let deadline = Instant::now() + Duration::from_secs(5);
            while alive(grandchild) {
                assert!(
                    Instant::now() < deadline,
                    "grandchild survived the group kill"
                );
                thread::sleep(Duration::from_millis(5));
            }
        }

        #[test]
        fn exited_unreaped_is_false_while_running() {
            let mut child = Command::new("/bin/sh")
                .args(["-c", "exec sleep 30"])
                .process_group(0)
                .spawn()
                .unwrap();
            assert!(!exited_unreaped(child.id()));
            kill_group(child.id());
            let _ = child.wait();
            assert!(!exited_unreaped(child.id()));
        }
    }
}

#[cfg(test)]
mod local_process_tests {
    use super::*;
    use std::ffi::{OsStr, OsString};

    fn strs(v: &[OsString]) -> Vec<String> {
        v.iter().map(|a| a.to_string_lossy().into_owned()).collect()
    }

    #[test]
    fn local_runner_is_always_degraded_and_the_only_single_uid_runner() {
        for jail in [None, Some(PathBuf::from("/bin/lyse-jail"))] {
            let r = LocalProcessZone2BRunner::new("/w-verify", "/sleigh", "/scratch", jail);
            assert_eq!(r.isolation_tier(), IsolationTier::ProcessJailedDegraded);
            assert!(r.permits_single_uid_for_test());
            assert!(!r.requires_verify_uid_separation());
        }
    }

    #[test]
    fn unjailed_argv_passes_no_jail_for_test() {
        let r = LocalProcessZone2BRunner::new("/w-verify", "/sleigh", "/root", None);
        let (prog, args) = r.command_argv(
            Path::new("/s/sample"),
            Path::new("/root/check-1"),
            Duration::from_secs(60),
        );
        assert_eq!(prog, PathBuf::from("/w-verify"));
        assert_eq!(
            strs(&args),
            [
                "--sample",
                "/s/sample",
                "--sleigh-dir",
                "/sleigh",
                "--scratch",
                "/root/check-1",
                "--no-jail-for-test"
            ]
        );
    }

    #[test]
    fn jailed_argv_on_linux_only() {
        let r = LocalProcessZone2BRunner::new(
            "/w-verify",
            "/sleigh",
            "/root",
            Some(PathBuf::from("/bin/lyse-jail")),
        );
        let (prog, args) = r.command_argv(
            Path::new("/s/sample"),
            Path::new("/root/check-1"),
            Duration::from_millis(1500),
        );
        let args = strs(&args);
        if cfg!(target_os = "linux") {
            assert_eq!(prog, PathBuf::from("/bin/lyse-jail"));
            assert_eq!(&args[..2], ["--profile", "jvm-decompiler"]);
            assert!(args.windows(2).any(|w| w == ["--rw", "/root/check-1"]));
            assert!(args.windows(2).any(|w| w == ["--ro", "/s/sample"]));
            assert!(args.windows(2).any(|w| w == ["--exec", "/w-verify"]));
            assert!(args.windows(2).any(|w| w == ["--cpu-s", "2"]));
            let sep = args.iter().position(|a| a == "--").unwrap();
            assert_eq!(args[sep + 1], "/w-verify");
            assert!(!args.iter().any(|a| a == "--no-jail-for-test"));
        } else {
            assert_eq!(prog, PathBuf::from("/w-verify"));
            assert_eq!(args.last().map(String::as_str), Some("--no-jail-for-test"));
        }
    }

    #[test]
    fn configured_toolchain_is_forwarded_in_argv_and_path() {
        let plain = LocalProcessZone2BRunner::new("/w-verify", "/sleigh", "/root", None);
        let r = plain.clone().with_toolchain(
            Some(PathBuf::from("/tc/llvm/bin/clang")),
            Some(PathBuf::from("/tc/lld/bin/ld.lld")),
        );
        let (prog, args) = r.command_argv(
            Path::new("/s/sample"),
            Path::new("/root/check-1"),
            Duration::from_secs(60),
        );
        assert_eq!(prog, PathBuf::from("/w-verify"));
        assert_eq!(
            strs(&args),
            [
                "--sample",
                "/s/sample",
                "--sleigh-dir",
                "/sleigh",
                "--scratch",
                "/root/check-1",
                "--clang",
                "/tc/llvm/bin/clang",
                "--no-jail-for-test"
            ]
        );
        // `w-verify` rejects unknown flags and never links: `lld` travels on `PATH` only.
        assert!(!strs(&args).iter().any(|a| a == "--lld"));

        // Tool directories come first, in clang-then-lld order, then the inherited PATH.
        assert_eq!(
            r.command_path(Some(OsStr::new("/usr/bin:/bin"))),
            Some(OsString::from("/tc/llvm/bin:/tc/lld/bin:/usr/bin:/bin"))
        );
        assert_eq!(
            r.command_path(None),
            Some(OsString::from("/tc/llvm/bin:/tc/lld/bin"))
        );
        // One toolchain directory is listed once.
        let same = plain.clone().with_toolchain(
            Some(PathBuf::from("/tc/bin/clang")),
            Some(PathBuf::from("/tc/bin/ld.lld")),
        );
        assert_eq!(
            same.command_path(Some(OsStr::new("/bin"))),
            Some(OsString::from("/tc/bin:/bin"))
        );
        // lld alone: PATH only, no `--clang`.
        let lld_only = plain
            .clone()
            .with_toolchain(None, Some(PathBuf::from("/tc/lld/bin/ld.lld")));
        let (_, args) =
            lld_only.command_argv(Path::new("/s"), Path::new("/r"), Duration::from_secs(1));
        assert!(!strs(&args).iter().any(|a| a == "--clang"));
        assert_eq!(
            lld_only.command_path(Some(OsStr::new("/bin"))),
            Some(OsString::from("/tc/lld/bin:/bin"))
        );
        // A directory that `PATH` cannot express is skipped, never split.
        let colon = plain
            .clone()
            .with_toolchain(Some(PathBuf::from("/a:b/clang")), None);
        assert_eq!(
            colon.command_path(Some(OsStr::new("/bin"))),
            Some(OsString::from("/bin"))
        );
        let (_, args) = colon.command_argv(Path::new("/s"), Path::new("/r"), Duration::ZERO);
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--clang" && w[1] == "/a:b/clang")
        );

        // Unconfigured: argv and PATH are exactly what they were.
        let (_, args) = plain.command_argv(Path::new("/s"), Path::new("/r"), Duration::ZERO);
        assert!(!strs(&args).iter().any(|a| a == "--clang"));
        assert_eq!(
            plain.command_path(Some(OsStr::new("/usr/bin:/bin"))),
            Some(OsString::from("/usr/bin:/bin"))
        );
        assert_eq!(plain.command_path(None), None);
    }

    #[test]
    fn jailed_argv_grants_exec_to_the_configured_toolchain() {
        let r = LocalProcessZone2BRunner::new(
            "/w-verify",
            "/sleigh",
            "/root",
            Some(PathBuf::from("/bin/lyse-jail")),
        )
        .with_toolchain(
            Some(PathBuf::from("/opt/llvm/bin/clang")),
            Some(PathBuf::from("/opt/llvm/bin/ld.lld")),
        );
        let (_, args) = r.command_argv(
            Path::new("/s/sample"),
            Path::new("/root/check-1"),
            Duration::from_secs(1),
        );
        let args = strs(&args);
        let tail = &args[args.iter().position(|a| a == "--").map_or(0, |i| i + 1)..];
        assert!(
            tail.windows(2)
                .any(|w| w == ["--clang", "/opt/llvm/bin/clang"])
        );
        if cfg!(target_os = "linux") {
            let head = &args[..args.iter().position(|a| a == "--").unwrap()];
            assert!(
                head.windows(2)
                    .any(|w| w == ["--exec", "/opt/llvm/bin/clang"])
            );
            assert!(
                head.windows(2)
                    .any(|w| w == ["--exec", "/opt/llvm/bin/ld.lld"])
            );
        } else {
            assert!(!args.iter().any(|a| a == "--exec"));
        }
    }

    #[test]
    fn spawned_w_verify_receives_clang_flag_and_toolchain_path() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("lt-toolchain-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let tc = dir.join("tc");
        fs::create_dir_all(&tc).unwrap();
        // Shell builtins only, so the script works whatever PATH it is given.
        let record = dir.join("record");
        fs::write(
            &record,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" >'{d}/argv'\nprintf '%s' \"$PATH\" >'{d}/path'\n",
                d = dir.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&record, fs::Permissions::from_mode(0o755)).unwrap();
        let r = LocalProcessZone2BRunner::new(&record, &dir, dir.join("scratch"), None)
            .with_toolchain(Some(tc.join("clang")), Some(tc.join("ld.lld")));
        let input = Zone2BCheckInput {
            vsock_path: dir.join("unused.sock"),
            vsock_gid: None,
            kernel_path: dir.join("k"),
            verifier_image_path: dir.join("i"),
            sample_copy_path: dir.join("sample"),
            binary_sha256: Sha256::ZERO,
            rootfs_sha256: Sha256::ZERO,
            request: WorkerRequest::VerifyCheck {
                nonce: [3; 32],
                seed: [0; 32],
                fn_id: lyse_proto::id::FnId {
                    binary_sha256: lyse_proto::id::BinarySha256::digest(b"x"),
                    slice_id: lyse_proto::id::SliceId::Thin,
                    entry_va: 0x1000,
                },
                expected_fn_hash: lyse_proto::id::FnContentHash {
                    alg: lyse_proto::id::FnHashAlg::RangeV1,
                    hash: Sha256::ZERO,
                },
                mode: lyse_proto::attest::CheckMode::Bytes,
                claim_value: lyse_proto::claim::ClaimValue::Const(
                    lyse_proto::claim::ConstClaimValue {
                        va: 0x1000,
                        len: 1,
                        bytes: vec![0x90],
                    },
                ),
                min_block_coverage_bps: 9000,
                max_cases: 1024,
            },
            expected_nonce: [3; 32],
            timeout: Duration::from_secs(10),
        };
        // No verdict frame: a typed worker failure, after the script has recorded.
        assert_eq!(
            r.run_check(&input).unwrap_err().code,
            ErrorCode::WorkerFailed
        );
        let argv = fs::read_to_string(dir.join("argv")).unwrap();
        let argv: Vec<&str> = argv.lines().collect();
        let clang = tc.join("clang");
        assert!(
            argv.windows(2)
                .any(|w| w[0] == "--clang" && Path::new(w[1]) == clang),
            "{argv:?}"
        );
        assert!(!argv.contains(&"--lld"), "{argv:?}");
        let path = fs::read_to_string(dir.join("path")).unwrap();
        let first: Vec<PathBuf> = std::env::split_paths(&path).collect();
        assert_eq!(first.first(), Some(&tc), "{path}");
        assert_eq!(
            first.iter().filter(|d| **d == tc).count(),
            1,
            "listed once: {path}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scratch_dirs_are_fresh_private_and_removed() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("lt-scratch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let a = local_process::FreshScratch::create(&root, &[7; 32]).unwrap();
        let b = local_process::FreshScratch::create(&root, &[7; 32]).unwrap();
        assert_ne!(a.path(), b.path(), "never reused, even for one nonce");
        let mode = fs::metadata(a.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        fs::write(a.path().join("marker"), b"x").unwrap();
        let pa = a.path().to_path_buf();
        drop(a);
        assert!(!pa.exists(), "removed with its contents");
        drop(b);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_hung_or_wrong_worker_is_typed() {
        let dir = std::env::temp_dir().join(format!("lt-local-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let script = |name: &str, body: &str| {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.join(name);
            fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let input = |timeout| Zone2BCheckInput {
            vsock_path: dir.join("unused.sock"),
            vsock_gid: None,
            kernel_path: dir.join("k"),
            verifier_image_path: dir.join("i"),
            sample_copy_path: dir.join("sample"),
            binary_sha256: Sha256::ZERO,
            rootfs_sha256: Sha256::ZERO,
            request: WorkerRequest::SliceScan {
                binary_sha256: lyse_proto::id::BinarySha256::digest(b"x"),
                file_size: 1,
            },
            expected_nonce: [1; 32],
            timeout,
        };
        let hang = script("hang", "exec sleep 30");
        let r = LocalProcessZone2BRunner::new(&hang, &dir, dir.join("scratch"), None);
        // Not a VerifyCheck: refused before any process starts.
        assert_eq!(
            r.run_check(&input(Duration::from_secs(5)))
                .unwrap_err()
                .code,
            ErrorCode::InvalidRequest
        );
        let verify_req = |nonce| WorkerRequest::VerifyCheck {
            nonce,
            seed: [0; 32],
            fn_id: lyse_proto::id::FnId {
                binary_sha256: lyse_proto::id::BinarySha256::digest(b"x"),
                slice_id: lyse_proto::id::SliceId::Thin,
                entry_va: 0x1000,
            },
            expected_fn_hash: lyse_proto::id::FnContentHash {
                alg: lyse_proto::id::FnHashAlg::RangeV1,
                hash: Sha256::ZERO,
            },
            mode: lyse_proto::attest::CheckMode::Bytes,
            claim_value: lyse_proto::claim::ClaimValue::Const(lyse_proto::claim::ConstClaimValue {
                va: 0x1000,
                len: 1,
                bytes: vec![0x90],
            }),
            min_block_coverage_bps: 9000,
            max_cases: 1024,
        };
        let mut inp = input(Duration::from_millis(300));
        inp.request = verify_req([1; 32]);
        let t = Instant::now();
        assert_eq!(r.run_check(&inp).unwrap_err().code, ErrorCode::Timeout);
        assert!(t.elapsed() < Duration::from_secs(10));
        // A request whose nonce is not the channel's: refused.
        inp.request = verify_req([2; 32]);
        assert_eq!(r.run_check(&inp).unwrap_err().code, ErrorCode::NonceInvalid);
        // Garbage on stdout.
        let junk = script("junk", "cat >/dev/null; printf 'junk'");
        let r = LocalProcessZone2BRunner::new(&junk, &dir, dir.join("scratch"), None);
        inp.timeout = Duration::from_secs(5);
        inp.request = verify_req([1; 32]);
        assert_eq!(r.run_check(&inp).unwrap_err().code, ErrorCode::WorkerFailed);
        // Every per-check scratch directory is gone.
        let left: Vec<_> = fs::read_dir(dir.join("scratch")).unwrap().collect();
        assert!(left.is_empty(), "{left:?}");
        let _ = fs::remove_dir_all(&dir);
    }
}
