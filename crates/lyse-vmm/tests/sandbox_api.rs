use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::thread;

use lyse_proto::attest::IsolationTier;
use lyse_proto::id::{BinarySha256, Sha256};

use lyse_vmm::hash_util::sha256_path;
use lyse_vmm::{
    AppleContainerDetector, DEFAULT_SCRATCH_QUOTA_MIB, DEFAULT_VSOCK_PORT, DiskAttachment,
    FileSource, KernelFormat, LaunchError, LibkrunConfig, LibkrunSandbox, ProcessJailConfig,
    ProcessJailedSandbox, Sandbox, VmSpec, VmZone, VsockEndpoint,
};
#[cfg(target_os = "macos")]
use lyse_vmm::{Refusal, RefusalReason};

fn assert_sandbox_trait<S: Sandbox>(s: &S) -> IsolationTier {
    s.tier()
}

#[test]
fn all_three_backends_implement_sandbox_trait_with_expected_tiers() {
    let krun = LibkrunSandbox::new(LibkrunConfig::default());
    let jailed = ProcessJailedSandbox::new(ProcessJailConfig::default());
    let apple = AppleContainerDetector::new();

    assert_eq!(assert_sandbox_trait(&krun), IsolationTier::MicrovmStrict);
    assert_eq!(
        assert_sandbox_trait(&jailed),
        IsolationTier::ProcessJailedDegraded
    );
    assert_eq!(assert_sandbox_trait(&apple), IsolationTier::MicrovmStrict);
}

#[test]
fn process_jailed_refuses_launch_on_macos() {
    let jailed = ProcessJailedSandbox::new(ProcessJailConfig::default());
    let spec = VmSpec {
        zone: VmZone::Zone2A,
        binary_sha256: None,
        vcpus: 1,
        ram_mib: 256,
        kernel: FileSource::Path(PathBuf::from("/kernel")),
        kernel_format: KernelFormat::default_for_host(),
        initramfs: Some(FileSource::Path(PathBuf::from("/initramfs"))),
        cmdline: "quiet panic=-1".to_string(),
        rootfs: None,
        sample: None,
        vsock: VsockEndpoint::new(DEFAULT_VSOCK_PORT, "/tmp/unused.sock"),
        scratch_quota_mib: DEFAULT_SCRATCH_QUOTA_MIB,
        #[cfg(debug_assertions)]
        debug_console_stdout: false,
    };

    #[cfg(target_os = "macos")]
    {
        let err = jailed.launch(&spec).unwrap_err();
        assert!(matches!(
            err,
            LaunchError::Refused(Refusal {
                reason: RefusalReason::UnsupportedPlatform,
                ..
            })
        ));
    }
    #[cfg(target_os = "linux")]
    {
        let _ = (jailed, spec);
    }
}

#[test]
fn libkrun_launch_rejects_rootfs_hash_mismatch_before_spawning() {
    let dir = std::env::temp_dir();
    let rootfs_path = dir.join(format!("lyse-vmm-it-rootfs-{}.raw", std::process::id()));
    std::fs::write(&rootfs_path, b"real-rootfs-image-bytes").unwrap();

    let spec = VmSpec {
        zone: VmZone::Zone2A,
        binary_sha256: Some(BinarySha256::digest(b"sample")),
        vcpus: 1,
        ram_mib: 256,
        kernel: FileSource::Path(rootfs_path.clone()),
        kernel_format: KernelFormat::Raw,
        initramfs: None,
        cmdline: "quiet panic=-1".to_string(),
        rootfs: Some(DiskAttachment {
            block_id: "vda".to_string(),
            source: FileSource::Path(rootfs_path.clone()),
            expected_sha256: Some(Sha256::digest(b"wrong-rootfs-image-bytes")),
        }),
        sample: None,
        vsock: VsockEndpoint::new(DEFAULT_VSOCK_PORT, "/tmp/unused.sock"),
        scratch_quota_mib: DEFAULT_SCRATCH_QUOTA_MIB,
        #[cfg(debug_assertions)]
        debug_console_stdout: false,
    };

    let sandbox = LibkrunSandbox::new(LibkrunConfig {
        require_confinement: false,
        ..LibkrunConfig::default()
    });
    let err = sandbox.launch(&spec).unwrap_err();
    assert!(matches!(
        err,
        LaunchError::HashMismatch {
            label: "rootfs",
            ..
        }
    ));

    let _ = std::fs::remove_file(&rootfs_path);
}

/// Optional live end-to-end test via `LibkrunSandbox::launch()` when the caller
/// provides `LYSE_LIVE_VMM_BIN`, `LYSE_LIVE_KERNEL`, `LYSE_LIVE_INITRAMFS`,
/// and `LYSE_LIVE_SEATBELT_PROFILE`.
#[test]
fn live_libkrun_sandbox_launch_and_prove_when_configured() {
    let (Ok(vmm_bin), Ok(kernel), Ok(initramfs), Ok(profile)) = (
        std::env::var("LYSE_LIVE_VMM_BIN"),
        std::env::var("LYSE_LIVE_KERNEL"),
        std::env::var("LYSE_LIVE_INITRAMFS"),
        std::env::var("LYSE_LIVE_SEATBELT_PROFILE"),
    ) else {
        return;
    };

    let workdir = std::env::temp_dir().join(format!("lyse-vmm-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&workdir);
    std::fs::create_dir_all(&workdir).unwrap();
    let workdir = std::fs::canonicalize(&workdir).unwrap();

    let sock_path = workdir.join("vsock.sock");
    let ro_disk = workdir.join("ro-disk.raw");
    let mut disk_bytes = vec![0u8; 65536];
    disk_bytes[..20].copy_from_slice(b"LYSE_RO_DISK_MARKER\n");
    std::fs::write(&ro_disk, &disk_bytes).unwrap();
    let disk_sha = sha256_path(&ro_disk).unwrap();

    let listener = UnixListener::bind(&sock_path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let responder = thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    // On macOS, accepted sockets inherit O_NONBLOCK from a non-blocking listener.
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let mut buf = [0u8; 64];
                    if let Ok(n) = stream.read(&mut buf) {
                        let req = std::str::from_utf8(&buf[..n]).unwrap_or("").trim();
                        if req == "LYSE_VSOCK_PING" {
                            let _ = stream.write_all(b"LYSE_VSOCK_PONG\n");
                        }
                    }
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        break;
                    }
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let sandbox = LibkrunSandbox::new(LibkrunConfig {
        vmm_binary: PathBuf::from(&vmm_bin),
        seatbelt_profile: Some(PathBuf::from(&profile)),
        libkrun_dir: std::env::var_os("LYSE_LIVE_LIBKRUN_DIR").map(PathBuf::from),
        libiconv_dir: None,
        probe_kernel: Some(PathBuf::from(&kernel)),
        probe_initramfs: Some(PathBuf::from(&initramfs)),
        require_confinement: true,
        capture_stdio: true,
    });

    let proof = sandbox.prove().expect("prove() must succeed");
    assert!(
        proof.is_strict_complete(),
        "expected complete strict proof: {proof}"
    );

    let spec = VmSpec {
        zone: VmZone::Zone2A,
        binary_sha256: None,
        vcpus: 1,
        ram_mib: 256,
        kernel: FileSource::Path(PathBuf::from(&kernel)),
        kernel_format: KernelFormat::Raw,
        initramfs: Some(FileSource::Path(PathBuf::from(&initramfs))),
        cmdline: "console=ttyAMA0 quiet panic=-1 rdinit=/init".to_string(),
        rootfs: Some(DiskAttachment {
            block_id: "vda".to_string(),
            source: FileSource::Path(ro_disk.clone()),
            expected_sha256: Some(disk_sha),
        }),
        sample: None,
        vsock: VsockEndpoint::new(DEFAULT_VSOCK_PORT, &sock_path),
        scratch_quota_mib: DEFAULT_SCRATCH_QUOTA_MIB,
        #[cfg(debug_assertions)]
        debug_console_stdout: true,
    };

    let mut handle = sandbox.launch(&spec).expect("launch() must succeed");
    assert!(handle.pid() > 0);
    assert_eq!(handle.tier(), IsolationTier::MicrovmStrict);

    let mut out_str = String::new();
    let mut err_str = String::new();
    if let Some(mut stdout) = handle.take_stdout() {
        stdout.read_to_string(&mut out_str).unwrap();
    }
    if let Some(mut stderr) = handle.take_stderr() {
        stderr.read_to_string(&mut err_str).unwrap();
    }
    let status = handle.wait().expect("wait() must succeed");
    assert!(
        status.success(),
        "VM exited with {status}\nstderr:\n{err_str}\nstdout:\n{out_str}"
    );
    let _ = responder.join();
    assert!(err_str.contains("LYSE_HOST_CONFINEMENT_DONE failures=0"));
    assert!(out_str.contains("LYSE_SPIKE_BOOT_OK pid=1"));
    assert!(out_str.contains("LYSE_GUEST_CHECK AF_INET=DENIED errno=97"));
    assert!(out_str.contains("LYSE_GUEST_CHECK VSOCK_ALLOWED_PORT=OK reply=LYSE_VSOCK_PONG"));
    assert!(out_str.contains("LYSE_SPIKE_DONE failures=0"));
    assert_eq!(sha256_path(&ro_disk).unwrap(), disk_sha);

    let _ = std::fs::remove_dir_all(&workdir);
}
