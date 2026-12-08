//! Zone 1A trust daemon (`lyse-trustd`, §5.3).
//!
//! Holds the Ed25519 signing key and host secret, is the sole writer of `claims.db`,
//! enforces `CHECKPOINT` rollback protection (INV-DB-4), serves `trustd.sock`
//! (only to `lyse-daemon` UID, INV-AUTH-1) and `human.sock` (INV-AUTH-3),
//! proves Zone 2B isolation tier via `lyse-trust-spawner` -> `lyse-vmm --prove`
//! (INV-TIER-2), and launches ephemeral Zone 2B verifiers via `lyse-trust-spawner`.

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, ExitCode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lexopt::prelude::*;
use lyse_proto::attest::IsolationTier;
use lyse_proto::id::Sha256;
use lyse_proto::wire::{ErrorCode, TypedError, TypedVerdict};
use lyse_trust::crypto::{HostSecrets, lookup_user_primary_gid};
use lyse_trust::engine::{
    DEFAULT_MAX_CHECKS_PER_HOUR, LOCAL_VERIFY_TEST_ENABLED, LocalVerifyFlags, LocalVerifySetup,
    TrustConfig, TrustEngine, check_trust_uid, validate_local_verify_flags,
};
use lyse_trust::server::TrustServer;
use lyse_trust::spawner::{SpawnerZone2BRunner, Zone2BCheckInput, Zone2BRunner};
use lyse_trust::store::TrustStore;
use lyse_trust::{default_state_dir, default_trust_pub_path};

static SIG_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SIG_STOP.store(true, Ordering::SeqCst);
}

/// Fallback runner used when no spawner binary is configured (always refuses checks with `E_TIER_UNAVAILABLE`).
struct UnconfiguredZone2BRunner;

impl Zone2BRunner for UnconfiguredZone2BRunner {
    fn isolation_tier(&self) -> IsolationTier {
        IsolationTier::ProcessJailedDegraded
    }

    fn run_check(&self, _input: &Zone2BCheckInput) -> Result<TypedVerdict, TypedError> {
        Err(TypedError::new(ErrorCode::TierUnavailable, 1))
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("lyse-trustd: {msg}");
            ExitCode::from(code)
        }
    }
}

fn run() -> Result<(), (u8, String)> {
    let current_uid = unsafe { libc::geteuid() };

    let mut state_dir = default_state_dir();
    let mut trust_pub_path = default_trust_pub_path();
    let mut trust_sock: Option<PathBuf> = None;
    let mut human_sock: Option<PathBuf> = None;
    let mut samples_src_dir: Option<PathBuf> = None;
    let mut kernel_path: Option<PathBuf> = None;
    let mut verifier_image_path: Option<PathBuf> = None;
    let mut v2b_sock_dir: Option<PathBuf> = None;
    let mut sleigh_spec_hash: Option<Sha256> = None;
    let mut trust_uid_arg: Option<u32> = None;
    let mut daemon_uid = current_uid;
    let mut operator_uid = current_uid;
    let mut agent_uids: Vec<u32> = Vec::new();
    let mut spawner_bin: Option<PathBuf> = None;
    let mut vmm_bin: Option<PathBuf> = None;
    let mut verify_uid: Option<u32> = None;
    let mut verify_gid: Option<u32> = None;
    let mut seatbelt_profile: Option<PathBuf> = None;
    let mut libkrun_dir: Option<PathBuf> = None;
    let mut libiconv_dir: Option<PathBuf> = None;
    let mut probe_kernel: Option<PathBuf> = None;
    let mut probe_initramfs: Option<PathBuf> = None;
    let mut no_confinement = false;
    let mut legacy_tier_arg: Option<IsolationTier> = None;
    let mut publish_interval_ms = 50u64;
    let mut max_checks_per_hour = DEFAULT_MAX_CHECKS_PER_HOUR;
    let mut allow_rollback_locked = false;
    let mut local_verify = LocalVerifyFlags::default();

    let mut parser = lexopt::Parser::from_env();
    while let Some(arg) = parser.next().map_err(|e| (2u8, e.to_string()))? {
        match arg {
            Long("state") => {
                state_dir = PathBuf::from(parser.value().map_err(|e| (2, e.to_string()))?);
            }
            Long("trust-pub") => {
                trust_pub_path = PathBuf::from(parser.value().map_err(|e| (2, e.to_string()))?);
            }
            Long("trust-sock") => {
                trust_sock = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("human-sock") => {
                human_sock = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("samples-dir") => {
                samples_src_dir = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("kernel") => {
                kernel_path = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("verifier-image") => {
                verifier_image_path = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("v2b-sock-dir") => {
                v2b_sock_dir = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("sleigh-hash") => {
                let s: String = parser
                    .value()
                    .map_err(|e| (2, e.to_string()))?
                    .string()
                    .map_err(|e| (2, e.to_string()))?;
                sleigh_spec_hash = Some(
                    s.parse::<Sha256>()
                        .map_err(|e| (2, format!("invalid --sleigh-hash: {e}")))?,
                );
            }
            Long("trust-uid") => {
                trust_uid_arg = Some(parse_u32(&mut parser)?);
            }
            Long("daemon-uid") => {
                daemon_uid = parse_u32(&mut parser)?;
            }
            Long("operator-uid") => {
                operator_uid = parse_u32(&mut parser)?;
            }
            Long("agent-uid") => {
                agent_uids.push(parse_u32(&mut parser)?);
            }
            Long("spawner-bin") => {
                spawner_bin = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("vmm-bin") => {
                vmm_bin = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("verify-uid") => {
                verify_uid = Some(parse_u32(&mut parser)?);
            }
            Long("verify-gid") => {
                verify_gid = Some(parse_u32(&mut parser)?);
            }
            Long("seatbelt-profile") => {
                seatbelt_profile = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("libkrun-dir") => {
                libkrun_dir = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("libiconv-dir") => {
                libiconv_dir = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("probe-kernel") => {
                probe_kernel = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("probe-initramfs") => {
                probe_initramfs = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("no-confinement") => {
                no_confinement = true;
            }
            Long("tier") => {
                let s: String = parser
                    .value()
                    .map_err(|e| (2, e.to_string()))?
                    .string()
                    .map_err(|e| (2, e.to_string()))?;
                let parsed = s
                    .parse::<IsolationTier>()
                    .map_err(|e| (2, format!("invalid --tier: {e}")))?;
                // INV-TIER-2 (S8): Never trust `--tier` to declare `microvm-strict`.
                if parsed == IsolationTier::MicrovmStrict {
                    return Err((
                        2,
                        "--tier microvm-strict is rejected; isolation tier is derived strictly from lyse-vmm --prove via spawner (INV-TIER-2)".to_string(),
                    ));
                }
                legacy_tier_arg = Some(parsed);
            }
            Long("publish-interval-ms") => {
                publish_interval_ms = parser
                    .value()
                    .map_err(|e| (2, e.to_string()))?
                    .parse()
                    .map_err(|e: lexopt::Error| (2, e.to_string()))?;
            }
            Long("max-checks-per-hour") => {
                max_checks_per_hour = parse_u32(&mut parser)?;
            }
            Long("serve-rollback-locked") => {
                allow_rollback_locked = true;
            }
            // Test-only Zone 2B options. Every build parses them; builds without
            // `LOCAL_VERIFY_TEST_ENABLED` refuse them below with a typed error.
            Long("zone2b") => {
                local_verify.zone2b = Some(
                    parser
                        .value()
                        .map_err(|e| (2, e.to_string()))?
                        .string()
                        .map_err(|e| (2, e.to_string()))?,
                );
            }
            Long("w-verify") => {
                local_verify.w_verify = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("sleigh-dir") => {
                local_verify.sleigh_dir = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("zone2b-jail") => {
                local_verify.zone2b_jail = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("clang") => {
                local_verify.clang = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("lld") => {
                local_verify.lld = Some(PathBuf::from(
                    parser.value().map_err(|e| (2, e.to_string()))?,
                ));
            }
            Long("allow-single-uid-for-test") => {
                local_verify.allow_single_uid_for_test = true;
            }
            Short('h') | Long("help") => {
                println!(
                    "Usage: lyse-trustd [--state DIR] [--trust-pub PATH] [--trust-sock PATH] \
                     [--human-sock PATH] [--v2b-sock-dir DIR] [--daemon-uid UID] [--operator-uid UID] \
                     [--agent-uid UID]... [--trust-uid UID] [--spawner-bin PATH] [--vmm-bin PATH] \
                     [--verify-uid UID] [--verify-gid GID] [--seatbelt-profile PATH] \
                     [--libkrun-dir PATH] [--libiconv-dir PATH] [--probe-kernel PATH] \
                     [--probe-initramfs PATH]"
                );
                if LOCAL_VERIFY_TEST_ENABLED {
                    println!(
                        "Test-only (debug and local-verify-test builds): --zone2b local-process \
                         --w-verify PATH --sleigh-dir DIR [--zone2b-jail PATH] \
                         [--clang PATH] [--lld PATH] [--allow-single-uid-for-test]\n\
                         --clang and --lld default to $LYSE_VERIFY_CLANG and $LYSE_VERIFY_LLD \
                         under --zone2b local-process"
                    );
                }
                return Ok(());
            }
            _ => return Err((2, format!("unexpected argument: {}", arg.unexpected()))),
        }
    }

    // D6: `--trust-uid` must be the UID this daemon runs as; a different value could only
    // fake the UID separation that INV-TIER-3 depends on.
    let trust_uid = check_trust_uid(trust_uid_arg, current_uid).map_err(|m| (2u8, m))?;

    // `$LYSE_VERIFY_CLANG` / `$LYSE_VERIFY_LLD` stand in for `--clang` / `--lld`, but only
    // when a local Zone 2B runner was requested: an ambient variable never selects a
    // test-only path or makes a release build refuse to start.
    if local_verify.zone2b.is_some() {
        let env_path = |name: &str| {
            std::env::var_os(name)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        if local_verify.clang.is_none() {
            local_verify.clang = env_path("LYSE_VERIFY_CLANG");
        }
        if local_verify.lld.is_none() {
            local_verify.lld = env_path("LYSE_VERIFY_LLD");
        }
    }

    let local_setup = validate_local_verify_flags(
        &local_verify,
        LOCAL_VERIFY_TEST_ENABLED,
        spawner_bin.is_some(),
    )
    .map_err(|e| (2u8, e.to_string()))?;
    // Toolchain paths are checked before any state is touched.
    let local_setup = match local_setup {
        Some(mut setup) => {
            setup.clang = setup
                .clang
                .as_deref()
                .map(|p| executable_tool("--clang", p))
                .transpose()?;
            setup.lld = setup
                .lld
                .as_deref()
                .map(|p| executable_tool("--lld", p))
                .transpose()?;
            Some(setup)
        }
        None => None,
    };

    if legacy_tier_arg.is_some() && local_setup.is_none() {
        if spawner_bin.is_some() {
            return Err((
                2,
                "--tier cannot be combined with --spawner-bin; isolation tier is derived from lyse-vmm --prove (INV-TIER-2)".to_string(),
            ));
        }
        eprintln!(
            "lyse-trustd: warning: --tier is ignored (INV-TIER-2); without --spawner-bin all Zone 2B checks return E_TIER_UNAVAILABLE"
        );
    }

    // S15: Default `--verify-gid` to the primary GID of `--verify-uid` via `getpwuid_r` when
    // `--verify-uid` is set and `--verify-gid` was not explicitly given.
    let resolved_verify_gid = match (verify_gid, verify_uid) {
        (Some(gid), _) => Some(gid),
        (None, Some(uid)) => Some(lookup_user_primary_gid(uid).map_err(|e| {
            (
                1u8,
                format!("failed to resolve primary GID for --verify-uid {uid}: {e}"),
            )
        })?),
        (None, None) => None,
    };

    let primary_agent_uid = agent_uids.first().copied().unwrap_or(current_uid);

    // S24 / INV-2B-4: Refuse `verify_gid` if it is a primary or supplementary group of any
    // agent, daemon, or operator UID (or any member of the host `lyse-users` group).
    if let Some(vgid) = resolved_verify_gid {
        let mut forbidden_uids = vec![daemon_uid, operator_uid, primary_agent_uid];
        forbidden_uids.extend(agent_uids.iter().copied());
        forbidden_uids.sort_unstable();
        forbidden_uids.dedup();
        lyse_trust::crypto::validate_verify_gid_exclusive(vgid, &forbidden_uids)
            .map_err(|e| (1u8, e.to_string()))?;
    }

    let trust_dir = state_dir.join("trust");
    let secrets = HostSecrets::load(&trust_dir).map_err(|e| {
        (
            1,
            format!("failed to load secrets from {}: {e}", trust_dir.display()),
        )
    })?;

    let publish_interval = Duration::from_millis(publish_interval_ms);
    let mut store = if allow_rollback_locked {
        TrustStore::open_allow_locked_with_verify_gid(
            &state_dir,
            secrets,
            publish_interval,
            resolved_verify_gid,
        )
    } else {
        TrustStore::open_with_verify_gid(&state_dir, secrets, publish_interval, resolved_verify_gid)
    }
    .map_err(|e| (9, format!("claims.db startup verification failed: {e}")))?;

    let mut config = TrustConfig::with_uids(
        state_dir.clone(),
        trust_uid,
        daemon_uid,
        operator_uid,
        primary_agent_uid,
    );
    if !agent_uids.is_empty() {
        config = config.with_agent_uids(agent_uids);
    }
    config.verify_uid = verify_uid;
    config.verify_gid = resolved_verify_gid;
    config.trust_pub_path = trust_pub_path;
    if let Some(p) = samples_src_dir {
        config.samples_src_dir = p;
    }
    let kernel_given = kernel_path.is_some();
    if let Some(p) = kernel_path {
        config.kernel_path = p;
    }
    let verifier_image_given = verifier_image_path.is_some();
    if let Some(p) = verifier_image_path {
        config.verifier_image_path = p;
    }
    if let Some(p) = v2b_sock_dir {
        config.v2b_sock_dir = p;
        // S15: Also enforce `verify_gid` group ownership + mode `0750` on custom `--v2b-sock-dir`.
        store
            .configure_v2b_sock_dir(config.v2b_sock_dir.clone(), config.verify_gid)
            .map_err(|e| {
                (
                    1,
                    format!(
                        "failed to configure v2b socket directory {}: {e}",
                        config.v2b_sock_dir.display()
                    ),
                )
            })?;
    }
    if let Some(h) = sleigh_spec_hash {
        config.sleigh_spec_hash = h;
    }
    config.publish_min_interval = publish_interval;
    config.max_checks_per_workspace_per_hour = max_checks_per_hour;

    // S16: Default `--probe-kernel` to `config.kernel_path` when `--kernel` is given and
    // `--probe-kernel` was not explicitly overridden so `lyse-vmm --prove` proves `no_inet_in_guest`.
    let effective_probe_kernel = probe_kernel
        .as_ref()
        .or_else(|| kernel_given.then_some(&config.kernel_path));

    let mut spawner_child: Option<Child> = None;
    let runner: Arc<dyn Zone2BRunner> = if let Some(setup) = local_setup {
        local_process_runner(&setup, &mut config, verifier_image_given)?
    } else if let Some(spawner_path) = spawner_bin {
        let (parent_sock, child_sock) =
            UnixStream::pair().map_err(|e| (1, format!("socketpair failed: {e}")))?;
        let child_fd = child_sock.as_raw_fd();
        // Clear FD_CLOEXEC on child_fd so `lyse-trust-spawner` inherits it.
        unsafe {
            let flags = libc::fcntl(child_fd, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(child_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
            }
        }
        let mut cmd = Command::new(&spawner_path);
        cmd.arg("--control-fd")
            .arg(child_fd.to_string())
            .arg("--vsock-dir")
            .arg(&config.v2b_sock_dir);
        if let Some(ref vmm) = vmm_bin {
            cmd.arg("--vmm-bin").arg(vmm);
        }
        if let Some(uid) = verify_uid {
            cmd.arg("--verify-uid").arg(uid.to_string());
        }
        if let Some(gid) = resolved_verify_gid {
            cmd.arg("--verify-gid").arg(gid.to_string());
        }
        if let Some(ref p) = seatbelt_profile {
            cmd.arg("--seatbelt-profile").arg(p);
        }
        if let Some(ref d) = libkrun_dir {
            cmd.arg("--libkrun-dir").arg(d);
        }
        if let Some(ref d) = libiconv_dir {
            cmd.arg("--libiconv-dir").arg(d);
        }
        if let Some(k) = effective_probe_kernel {
            cmd.arg("--probe-kernel").arg(k);
        }
        if let Some(ref i) = probe_initramfs {
            cmd.arg("--probe-initramfs").arg(i);
        }
        if no_confinement {
            cmd.arg("--no-confinement");
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| (1, format!("failed to start spawner: {e}")))?;
        drop(child_sock);

        // INV-TIER-2 (S8): Derive isolation_tier strictly from `ProveVmm` via spawner
        // -> `lyse-vmm --prove` (as `lyse-verify`), refusing `MicrovmStrict` whenever
        // `verify_uid` is unset or equals `trust_uid`.
        let proven_runner =
            match SpawnerZone2BRunner::connect_and_prove(parent_sock, trust_uid, verify_uid) {
                Ok(r) => r.with_verify_gid(config.verify_gid),
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err((
                        4,
                        format!("Zone 2B isolation tier proof refused (INV-TIER-2): {e}"),
                    ));
                }
            };
        spawner_child = Some(child);
        Arc::new(proven_runner)
    } else {
        Arc::new(UnconfiguredZone2BRunner)
    };

    let trust_sock_path = trust_sock.unwrap_or_else(|| state_dir.join("run/trustd.sock"));
    let human_sock_path = human_sock.unwrap_or_else(|| state_dir.join("run/human.sock"));

    let engine = Arc::new(Mutex::new(TrustEngine::new(store, config, runner)));
    let server = TrustServer::start(engine, trust_sock_path, human_sock_path)
        .map_err(|e| (1, format!("failed to bind sockets: {e}")))?;

    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
    }

    while !SIG_STOP.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(50));
    }

    server.stop();
    if let Some(mut child) = spawner_child {
        let _ = child.kill();
        let _ = child.wait();
    }
    Ok(())
}

/// Build the test-only `LocalProcessZone2BRunner` for `--zone2b local-process`.
#[cfg(any(debug_assertions, feature = "local-verify-test"))]
fn local_process_runner(
    setup: &LocalVerifySetup,
    config: &mut TrustConfig,
    verifier_image_given: bool,
) -> Result<Arc<dyn Zone2BRunner>, (u8, String)> {
    use lyse_trust::spawner::LocalProcessZone2BRunner;
    use std::os::unix::fs::PermissionsExt;

    let w_verify = std::fs::canonicalize(&setup.w_verify)
        .map_err(|e| (2, format!("--w-verify {}: {e}", setup.w_verify.display())))?;
    let executable = std::fs::metadata(&w_verify)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false);
    if !executable {
        return Err((
            2,
            format!(
                "--w-verify {} is not an executable file",
                w_verify.display()
            ),
        ));
    }
    if !setup.sleigh_dir.is_dir() {
        return Err((
            2,
            format!(
                "--sleigh-dir {} is not a directory",
                setup.sleigh_dir.display()
            ),
        ));
    }
    // The attestation's `verifier_image_hash` is the hash of the verifier that runs.
    if !verifier_image_given {
        config.verifier_image_path = w_verify.clone();
    }
    config.allow_single_uid_for_test = setup.allow_single_uid_for_test;
    let runner = LocalProcessZone2BRunner::new(
        w_verify,
        setup.sleigh_dir.clone(),
        config.state_dir.join("trust-local-verify"),
        setup.zone2b_jail.clone(),
    )
    .with_toolchain(setup.clang.clone(), setup.lld.clone());
    eprintln!(
        "lyse-trustd: warning: test-only Zone 2B runner `local-process`; every attestation \
         is process-jailed-degraded (INV-TIER-2){}",
        if setup.allow_single_uid_for_test {
            ", and single-UID checks are signed (--allow-single-uid-for-test)"
        } else {
            ""
        }
    );
    Ok(Arc::new(runner))
}

/// An absolute path to an executable file for `--clang` / `--lld`.
///
/// Symlinks are kept, not resolved: `ld.lld` is usually a link to the multi-call `lld`,
/// which picks its flavor from `argv[0]`, and `clang++` selects C++ the same way.
fn executable_tool(flag: &str, path: &std::path::Path) -> Result<PathBuf, (u8, String)> {
    use std::os::unix::fs::PermissionsExt;

    let abs =
        std::path::absolute(path).map_err(|e| (2, format!("{flag} {}: {e}", path.display())))?;
    let executable = std::fs::metadata(&abs)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false);
    if !executable {
        return Err((
            2,
            format!("{flag} {} is not an executable file", abs.display()),
        ));
    }
    Ok(abs)
}

/// Release builds without `local-verify-test` have no local runner;
/// `validate_local_verify_flags` already refused the flags that would select it.
#[cfg(not(any(debug_assertions, feature = "local-verify-test")))]
fn local_process_runner(
    _setup: &LocalVerifySetup,
    _config: &mut TrustConfig,
    _verifier_image_given: bool,
) -> Result<Arc<dyn Zone2BRunner>, (u8, String)> {
    Err((
        2,
        lyse_trust::engine::LocalVerifyFlagError::NotCompiled("--zone2b").to_string(),
    ))
}

fn parse_u32(parser: &mut lexopt::Parser) -> Result<u32, (u8, String)> {
    parser
        .value()
        .map_err(|e| (2u8, e.to_string()))?
        .parse()
        .map_err(|e: lexopt::Error| (2u8, e.to_string()))
}
