//! End-to-end tests of the `lyse-guest` binary over the degraded-tier
//! transports (`--socket-fd`, `--unix-sock`) with `#!/bin/sh` mock workers.

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

use lyse_proto::attest::{
    BlockCoverage, CheckMode, DataModel, TargetArchAbi, TargetTriple, Verdict,
};
use lyse_proto::claim::ClaimValue;
use lyse_proto::id::{BinarySha256, FnContentHash, FnHashAlg, FnId, Sha256, SliceId, SliceSha256};
use lyse_proto::manifest::RenderEngine;
use lyse_proto::wire::{
    ErrorCode, MAX_FRAME_LEN, TypedError, TypedVerdict, WireCodec, WorkerRequest, WorkerResponse,
    write_frame,
};

const BIN: &str = env!("CARGO_BIN_EXE_lyse-guest");
const CANARY: &str = "LYSE_CANARY_5e2d90c1aa";

struct Fixture {
    dir: PathBuf,
    kuna: PathBuf,
    verify: PathBuf,
}

/// All mock scripts are written once, before any test spawns a process, so
/// no concurrent fork can hold a script open for writing (ETXTBSY).
fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("lg-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into());
        let write = |name: &str, resp: &WorkerResponse| -> PathBuf {
            let resp_path = dir.join(format!("{name}.resp"));
            std::fs::write(&resp_path, resp.encode_frame().unwrap()).unwrap();
            let script = dir.join(name);
            std::fs::write(
                &script,
                format!(
                    "#!/bin/sh\nPATH='{path}'\ncat >/dev/null\nprintf '%s\\n' {CANARY} >&2\ncat '{}'\n",
                    resp_path.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            script
        };
        let kuna = write_resident(&dir, &path, &decompiled());
        let verify = write("w-verify", &verdict());
        Fixture { dir, kuna, verify }
    })
}

/// A resident `w-kuna` mock: it serves frames until its stdin closes. Its
/// first argument, when given, is a directory where it records each start
/// (`spawns`) and its clean exit (`clean-exit`).
fn write_resident(dir: &Path, path: &str, resp: &WorkerResponse) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let resp_path = dir.join("w-kuna.resp");
    std::fs::write(&resp_path, resp.encode_frame().unwrap()).unwrap();
    let script = dir.join("w-kuna");
    std::fs::write(
        &script,
        format!(
            r#"#!/bin/sh
PATH='{path}'
log=${{1:-}}
[ -n "$log" ] && echo $$ >> "$log/spawns"
while :; do
  len=$(dd bs=1 count=4 2>/dev/null | od -An -tu4 | tr -d ' \n')
  [ -n "$len" ] || break
  dd bs=1 count="$len" of=/dev/null 2>/dev/null
  printf '%s\n' {CANARY} >&2
  cat '{}'
done
[ -n "$log" ] && : > "$log/clean-exit"
exit 0
"#,
            resp_path.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
}

fn decompiled() -> WorkerResponse {
    WorkerResponse::DecompileResult {
        entry_va: 0x401000,
        engine: RenderEngine::Kuna,
        tokens: vec![],
    }
}

fn verdict() -> WorkerResponse {
    WorkerResponse::TypedVerdict(TypedVerdict {
        nonce: [0x42; 32],
        slice_sha256: SliceSha256::digest(b"s"),
        fn_content_hash: fn_hash(),
        target_arch_abi: TargetArchAbi {
            triple: TargetTriple::Aarch64LinuxGnu,
            data_model: DataModel::Lp64,
        },
        coverage: BlockCoverage {
            hit_blocks: 1,
            total_blocks: 1,
        },
        cases_run: 1,
        unsupported_insns: 0,
        fp_simd_insns: 0,
        unstubbed_calls: 0,
        budget_exhausted: false,
        assumptions: vec![],
        verdict: Verdict::Pass,
        fail_feedback: None,
    })
}

fn fn_hash() -> FnContentHash {
    FnContentHash {
        alg: FnHashAlg::LyseFnHashV1,
        hash: Sha256::digest(b"fn"),
    }
}

fn t2() -> WorkerRequest {
    WorkerRequest::DecompileT2 {
        slice_sha256: SliceSha256::digest(b"s"),
        entry_va: 0x401000,
    }
}

fn verify_check() -> WorkerRequest {
    WorkerRequest::VerifyCheck {
        nonce: [0x42; 32],
        seed: [7; 32],
        fn_id: FnId {
            binary_sha256: BinarySha256::digest(b"b"),
            slice_id: SliceId::Thin,
            entry_va: 0x401000,
        },
        expected_fn_hash: fn_hash(),
        mode: CheckMode::Equiv,
        claim_value: ClaimValue::Sig("int f(int x)".to_string()),
        min_block_coverage_bps: 0,
        max_cases: 1,
    }
}

fn recv(s: &mut UnixStream) -> Option<WorkerResponse> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len).ok()?;
    let mut payload = vec![0u8; u32::from_le_bytes(len) as usize];
    s.read_exact(&mut payload).ok()?;
    let mut frame = len.to_vec();
    frame.extend(payload);
    Some(WorkerResponse::decode_frame(&frame, MAX_FRAME_LEN).unwrap())
}

fn assert_quiet(out: &Output) {
    // INV-RED-5: worker stderr is swallowed inside the guest.
    for stream in [&out.stdout, &out.stderr] {
        assert!(
            !stream.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()),
            "canary on the guest's own stdio"
        );
    }
}

#[test]
fn zone_2a_over_an_inherited_socket_fd() {
    let f = fixture();
    let (mut host, guest) = UnixStream::pair().unwrap();
    host.set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let raw = guest.as_raw_fd();
    let mut cmd = Command::new(BIN);
    cmd.args([
        "--zone",
        "2a",
        "--socket-fd",
        "3",
        "--no-jail-for-test",
        "--timeout-s",
        "20",
    ])
    .arg("--w-kuna")
    .arg(&f.kuna)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    // SAFETY: dup2 is async-signal-safe; the new fd 3 is not close-on-exec,
    // while `raw` itself stays close-on-exec for every other spawn.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(raw, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = cmd.spawn().unwrap();
    drop(guest);

    write_frame(&mut host, &t2()).unwrap();
    assert_eq!(recv(&mut host), Some(decompiled()));
    // Zone 2A never runs a verifier job.
    write_frame(&mut host, &verify_check()).unwrap();
    assert_eq!(
        recv(&mut host),
        Some(WorkerResponse::Error(TypedError::new(
            ErrorCode::Unauthorized,
            6
        )))
    );
    // Oversized frame: typed refusal, then the guest closes the channel.
    host.write_all(&(64u32 * 1024 * 1024).to_le_bytes())
        .unwrap();
    assert_eq!(
        recv(&mut host),
        Some(WorkerResponse::Error(TypedError::new(
            ErrorCode::SizeLimitExceeded,
            64 * 1024 * 1024
        )))
    );
    assert_eq!(recv(&mut host), None);
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1), "protocol error exit");
    assert_quiet(&out);
}

#[test]
fn zone_2a_exits_cleanly_when_the_host_closes() {
    let f = fixture();
    let sock = f.dir.join("2a.sock");
    let _ = std::fs::remove_file(&sock);
    let log = f.dir.join("2a-log");
    std::fs::create_dir_all(&log).unwrap();
    let l = UnixListener::bind(&sock).unwrap();
    let child = Command::new(BIN)
        .args(["--zone", "2a", "--no-jail-for-test", "--unix-sock"])
        .arg(&sock)
        .arg("--w-kuna")
        .arg(&f.kuna)
        .arg("--w-kuna-arg")
        .arg(&log)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (mut host, _) = l.accept().unwrap();
    host.set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    for _ in 0..3 {
        write_frame(&mut host, &t2()).unwrap();
        assert_eq!(recv(&mut host), Some(decompiled()));
    }
    // w-kuna is resident: one process answered all three T2 requests.
    let spawns = std::fs::read_to_string(log.join("spawns")).unwrap();
    assert_eq!(spawns.lines().count(), 1, "one w-kuna per VM");
    drop(host);
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_quiet(&out);
    // The guest shut its resident worker down before it exited.
    assert!(log.join("clean-exit").exists());
}

#[test]
fn zone_2b_over_a_unix_socket_path_is_single_shot() {
    let f = fixture();
    let sock = f.dir.join("2b.sock");
    let _ = std::fs::remove_file(&sock);
    let l = UnixListener::bind(&sock).unwrap();
    let child = Command::new(BIN)
        .args(["--zone", "2b", "--no-jail-for-test", "--unix-sock"])
        .arg(&sock)
        .arg("--w-verify")
        .arg(&f.verify)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (mut host, _) = l.accept().unwrap();
    host.set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    write_frame(&mut host, &verify_check()).unwrap();
    assert_eq!(recv(&mut host), Some(verdict()));
    // The guest exits on its own after one check (INV-2B-1).
    assert_eq!(recv(&mut host), None);
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_quiet(&out);
}

fn status(args: &[&str]) -> Option<i32> {
    fixture();
    Command::new(BIN)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .code()
}

#[test]
fn usage() {
    assert_eq!(status(&["--help"]), Some(0));
    assert_eq!(status(&["--version"]), Some(0));
    assert_eq!(status(&["--socket-fd", "3", "--no-jail-for-test"]), Some(2));
    assert_eq!(status(&["--zone", "2a", "--socket-fd", "3"]), Some(2));
    assert_eq!(
        status(&["--zone", "2a", "--init", "--no-jail-for-test"]),
        Some(2)
    );
    // fd 0 is /dev/null, not a socket: the channel cannot be opened.
    assert_eq!(
        status(&["--zone", "2a", "--socket-fd", "0", "--no-jail-for-test"]),
        Some(3)
    );
    let missing = Path::new("/nonexistent/lyse.sock");
    assert_eq!(
        status(&[
            "--zone",
            "2a",
            "--no-jail-for-test",
            "--unix-sock",
            missing.to_str().unwrap()
        ]),
        Some(3)
    );
}

#[cfg(not(target_os = "linux"))]
#[test]
fn init_mode_needs_linux() {
    assert_eq!(
        status(&["--zone", "2a", "--init", "--jail-bin", "/bin/false"]),
        Some(2)
    );
}
