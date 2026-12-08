//! The process-wide reaper, as PID 1 and a Linux subreaper use it. This test
//! binary holds one test, because the reaper owns `waitpid(-1)` for the
//! whole process.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use lyse_guest::config::{Config, Launch, WorkerCmd, WorkerKind, Zone};
use lyse_guest::reap::{self, Exit};
use lyse_guest::supervisor::Supervisor;
use lyse_proto::id::SliceSha256;
use lyse_proto::manifest::RenderEngine;
use lyse_proto::wire::{ErrorCode, TypedError, WireCodec, WorkerRequest, WorkerResponse};

fn gone(pid: i32) -> bool {
    // SAFETY: signal 0 only checks for existence. A zombie still exists, so
    // this is true only once the process has been reaped.
    unsafe { libc::kill(pid, 0) != 0 }
}

fn wait_gone(pid: i32) {
    let t = Instant::now();
    while !gone(pid) {
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "pid {pid} not reaped"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn sh(script: &str, args: &[&str]) -> WorkerCmd {
    let mut a: Vec<OsString> = vec!["-c".into(), script.into(), "sh".into()];
    a.extend(args.iter().map(OsString::from));
    WorkerCmd {
        program: PathBuf::from("/bin/sh"),
        args: a,
        env: vec![(
            "PATH".into(),
            std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()),
        )],
    }
}

#[test]
#[allow(
    clippy::zombie_processes,
    reason = "the global reaper collects every child"
)]
fn global_reaper_reaps_everything_and_reports_workers() {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: prctl with integer arguments.
        let r = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
        assert_eq!(r, 0);
    }
    reap::start_global_reaper();
    assert!(reap::global_reaper_active());

    // A registered child: its status goes to the waiter, not the void.
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "exit 5"]);
    let child = reap::spawn(&mut cmd).unwrap();
    assert_eq!(
        reap::wait_until(child.id() as i32, Instant::now() + Duration::from_secs(10)),
        Some(Exit::Code(5))
    );

    // An unregistered child never becomes a lingering zombie.
    let stray = Command::new("/bin/sh")
        .args(["-c", "exit 0"])
        .spawn()
        .unwrap();
    wait_gone(stray.id() as i32);
    drop(stray);

    // An orphaned grandchild is adopted by the subreaper and reaped.
    #[cfg(target_os = "linux")]
    {
        let out = Command::new("/bin/sh")
            .args(["-c", "sleep 0.2 >/dev/null 2>&1 & echo $!"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut s = String::new();
        std::io::Read::read_to_string(&mut out.stdout.unwrap(), &mut s).unwrap();
        wait_gone(s.trim().parse().unwrap());
    }

    // One-shot workers through the supervisor: success, failure, and timeout.
    let tmp = std::env::temp_dir().join(format!("lg-reap-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let resp = WorkerResponse::DecompileResult {
        entry_va: 0x1000,
        engine: RenderEngine::Ghidra,
        tokens: vec![],
    };
    let resp_path = tmp.join("resp.bin");
    std::fs::write(&resp_path, resp.encode_frame().unwrap()).unwrap();
    let req = WorkerRequest::DecompileT3 {
        slice_sha256: SliceSha256::digest(b"s"),
        entry_va: 0x1000,
    };
    let run = |script: &str, timeout: Duration| {
        let mut cfg = Config::new(Zone::Analysis, Launch::DirectForTest);
        cfg.scratch = tmp.clone();
        cfg.timeout = timeout;
        cfg.set_worker(
            WorkerKind::Ghidra,
            sh(script, &[resp_path.to_str().unwrap()]),
        );
        Supervisor::new(cfg).handle(&req)
    };
    for _ in 0..20 {
        assert_eq!(
            run(r#"cat >/dev/null; cat "$1""#, Duration::from_secs(10)),
            resp
        );
    }
    let WorkerResponse::Error(e) = run("cat >/dev/null; exit 4", Duration::from_secs(10)) else {
        panic!("expected an error")
    };
    assert_eq!(e.code, ErrorCode::WorkerFailed);
    assert_eq!(e.detail, (2 << 32) | 4);
    assert_eq!(
        run("sleep 30", Duration::from_millis(200)),
        WorkerResponse::Error(TypedError::new(ErrorCode::Timeout, 200))
    );
    let _ = std::fs::remove_dir_all(&tmp);
}
