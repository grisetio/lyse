//! The `w-kuna` binary as `lyse-guest` runs it in Zone 2A: one resident
//! process per VM, many `DecompileT2` frames over the same stdin and stdout.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use lyse_proto::id::SliceSha256;
use lyse_proto::manifest::RenderEngine;
use lyse_proto::wire::{ErrorCode, MAX_FRAME_LEN, WireCodec, WorkerRequest, WorkerResponse};

const BIN: &str = env!("CARGO_BIN_EXE_w-kuna");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("w-kuna-it-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_exe(path: &Path, body: &str) {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(path)
        .unwrap();
    f.write_all(body.as_bytes()).unwrap();
    f.sync_all().unwrap();
    drop(f);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Read one response frame from the worker's stdout within 10 s.
fn recv(rx: &mpsc::Receiver<Vec<u8>>, pending: &mut Vec<u8>) -> WorkerResponse {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if pending.len() >= 4 {
            let n = u32::from_le_bytes(pending[..4].try_into().unwrap()) as usize;
            if pending.len() >= 4 + n {
                let frame: Vec<u8> = pending.drain(..4 + n).collect();
                return WorkerResponse::decode_frame(&frame, MAX_FRAME_LEN).unwrap();
            }
        }
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(chunk) => pending.extend(chunk),
            Err(_) => panic!("w-kuna did not answer while its stdin stayed open"),
        }
    }
}

#[test]
fn one_process_serves_many_requests_and_exits_when_stdin_closes() {
    let dir = TempDir::new("serve");
    let log = dir.0.join("calls");
    // A mock kuna: logs each call, fails for 0x2, is killed for 0x3.
    let kuna = dir.0.join("kuna");
    write_exe(
        &kuna,
        &format!(
            r#"#!/bin/sh
echo "$3" >> '{}'
case "$3" in
  0x2) exit 3 ;;
  0x3) kill -9 $$ ;;
esac
printf '{{"functions":[{{"name":"f","address":"%s","code":"int f(void) {{ return 1; }}"}}]}}' "$3"
"#,
            log.display()
        ),
    );
    let sample = dir.0.join("sample.bin");
    let bytes = b"\x7fELF resident sample".to_vec();
    std::fs::write(&sample, &bytes).unwrap();
    let slice = SliceSha256::digest(&bytes);

    let mut child = Command::new(BIN)
        .arg("--kuna-bin")
        .arg(&kuna)
        .args(["--pool-size", "2", "--timeout-ms", "5000", "--sample"])
        .arg(&sample)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match stdout.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        return;
                    }
                }
            }
        }
    });

    let mut pending = Vec::new();
    let vas = [1u64, 2, 3, 4, 1, 5];
    for va in vas {
        let frame = WorkerRequest::DecompileT2 {
            slice_sha256: slice,
            entry_va: va,
        }
        .encode_frame()
        .unwrap();
        stdin.write_all(&frame).unwrap();
        stdin.flush().unwrap();
        let resp = recv(&rx, &mut pending);
        match (va, resp) {
            (2 | 3, WorkerResponse::Error(e)) => assert_eq!(e.code, ErrorCode::WorkerFailed),
            (
                _,
                WorkerResponse::DecompileResult {
                    entry_va, engine, ..
                },
            ) => {
                assert_eq!(entry_va, va);
                assert_eq!(engine, RenderEngine::Kuna);
            }
            (_, other) => panic!("0x{va:x}: unexpected {other:?}"),
        }
        // Still the same process after every request, including failed ones.
        assert!(child.try_wait().unwrap().is_none(), "w-kuna exited");
    }
    let calls = std::fs::read_to_string(&log).unwrap();
    assert_eq!(calls.lines().count(), vas.len(), "one kuna run per request");

    // Closing stdin ends the serve loop: exit status 0, no stray output.
    drop(stdin);
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(Instant::now() < deadline, "w-kuna ignored end of input");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "{status:?}");
    reader.join().unwrap();
    while let Ok(chunk) = rx.try_recv() {
        pending.extend(chunk);
    }
    assert!(pending.is_empty(), "no bytes after the last response");
}
