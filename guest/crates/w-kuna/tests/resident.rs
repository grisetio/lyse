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
    // This mock has no `serve` mode: one probe (`kuna serve <sample> --json ...`
    // exits without answering), then one one-shot run per request.
    let calls = std::fs::read_to_string(&log).unwrap();
    let runs = calls.lines().filter(|l| l.starts_with("0x")).count();
    assert_eq!(runs, vas.len(), "one kuna run per request");
    assert_eq!(
        calls.lines().filter(|l| *l == "--json").count(),
        1,
        "one serve probe"
    );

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

/// A mock `kuna` that speaks `kuna serve`: one stdin line of `0x<va>` tokens in,
/// one JSON document line out. `0x3` crashes the server; `0x9` is not a function.
const SERVE_MOCK: &str = r#"#!/bin/sh
[ "$1" = serve ] || exit 2
echo "serve $$" >> '__LOG__'
while IFS= read -r line; do
  out=""; sep=""; bad=""
  for va in $line; do
    case "$va" in
      0x3) kill -9 $$ ;;
      0x9) bad=1 ;;
    esac
    out="$out$sep{\"name\":\"f\",\"address\":\"$va\",\"code\":\"int f(void) { return 1; }\"}"
    sep=","
  done
  if [ -n "$bad" ]; then
    printf '{"error":"no function","functions":[]}\n'
  else
    printf '{"functions":[%s]}\n' "$out"
  fi
done
"#;

#[test]
fn serve_mode_answers_single_and_batch_requests_from_one_kuna_process() {
    let dir = TempDir::new("serve-mode");
    let log = dir.0.join("serves");
    let kuna = dir.0.join("kuna");
    // `kuna` gets a cleared environment, so the log path is part of the script.
    write_exe(&kuna, &SERVE_MOCK.replace("__LOG__", log.to_str().unwrap()));
    let sample = dir.0.join("sample.bin");
    let bytes = b"\x7fELF serve-mode sample".to_vec();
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
    let mut ask = |req: WorkerRequest| {
        stdin.write_all(&req.encode_frame().unwrap()).unwrap();
        stdin.flush().unwrap();
        recv(&rx, &mut pending)
    };
    let single = |va| WorkerRequest::DecompileT2 {
        slice_sha256: slice,
        entry_va: va,
    };
    let batch = |vas: &[u64]| WorkerRequest::DecompileT2Batch {
        slice_sha256: slice,
        entry_vas: vas.to_vec(),
    };
    let serves = || {
        std::fs::read_to_string(&log)
            .unwrap_or_default()
            .lines()
            .count()
    };

    for va in [1u64, 2, 4] {
        assert!(matches!(
            ask(single(va)),
            WorkerResponse::DecompileResult { entry_va, engine: RenderEngine::Kuna, .. } if entry_va == va
        ));
    }
    let WorkerResponse::DecompileBatchResult { engine, results } = ask(batch(&[5, 6, 7])) else {
        panic!("expected a batch result");
    };
    assert_eq!(engine, RenderEngine::Kuna);
    assert_eq!(
        results.iter().map(|r| r.entry_va).collect::<Vec<_>>(),
        [5, 6, 7]
    );
    assert!(
        results
            .iter()
            .all(|r| !r.tokens.is_empty() && r.diags.is_empty())
    );
    assert_eq!(
        serves(),
        1,
        "one kuna serve process for all requests so far"
    );

    // 0x9 is not a function: its batch line fails as a whole, every function is
    // then asked alone, and only 0x9 falls back.
    let WorkerResponse::DecompileBatchResult { results, .. } = ask(batch(&[8, 9, 10])) else {
        panic!("expected a batch result");
    };
    assert_eq!(
        results.iter().map(|r| r.entry_va).collect::<Vec<_>>(),
        [8, 9, 10]
    );
    assert!(!results[0].tokens.is_empty() && !results[2].tokens.is_empty());
    assert!(results[1].tokens.is_empty());
    assert_eq!(
        results[1].diags,
        [lyse_proto::token::DiagCode::DecompilerFallbackAsm]
    );
    assert_eq!(serves(), 1);

    // 0x3 crashes the server. A reused server that dies before answering is
    // replaced and the request retried once; the fresh one crashes too, so the
    // request gets a typed error, and the next request starts a third server.
    let WorkerResponse::Error(e) = ask(single(3)) else {
        panic!("expected an error");
    };
    assert_eq!(e.code, ErrorCode::WorkerFailed);
    assert_eq!(serves(), 2);
    assert!(matches!(
        ask(single(1)),
        WorkerResponse::DecompileResult { entry_va: 1, .. }
    ));
    assert_eq!(serves(), 3);
    assert!(child.try_wait().unwrap().is_none(), "w-kuna exited");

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
}
