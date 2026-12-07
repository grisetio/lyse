//! Unique-marker leak suite for the eBPF collector (INV-RED-7).
//!
//! The canary sits in every channel the traced process controls: captured
//! payloads (paths, buffers, UTF-16 data), the task name, the sample path,
//! malformed and unknown records, and malformed frames. No output channel
//! may contain it.

mod common;

use std::io::Cursor;

use common::{CANARY, ScriptedBackend, assert_no_canary, hostile_records, plan, slice};
use lyse_engine_ebpf::events::decode;
use lyse_engine_ebpf::wire::{TraceRequest, TraceResponse};
use lyse_engine_ebpf::{BackendError, Service, ServiceConfig, TraceBackend, serve};

#[test]
fn decoded_events_carry_no_canary() {
    let p = plan();
    let mut decoded = 0;
    for rec in hostile_records() {
        match decode(&rec, &p) {
            Ok(d) => {
                decoded += 1;
                assert_no_canary("event debug", format!("{:?}", d.event).as_bytes());
                let frame = TraceResponse::Event(Box::new(d.event))
                    .encode_frame()
                    .unwrap();
                assert_no_canary("event frame", &frame);
            }
            Err(e) => assert_no_canary("decode error", format!("{e:?}").as_bytes()),
        }
    }
    assert_eq!(decoded, 5);
}

fn hostile_service(b: ScriptedBackend) -> Service {
    let mut slot = Some(b);
    Service::new(
        ServiceConfig::new(slice()),
        Box::new(move || {
            slot.take()
                .map(|b| Box::new(b) as Box<dyn TraceBackend>)
                .ok_or(BackendError::LoadFailed)
        }),
    )
}

#[test]
fn wire_frames_carry_no_canary_on_every_path() {
    let mut input = TraceRequest::Start {
        slice_sha256: slice(),
        plan: plan(),
    }
    .encode_frame()
    .unwrap();
    // Malformed frame whose payload is the canary.
    let junk = CANARY.as_bytes();
    input.extend(&(junk.len() as u32).to_le_bytes());
    input.extend(junk);

    let cases: [(Option<BackendError>, Option<BackendError>); 3] = [
        (None, None),
        (Some(BackendError::AttachFailed), None),
        (None, Some(BackendError::RingFailed)),
    ];
    for (start, poll) in cases {
        let mut b = ScriptedBackend::new(hostile_records());
        b.start_error = start;
        b.poll_error = poll;
        let mut svc = hostile_service(b);
        let mut out = Vec::new();
        serve(&mut Cursor::new(input.clone()), &mut out, &mut svc).unwrap();
        assert!(!out.is_empty());
        assert_no_canary("stdout frames", &out);
    }
}

#[cfg(not(all(feature = "aya-ebpf", target_os = "linux")))]
#[test]
fn binary_streams_carry_no_canary() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    // The canary sits in the sample path and contents too.
    let dir = std::env::temp_dir().join(format!("lyse-ebpf-leak-{}-{CANARY}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sample = dir.join(format!("{CANARY}.bin"));
    std::fs::write(&sample, format!("\x7fELF {CANARY}")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_w-ebpf"))
        .arg("--sample")
        .arg(&sample)
        .arg("--object")
        .arg(dir.join(format!("{CANARY}.o")))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        let req = TraceRequest::Start {
            slice_sha256: slice(),
            plan: plan(),
        };
        stdin.write_all(&req.encode_frame().unwrap()).unwrap();
        let junk = CANARY.as_bytes();
        stdin.write_all(&(junk.len() as u32).to_le_bytes()).unwrap();
        stdin.write_all(junk).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_no_canary("binary stdout", &out.stdout);
    assert_no_canary("binary stderr", &out.stderr);
    assert!(out.stderr.is_empty());
    assert!(!out.stdout.is_empty());
}

#[test]
fn unreadable_sample_error_is_fixed_text() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_w-ebpf"))
        .arg("--sample")
        .arg(format!("/nonexistent/{CANARY}"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_no_canary("missing-sample stderr", &out.stderr);
    assert_no_canary("missing-sample stdout", &out.stdout);
}
