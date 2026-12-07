//! Unique-marker leak suite for the fuzzing engine (INV-RED-7).
//!
//! The canary sits in seed inputs, in the target's memory, in every crash
//! input, in malformed frames, and in the sample bytes. Only SHA-256 content
//! addresses and numbers may leave.

mod common;

use std::io::Cursor;

use common::{
    CANARY, ENTRY, assert_no_canary, canary_target, responses, scratch_dir, service, spec,
};
use lyse_engine_libafl::corpus::DiskStore;
use lyse_engine_libafl::executor::{Driver, Event, Target};
use lyse_engine_libafl::wire::{FuzzRequest, FuzzResponse, InputId};
use lyse_engine_libafl::{driver_config, serve};

fn canary_seeds() -> Vec<Vec<u8>> {
    vec![
        format!("{CANARY}!").into_bytes(),
        common::utf16le(&format!("{CANARY}!")),
        format!("prefix {CANARY} suffix").into_bytes(),
    ]
}

#[test]
fn findings_and_events_carry_no_canary() {
    let mut t = canary_target();
    let mut events = Vec::new();
    let stats = Driver::new(driver_config(&spec(vec![]))).run(
        &mut t as &mut dyn Target,
        &canary_seeds(),
        None,
        &mut |e| {
            events.push(e);
            true
        },
    );
    let findings: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            Event::Finding(f) => Some(*f),
            _ => None,
        })
        .collect();
    assert!(!findings.is_empty());
    // The crash input carried the canary; only its hash leaves.
    assert_eq!(
        findings[0].input,
        InputId::of(format!("{CANARY}!").as_bytes())
    );
    assert_no_canary("events debug", format!("{events:?} {stats:?}").as_bytes());
    for e in &events {
        let resp = match e {
            Event::Finding(f) => FuzzResponse::Finding(*f),
            Event::Progress(s) => FuzzResponse::Progress(*s),
        };
        assert_no_canary("response frame", &resp.encode_frame().unwrap());
    }
}

#[test]
fn service_stream_carries_no_canary_on_every_path() {
    let dir = scratch_dir("leak");
    let store = DiskStore::open(&dir).unwrap();
    let mut ids = Vec::new();
    for s in canary_seeds() {
        ids.push(store.put(&s).unwrap());
    }
    // A corrupt seed whose file content holds the canary under a wrong name.
    let bogus = InputId::of(b"never stored");
    std::fs::write(store.path_of(&bogus), CANARY).unwrap();
    ids.push(bogus);

    let mut input = FuzzRequest::Campaign(spec(ids.clone()))
        .encode_frame()
        .unwrap();
    // Malformed frame whose payload is the canary.
    input.extend(&(CANARY.len() as u32).to_le_bytes());
    input.extend(CANARY.as_bytes());
    // Wrong slice.
    let mut wrong = spec(ids);
    wrong.slice_sha256 = lyse_proto::id::SliceSha256::digest(CANARY.as_bytes());
    input.extend(FuzzRequest::Campaign(wrong).encode_frame().unwrap());

    let mut svc = service(Some(store));
    let mut out = Vec::new();
    serve(&mut Cursor::new(input), &mut out, &mut svc).unwrap();
    assert_no_canary("stdout frames", &out);
    let rs = responses(&out);
    assert!(
        rs.iter()
            .any(|r| matches!(r, FuzzResponse::Finding(f) if f.entry_va == ENTRY))
    );
    assert_no_canary("responses debug", format!("{rs:?}").as_bytes());
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(not(feature = "libafl-fuzz"))]
#[test]
fn binary_streams_carry_no_canary() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let dir = scratch_dir("leak-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let sample = dir.join("sample");
    std::fs::write(&sample, format!("\x7fELF {CANARY}")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_w-libafl"))
        .arg("--sample")
        .arg(&sample)
        .arg("--corpus")
        .arg(dir.join("corpus"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        let mut s = spec(vec![]);
        s.slice_sha256 =
            lyse_proto::id::SliceSha256::digest(format!("\x7fELF {CANARY}").as_bytes());
        stdin
            .write_all(&FuzzRequest::Campaign(s).encode_frame().unwrap())
            .unwrap();
        stdin
            .write_all(&(CANARY.len() as u32).to_le_bytes())
            .unwrap();
        stdin.write_all(CANARY.as_bytes()).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_no_canary("binary stdout", &out.stdout);
    assert_no_canary("binary stderr", &out.stderr);
    assert!(out.stderr.is_empty());
    assert_eq!(responses(&out.stdout).len(), 2);
}

#[cfg(feature = "libafl-fuzz")]
#[test]
fn libafl_loop_frames_carry_no_canary() {
    let mut s = spec(vec![]);
    s.loop_kind = lyse_engine_libafl::wire::LoopKind::LibAfl;
    let dir = scratch_dir("leak-libafl");
    let store = DiskStore::open(&dir).unwrap();
    let ids: Vec<_> = canary_seeds()
        .iter()
        .map(|b| store.put(b).unwrap())
        .collect();
    s.seeds = ids;
    let mut svc = service(Some(store));
    let mut out = Vec::new();
    serve(
        &mut Cursor::new(FuzzRequest::Campaign(s).encode_frame().unwrap()),
        &mut out,
        &mut svc,
    )
    .unwrap();
    assert_no_canary("libafl stdout frames", &out);
    assert!(
        responses(&out)
            .iter()
            .any(|r| matches!(r, FuzzResponse::Finding(_)))
    );
    let _ = std::fs::remove_dir_all(&dir);
}
