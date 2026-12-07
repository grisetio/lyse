//! Shared fixtures: an in-process target that holds the canary in its
//! "memory", canary-laden seeds, and leak scanning helpers (INV-RED-7).

#![allow(dead_code)]

use lyse_engine_libafl::corpus::DiskStore;
use lyse_engine_libafl::executor::{Coverage, FnTarget, Outcome, Target};
use lyse_engine_libafl::wire::{CampaignSpec, CrashKind, FuzzResponse, InputId, LoopKind};
use lyse_engine_libafl::{EngineError, Service};
use lyse_proto::id::SliceSha256;

/// A unique marker planted in every target-controlled channel.
pub const CANARY: &str = "LYSECANARY7f3a9c";

pub fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Panics if the canary appears in `bytes` as UTF-8 or UTF-16LE.
pub fn assert_no_canary(channel: &str, bytes: &[u8]) {
    for n in [CANARY.as_bytes().to_vec(), utf16le(CANARY)] {
        assert!(
            !bytes.windows(n.len()).any(|w| w == n.as_slice()),
            "canary leaked into {channel}"
        );
    }
    assert!(
        !bytes.windows(10).any(|w| w == b"LYSECANARY"),
        "canary fragment leaked into {channel}"
    );
}

pub const ENTRY: u64 = 0x401000;

pub fn slice() -> SliceSha256 {
    SliceSha256::digest(b"sample")
}

pub fn spec(seeds: Vec<InputId>) -> CampaignSpec {
    CampaignSpec {
        slice_sha256: slice(),
        entry_va: ENTRY,
        seed: [3; 32],
        loop_kind: LoopKind::Driver,
        max_execs: 5_000,
        max_secs: 0,
        max_input_len: 64,
        max_insns_per_exec: 10_000,
        max_findings: 8,
        progress_every: 1_000,
        seeds,
    }
}

/// A target whose memory holds the canary. It crashes (write fault at a
/// fixed pc) when the input contains `!`, after "copying" the canary next to
/// the input, so crash inputs and the target state both carry it.
pub fn canary_target() -> impl Target {
    let memory = format!("secret {CANARY} in .rodata").into_bytes();
    FnTarget(move |input: &[u8], cov: &mut Coverage<'_>| {
        cov.block(ENTRY);
        let mut scratch = memory.clone();
        scratch.extend_from_slice(input);
        if input.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()) {
            cov.block(ENTRY + 0x10);
        }
        if input.contains(&b'!') {
            cov.block(ENTRY + 0x20);
            return Outcome::Crash {
                kind: CrashKind::SegvWrite,
                pc: ENTRY + 0x24,
                fault_addr: Some(scratch.len() as u64),
            };
        }
        Outcome::Ok
    })
}

pub fn scratch_dir(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("lyse-libafl-{tag}-{}", std::process::id()))
}

pub fn service(store: Option<DiskStore>) -> Service {
    Service::new(
        slice(),
        Box::new(|_spec| Ok(Box::new(canary_target()) as Box<dyn Target>)),
        store,
    )
}

pub fn failing_service(e: EngineError) -> Service {
    Service::new(slice(), Box::new(move |_spec| Err(e)), None)
}

/// Split a byte stream into decoded response frames.
pub fn responses(mut bytes: &[u8]) -> Vec<FuzzResponse> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        let (frame, rest) = bytes.split_at(4 + len);
        out.push(FuzzResponse::decode_frame(frame).unwrap());
        bytes = rest;
    }
    out
}
