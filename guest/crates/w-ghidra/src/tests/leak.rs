//! INV-RED-7 unique-marker leak test for the T3 adapter.
//!
//! A hostile mock Ghidra puts a fresh random marker in comments, variable,
//! function, import, global, type, field, and label names, string literals,
//! syntax text, numeric fields, diagnostics, JSON-RPC error messages,
//! notifications, stdout log noise, and stderr. The full `serve()` pipeline
//! runs over framed `WorkerRequest`s, and the encoded `WorkerResponse` bytes
//! must contain the marker in neither UTF-8 nor UTF-16.

use std::io::Cursor;

use lyse_proto::wire::{MAX_FRAME_LEN, WireCodec, WorkerRequest, WorkerResponse};

use super::mock::{
    self, VA_CRASH, VA_ENGINE_TIMEOUT, VA_GARBAGE, VA_HUGE, VA_REMOTE_ERR, VA_WRONG_ENTRY,
};
use crate::launch::new_nonce;
use crate::service::serve;

fn utf16(s: &str, le: bool) -> Vec<u8> {
    s.encode_utf16()
        .flat_map(|u| if le { u.to_le_bytes() } else { u.to_be_bytes() })
        .collect()
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn assert_no_marker(bytes: &[u8], marker: &str) {
    for (label, needle) in [
        ("utf-8", marker.as_bytes().to_vec()),
        ("utf-16le", utf16(marker, true)),
        ("utf-16be", utf16(marker, false)),
    ] {
        assert!(!find(bytes, &needle), "marker leaked as {label}");
    }
    // A distinctive substring must not leak either.
    let half = &marker[..marker.len() / 2];
    assert!(!find(bytes, half.as_bytes()), "marker prefix leaked");
}

fn decode_all(mut rest: &[u8]) -> Vec<WorkerResponse> {
    let mut out = Vec::new();
    while !rest.is_empty() {
        let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
        out.push(WorkerResponse::decode_frame(&rest[..4 + len], MAX_FRAME_LEN).unwrap());
        rest = &rest[4 + len..];
    }
    out
}

#[test]
fn hostile_engine_output_never_reaches_the_wire() {
    let marker = format!("LyseLeakMarker{}", new_nonce());
    let entries = [
        0x401000u64,
        VA_REMOTE_ERR,
        VA_ENGINE_TIMEOUT,
        VA_GARBAGE,
        VA_HUGE,
        VA_WRONG_ENTRY,
        0x402000,
        VA_CRASH,
        0x403000,
    ];
    let mut input = Vec::new();
    for va in entries {
        let req = WorkerRequest::DecompileT3 {
            slice_sha256: mock::slice(),
            entry_va: va,
        };
        input.extend(req.encode_frame().unwrap());
    }
    let mut out = Vec::new();
    let mut svc = mock::service("hostile", &marker, 0x400000, None);
    serve(Cursor::new(input), &mut out, &mut svc).unwrap();

    assert_no_marker(&out, &marker);

    let responses = decode_all(&out);
    assert_eq!(responses.len(), entries.len());
    let results: Vec<_> = responses
        .iter()
        .filter_map(|r| match r {
            WorkerResponse::DecompileResult { tokens, .. } => Some(tokens),
            _ => None,
        })
        .collect();
    // Non-vacuous: hostile functions still produce translated output.
    assert_eq!(results.len(), 3);
    for tokens in results {
        assert!(tokens.len() > 20);
        for t in tokens {
            assert!(t.validate().is_ok());
            // Debug formatting is what a careless log line would print.
            assert_no_marker(format!("{t:?}").as_bytes(), &marker);
        }
    }
    let errors = responses
        .iter()
        .filter(|r| matches!(r, WorkerResponse::Error(_)))
        .count();
    assert_eq!(errors, 6);
    assert_eq!(svc.spawn_count(), 2, "the crash forced exactly one respawn");
}

#[test]
fn leak_check_detects_a_planted_marker() {
    // Guard against a vacuous search.
    let marker = format!("LyseLeakMarker{}", new_nonce());
    let mut planted = b"prefix".to_vec();
    planted.extend(utf16(&marker, true));
    let r = std::panic::catch_unwind(|| assert_no_marker(&planted, &marker));
    assert!(r.is_err());
}
