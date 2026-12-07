//! Unique-marker leak suite for the Binary Ninja engine (INV-RED-7).
//!
//! The canary sits in every target-controlled channel Binary Ninja can
//! surface: code, data, import, and external symbols, string literals (narrow
//! and wide), type and field names, arguments, labels, comments, annotations,
//! enum members, register and instruction text, free syntax text, raw
//! function bytes, WARP signature names, and garbage bytes. No output channel
//! may contain it.

mod common;

use std::io::Cursor;

use common::{
    CANARY, ENTRY, HELPER_GUID, HostileBackend, assert_no_canary, hostile_facts, hostile_pseudocode,
};
use lyse_engine_binja::backend::{Backend, BackendError, RawPseudocode};
use lyse_engine_binja::translate::{
    PseudocodeOptions, SymbolTable, translate_facts, translate_pseudocode,
};
use lyse_engine_binja::warp::{WarpIndex, match_functions};
use lyse_engine_binja::{Service, ServiceConfig, serve};
use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::id::{SliceId, SliceSha256};
use lyse_proto::token::{Token, safe_token_name};
use lyse_proto::wire::{WireCodec, WorkerRequest, WorkerResponse};

fn slice() -> SliceSha256 {
    SliceSha256::digest(b"sample")
}

/// Text a renderer could produce from a token without host overlays.
fn shown(tokens: &[Token]) -> String {
    let mut s = String::new();
    for t in tokens {
        match t {
            Token::SafeToken(i) => s.push_str(safe_token_name(*i).unwrap()),
            Token::StrRef(h) | Token::SymRef(h) => s.push_str(&h.to_string()),
            other => s.push_str(&format!("{other:?}")),
        }
        s.push(' ');
    }
    s
}

fn hostile_warp() -> WarpIndex {
    WarpIndex::from_entries([
        (HELPER_GUID, format!("{CANARY}_signature").as_str()),
        ([0x11; 16], "memcpy"),
    ])
}

#[test]
fn pseudocode_tokens_carry_no_canary() {
    let facts = hostile_facts();
    let warp = match_functions(&facts, &hostile_warp());
    let table = SymbolTable::from_facts(&facts, &warp);
    let raw = RawPseudocode {
        entry_va: ENTRY,
        lines: hostile_pseudocode(),
    };
    let out = translate_pseudocode(&raw, &table, PseudocodeOptions::default());
    assert!(out.tokens.len() > 40, "translator dropped the body");
    for t in &out.tokens {
        t.validate().unwrap();
    }
    assert_no_canary("token debug", format!("{:?}", out.tokens).as_bytes());
    assert_no_canary("token text", shown(&out.tokens).as_bytes());
    assert_no_canary("stats", format!("{:?}", out.stats).as_bytes());

    // Hostile names still resolve to closed references.
    let narrow = Handle::from_raw_bytes(
        HandleKind::Str,
        HandleLoc::Va(common::STR_VA),
        format!("secret {CANARY}\n").as_bytes(),
    );
    let wide = Handle::from_raw_bytes(
        HandleKind::Str,
        HandleLoc::Va(common::WIDE_VA),
        &common::utf16le(&format!("wide {CANARY}")),
    );
    let import = Handle::from_raw_bytes(
        HandleKind::Sym,
        HandleLoc::Va(common::IMPORT_VA),
        format!("{CANARY}_import").as_bytes(),
    );
    assert!(out.tokens.contains(&Token::StrRef(narrow)));
    assert!(out.tokens.contains(&Token::StrRef(wide)));
    assert!(out.tokens.contains(&Token::SymRef(import)));
    // ENTRY matched the allowlisted WARP name, HELPER a hidden one.
    let memcpy = lyse_proto::token::lookup_safe_token("memcpy").unwrap();
    assert!(out.tokens.contains(&Token::SafeToken(memcpy)));
    assert!(out.tokens.contains(&Token::FnRef(common::HELPER)));
    assert_eq!(out.stats.literals_unresolved, 2);
    assert!(out.stats.comments_dropped >= 2);
}

#[test]
fn facts_and_warp_carry_no_canary() {
    let facts = hostile_facts();
    let index = hostile_warp();
    assert_no_canary("warp index", format!("{index:?}").as_bytes());
    let warp = match_functions(&facts, &index);
    assert_no_canary("warp matches", format!("{warp:?}").as_bytes());
    let (t, stats) = translate_facts(&facts, &warp);
    assert_no_canary("facts debug", format!("{t:?} {stats:?}").as_bytes());
    let frame = WorkerResponse::T0T1Result(Box::new(t))
        .encode_frame()
        .unwrap();
    assert_no_canary("T0T1 frame", &frame);
}

fn hostile_service(b: HostileBackend) -> Service {
    let mut slot = Some(b);
    Service::new(
        ServiceConfig::new(slice()),
        Box::new(move || {
            slot.take()
                .map(|b| Box::new(b) as Box<dyn Backend>)
                .ok_or(BackendError::InitFailed)
        }),
        hostile_warp(),
    )
}

#[test]
fn wire_frames_carry_no_canary_on_every_path() {
    let reqs = [
        WorkerRequest::DecompileT3 {
            slice_sha256: slice(),
            entry_va: ENTRY,
        },
        WorkerRequest::AnalyzeT0T1 {
            slice_sha256: slice(),
            slice_id: SliceId::Thin,
            slice_offset: 0,
            slice_len: 6,
        },
        WorkerRequest::DecompileT3 {
            slice_sha256: slice(),
            entry_va: 0xbad,
        },
        WorkerRequest::DecompileT2 {
            slice_sha256: slice(),
            entry_va: ENTRY,
        },
    ];
    let mut input = Vec::new();
    for r in &reqs {
        input.extend(r.encode_frame().unwrap());
    }
    // Malformed payload that embeds the canary.
    let junk = CANARY.as_bytes();
    input.extend(&(junk.len() as u32).to_le_bytes());
    input.extend(junk);

    for fail in [None, Some(BackendError::EngineFailed)] {
        let mut b = HostileBackend::new();
        b.fail_decompile = fail;
        let mut svc = hostile_service(b);
        let mut out = Vec::new();
        serve(&mut Cursor::new(input.clone()), &mut out, &mut svc).unwrap();
        assert!(!out.is_empty());
        assert_no_canary("stdout frames", &out);
    }
}

#[cfg(not(feature = "binja-sdk"))]
#[test]
fn binary_streams_carry_no_canary() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let dir = std::env::temp_dir().join(format!("lyse-binja-leak-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sample = dir.join("sample");
    std::fs::write(&sample, format!("\x7fELF {CANARY}")).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_w-binja"))
        .arg("--sample")
        .arg(&sample)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        let req = WorkerRequest::DecompileT3 {
            slice_sha256: slice(),
            entry_va: ENTRY,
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
}

/// A WARP path that does not parse must fail with fixed text only.
#[test]
fn binary_warp_errors_are_fixed_text() {
    let dir = std::env::temp_dir().join(format!("lyse-binja-warp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sample = dir.join("sample");
    std::fs::write(&sample, b"sample").unwrap();
    let sig = dir.join(format!("{CANARY}.warp"));
    std::fs::write(&sig, CANARY.as_bytes()).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_w-binja"))
        .arg("--sample")
        .arg(&sample)
        .arg("--warp")
        .arg(&sig)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_no_canary("warp error stderr", &out.stderr);
}
