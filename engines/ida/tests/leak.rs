//! Unique-marker leak suite for the IDA engine (INV-RED-7).
//!
//! The canary sits in every target-controlled channel IDA can surface:
//! function, data, and import names, string literals (narrow and wide), type
//! and field names, labels, comments, unknown helpers, preprocessor lines,
//! raw function bytes, and garbage bytes. No output channel may contain it.

mod common;

use std::io::Cursor;

use common::{CANARY, ENTRY, HostileBackend, assert_no_canary, hostile_facts, hostile_pseudocode};
use lyse_engine_ida::backend::{Backend, BackendError};
use lyse_engine_ida::translate::{
    PseudocodeOptions, SymbolTable, parse_type_names, translate_facts, translate_pseudocode,
};
use lyse_engine_ida::{Service, ServiceConfig, serve};
use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::id::{SliceId, SliceSha256};
use lyse_proto::token::{Token, safe_token_name};
use lyse_proto::wire::{WireCodec, WorkerRequest, WorkerResponse};

fn slice() -> SliceSha256 {
    SliceSha256::digest(b"sample")
}

/// Text a renderer could produce from a token without host overlays. Handles
/// render as `str@...#hash`, so this covers every byte a token can surface.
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

#[test]
fn pseudocode_tokens_carry_no_canary() {
    let table = SymbolTable::from_facts(&hostile_facts());
    let out = translate_pseudocode(
        &hostile_pseudocode(),
        ENTRY,
        &table,
        PseudocodeOptions::default(),
    );
    assert!(out.tokens.len() > 40, "translator dropped the body");
    for t in &out.tokens {
        t.validate().unwrap();
    }
    assert_no_canary("token debug", format!("{:?}", out.tokens).as_bytes());
    assert_no_canary("token text", shown(&out.tokens).as_bytes());
    assert_no_canary("stats", format!("{:?}", out.stats).as_bytes());

    // The hostile names still resolve to closed references.
    let narrow = Handle::from_raw_bytes(
        HandleKind::Str,
        HandleLoc::Va(common::STR_VA),
        format!("secret {CANARY}\n").as_bytes(),
    );
    assert!(out.tokens.contains(&Token::StrRef(narrow)));
    assert!(out.tokens.contains(&Token::FnRef(ENTRY)));
    assert!(out.tokens.contains(&Token::FnRef(common::HELPER)));
    let import = Handle::from_raw_bytes(
        HandleKind::Sym,
        HandleLoc::Va(common::IMPORT_VA),
        format!("{CANARY}_import").as_bytes(),
    );
    assert!(out.tokens.contains(&Token::SymRef(import)));
    assert!(out.stats.comments_dropped >= 3);
    // "unmatched ..." and the "%s" format string are not in the database.
    assert_eq!(out.stats.literals_unresolved, 2);
}

#[test]
fn wide_literal_resolves_to_utf16_handle() {
    let table = SymbolTable::from_facts(&hostile_facts());
    let out = translate_pseudocode(
        &format!("v1 = L\"wide {CANARY}\";\n"),
        ENTRY,
        &table,
        PseudocodeOptions::default(),
    );
    let h = Handle::from_raw_bytes(
        HandleKind::Str,
        HandleLoc::Va(common::STR_VA + 0x40),
        &common::utf16le(&format!("wide {CANARY}")),
    );
    assert!(out.tokens.contains(&Token::StrRef(h)));
}

#[test]
fn facts_carry_no_canary() {
    let (facts, stats) = translate_facts(&hostile_facts());
    assert_no_canary("facts debug", format!("{facts:?} {stats:?}").as_bytes());
    let frame = WorkerResponse::T0T1Result(Box::new(facts))
        .encode_frame()
        .unwrap();
    assert_no_canary("T0T1 frame", &frame);
}

#[test]
fn type_name_parser_output_stays_internal() {
    // Type names are hostile; they only ever feed hashed IDs.
    let names = parse_type_names(&format!("struct {CANARY}_s {{ int x; }};\n"));
    assert_eq!(names, vec![format!("{CANARY}_s")]);
    let id = lyse_engine_ida::translate::type_id_for(&names[0]);
    assert_no_canary("type id", format!("{id}").as_bytes());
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

    for fail in [
        None,
        Some(BackendError::EngineFailed),
        Some(BackendError::DecompilerUnavailable),
    ] {
        let mut b = HostileBackend::new();
        b.fail_decompile = fail;
        let mut svc = hostile_service(b);
        let mut out = Vec::new();
        serve(&mut Cursor::new(input.clone()), &mut out, &mut svc).unwrap();
        assert!(!out.is_empty());
        assert_no_canary("stdout frames", &out);
    }
}

#[cfg(not(feature = "ida-sdk"))]
#[test]
fn binary_streams_carry_no_canary() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let dir = std::env::temp_dir().join(format!("lyse-ida-leak-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sample = dir.join("sample");
    std::fs::write(&sample, format!("\x7fELF {CANARY}")).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_w-ida"))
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
