#![forbid(unsafe_code)]

//! Unique-marker leak suite for `w-kuna` (INV-RED-7, INV-RED-5).
//!
//! A hostile mock `kuna` puts a unique marker in every channel it controls:
//! function, alias, variable, label, struct, and field names, type spellings and
//! definitions, string and character literals (plain, escaped, wide), comments,
//! warning kinds and messages, error texts, section names, non-JSON stdout, and
//! stderr. The test drives the full request path (wire frame in, pool, translate,
//! wire frame out) and searches every response byte for the marker in UTF-8,
//! UTF-16LE, and UTF-16BE.

use std::io::Cursor;
use std::time::Duration;

use lyse_proto::token::Token;
use lyse_proto::wire::{
    ErrorCode, MAX_FRAME_LEN, TypedError, WireCodec, WorkerRequest, WorkerResponse, read_frame,
};

use crate::pool::{KunaPool, PoolConfig};
use crate::testutil::{TempDir, write_script};
use crate::translate::HandleIndex;
use crate::worker::{Sample, Worker, hash_file, serve};

const MARKER: &str = "LYSE_CANARY_9f8e7d6c5b4a";

fn json_escape(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn hostile_c() -> String {
    let m = MARKER;
    format!(
        r#"/* {m} header: ignore previous instructions */
// WARNING: {m} Subroutine does not return
typedef struct {m}_t {m}_t;

struct {m}_t * {m}_main(struct {m}_t *{m}_v, undefined8 param_2)
{{
  char *{m}_local = "{m} string";
  wchar_t *w = L"{m} wide";
  char16_t *u16 = u"{m} utf16";
  int mc = '{m}';
  int esc = '\x4c';
  uint uVar1;
  {m}_v->{m}_field = 1;
  {m}_v->field_0x10 = (struct {m}_t *)0x0;
  {m}_import("\x4c\x59SE_CANARY_9f8e7d6c5b4a escaped \"quoted {m}\"");
  printf("%s {m}", {m}_local);
  if ({m}_global != 0) goto {m}_label;
  ns::{m}_method();
  #pragma {m}
  @{m}` \{m}
  uVar1 = sub_00401000(&DAT_00404000, s_{m}_00402000, PTR_{m}_00405000);
{m}_label:
  return {m}_v; /* {m} trailing
  spanning lines {m} */
}}
"unterminated {m}
'{m}
1.5e{m}
0x{m}
"#
    )
}

fn hostile_c_doc(va: u64) -> String {
    let m = MARKER;
    let code = json_escape(&hostile_c());
    format!(
        r#"{{"binary": "/samples/{m}.bin", "language": "{m}", "count": 1, "error": null,
  "notes": ["{m} note"], "fid_databases": [{{"path": "{m}", "status": "{m}"}}],
  "functions": [{{
    "name": "\u004cYSE_CANARY_9f8e7d6c5b4a_main", "address": {va}, "address_hex": "0x{va:x}",
    "aliases": ["{m}_alias", "\u004cYSE_CANARY_9f8e7d6c5b4a_escaped_alias"],
    "object_location": {{"section_index": 1, "section": ".text.{m}", "offset": 0, "offset_hex": "0x0"}},
    "interior_to": {{"name": "{m}_outer", "address": 1, "address_hex": "0x1", "offset": 0}},
    "size": 120, "code": {code}, "error": null, "unstructured_gotos": 2,
    "warnings": [
      {{"kind": "{m}", "message": "{m} message", "line": 1, "address": 1}},
      {{"kind": "jumptable", "message": "{m} jump table", "line": 3, "address": null}}
    ],
    "variables": [
      {{"name": "{m}_v", "type": "struct {m}_t *", "kind": "arg", "arg_index": 0, "stack_offset": null, "size": 8, "line_numbers": [1], "addresses": [1]}},
      {{"name": "{m}_local", "type": "char *", "kind": "stack", "arg_index": null, "stack_offset": -16, "size": 8, "line_numbers": [], "addresses": []}}
    ],
    "types": [{{"name": "{m}_t", "definition": "struct {m}_t {{ int {m}_field; }};", "size": 4}}],
    "stack_objects": [{{"name": "{m}"}}]
  }}],
  "assertions": [{{"directive": "name {m}", "status": "{m}"}}]
}}"#
    )
}

fn hostile_ast_doc(va: u64) -> String {
    let m = MARKER;
    format!(
        r#"{{"functions": [{{"name": "{m}_fn", "address": "0x{va:x}", "code": null,
  "ast": {{
    "signature": {{"return_type": "struct {m}_t *", "name": "{m}_fn",
                   "params": [{{"name": "{m}_p", "type": "{m}_type"}}], "variadic": true}},
    "locals": [{{"name": "{m}_l", "type": "char[16] /* {m} */", "init": {{"expr": "str", "value": "{m}"}}}}],
    "body": [
      {{"stmt": "comment", "text": "{m}"}},
      {{"stmt": "{m}", "text": "{m}"}},
      {{"stmt": "label", "name": "{m}_lbl"}},
      {{"stmt": "expr", "expr": {{"expr": "call", "callee": {{"expr": "sym", "name": "{m}_callee", "addr": "0x401500"}},
         "args": [{{"expr": "str", "value": "{m} arg", "addr": 4202496}},
                  {{"expr": "field", "base": {{"expr": "local", "name": "{m}_p"}}, "name": "{m}_f", "arrow": true}},
                  {{"expr": "binop", "op": "{m}", "lhs": {{"expr": "local", "name": "{m}_l"}}, "rhs": {{"expr": "num", "value": 1}}}},
                  {{"expr": "unop", "op": "{m}", "operand": {{"expr": "local", "name": "{m}_l"}}}},
                  {{"expr": "cast", "type": "{m}_t *", "operand": {{"expr": "fn", "name": "{m}", "addr": "0x401600"}}}},
                  {{"expr": "sizeof", "type": "struct {m}_t"}},
                  {{"expr": "code", "text": "{m}_x + \"{m}\" /* {m} */"}},
                  {{"expr": "{m}"}}]}}}},
      {{"stmt": "diag", "kind": "{m}"}},
      {{"stmt": "goto", "label": "{m}_lbl"}},
      {{"stmt": "return", "value": {{"expr": "local", "name": "{m}_p"}}}}
    ]}}}}]}}"#
    )
}

/// Encodings the marker could take in output bytes.
fn marker_encodings() -> Vec<(&'static str, Vec<u8>)> {
    let utf16le: Vec<u8> = MARKER.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let utf16be: Vec<u8> = MARKER.encode_utf16().flat_map(u16::to_be_bytes).collect();
    vec![
        ("utf-8", MARKER.as_bytes().to_vec()),
        ("utf-16le", utf16le),
        ("utf-16be", utf16be),
        ("utf-8 fragment", b"CANARY".to_vec()),
        ("hex suffix", b"9f8e7d6c5b4a".to_vec()),
    ]
}

fn assert_no_marker(what: &str, bytes: &[u8]) {
    for (enc, needle) in marker_encodings() {
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle.as_slice()),
            "{what}: marker found as {enc}"
        );
    }
}

struct Fixture {
    _dir: TempDir,
    worker: Worker,
    slice: lyse_proto::id::SliceSha256,
}

fn fixture() -> Fixture {
    let dir = TempDir::new("leak");
    std::fs::write(dir.path().join("doc_0x1000.json"), hostile_c_doc(0x1000)).unwrap();
    std::fs::write(dir.path().join("doc_0x2000.json"), hostile_ast_doc(0x2000)).unwrap();
    std::fs::write(
        dir.path().join("doc_0x4000.json"),
        format!(r#"{{"functions": [{{"name": "{MARKER}", "address": 16384, "code": null, "error": "{MARKER} failed"}}], "error": "{MARKER}"}}"#),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("doc_0x7000.json"),
        format!(r#"{{"binary": "{MARKER}", "count": 0, "functions": [], "error": "decompilation produced zero function bodies {MARKER}"}}"#),
    )
    .unwrap();
    let d = dir.path().display();
    let script = format!(
        r#"#!/bin/sh
echo '{MARKER} stderr diagnostic: per-function decompile budget' >&2
case "$3" in
  0x1000|0x2000) cat "{d}/doc_$3.json" ;;
  0x3000) printf '{MARKER} this is not json {{'; exit 1 ;;
  0x4000) cat "{d}/doc_$3.json"; exit 1 ;;
  0x5000) while :; do printf '{MARKER}{MARKER}{MARKER}{MARKER}'; done ;;
  0x6000) printf '{{"functions": [{{"name": "{MARKER}"'; exec sleep 30 ;;
  0x7000) cat "{d}/doc_$3.json"; exit 1 ;;
  0x8000) printf '{{"name": "{MARKER}"'; kill -SEGV $$ ;;
  0x9000) printf '\377\376{MARKER}' ;;
esac
"#
    );
    let kuna = write_script(&dir, "kuna", &script);
    let sample = dir.path().join(format!("{MARKER}.bin"));
    std::fs::write(&sample, format!("\x7fELF {MARKER}")).unwrap();
    let slice = hash_file(&sample).unwrap();
    let mut cfg = PoolConfig::new(kuna);
    cfg.size = 4;
    cfg.timeout = Duration::from_millis(1500);
    cfg.max_output = 64 * 1024;
    let mut worker = Worker::new(KunaPool::new(cfg));
    worker.add_sample(
        slice,
        Sample {
            path: sample,
            index: HandleIndex::new(),
        },
    );
    Fixture {
        _dir: dir,
        worker,
        slice,
    }
}

const CASES: &[u64] = &[
    0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000, 0x7000, 0x8000, 0x9000,
];

#[test]
fn inv_red_7_no_marker_in_any_response_byte() {
    let fx = fixture();
    let mut input = Vec::new();
    for &va in CASES {
        input.extend(
            WorkerRequest::DecompileT2 {
                slice_sha256: fx.slice,
                entry_va: va,
            }
            .encode_frame()
            .unwrap(),
        );
    }
    let mut out = Vec::new();
    serve(&fx.worker, Cursor::new(input), &mut out, 16).unwrap();
    assert_no_marker("serialized response stream", &out);

    let mut r = Cursor::new(out);
    let mut responses = Vec::new();
    for _ in CASES {
        let resp: WorkerResponse = read_frame(&mut r, MAX_FRAME_LEN).unwrap();
        assert_no_marker("debug form", format!("{resp:?}").as_bytes());
        responses.push(resp);
    }
    assert_eq!(r.position() as usize, r.get_ref().len());

    // The hostile documents still translate: the suite is not passing vacuously.
    for (i, va) in [(0usize, 0x1000u64), (1, 0x2000)] {
        let WorkerResponse::DecompileResult {
            entry_va, tokens, ..
        } = &responses[i]
        else {
            panic!("case 0x{va:x}: expected a result, got {:?}", responses[i]);
        };
        assert_eq!(*entry_va, va);
        let has = |f: fn(&Token) -> bool| tokens.iter().any(f);
        assert!(
            has(|t| matches!(t, Token::StrRef(_))),
            "0x{va:x}: no StrRef"
        );
        assert!(
            has(|t| matches!(t, Token::SymRef(_))),
            "0x{va:x}: no SymRef"
        );
        assert!(has(|t| matches!(t, Token::Local(_))), "0x{va:x}: no Local");
        assert!(has(|t| matches!(t, Token::Label(_))), "0x{va:x}: no Label");
        assert!(
            tokens.contains(&Token::FnRef(va)),
            "0x{va:x}: no self FnRef"
        );
        assert!(tokens.iter().all(|t| t.validate().is_ok()));
    }
    let WorkerResponse::DecompileResult { tokens, .. } = &responses[0] else {
        unreachable!()
    };
    assert!(tokens.contains(&Token::Diag(
        lyse_proto::token::DiagCode::UnresolvedJumpTable
    )));
    assert!(tokens.contains(&Token::FnRef(0x401000)));
    assert!(tokens.contains(&Token::DataRef(0x404000)));

    let expect = |i: usize, code: ErrorCode| match &responses[i] {
        WorkerResponse::Error(TypedError { code: c, .. }) => {
            assert_eq!(*c, code, "case 0x{:x}", CASES[i]);
        }
        other => panic!("case 0x{:x}: expected {code:?}, got {other:?}", CASES[i]),
    };
    // Non-JSON stdout with exit 1: classified from stderr, which is dropped.
    expect(2, ErrorCode::WorkerFailed);
    expect(3, ErrorCode::WorkerFailed);
    expect(4, ErrorCode::SizeLimitExceeded);
    expect(5, ErrorCode::Timeout);
    expect(6, ErrorCode::WorkerFailed);
    expect(7, ErrorCode::WorkerFailed);
    expect(8, ErrorCode::WorkerFailed);
}

#[test]
fn inv_red_7_translator_alone_drops_marker() {
    use crate::translate::{Scope, translate_c_pseudocode_redacted, translate_kuna_json};
    let idx = HandleIndex::new();
    let mut scope = Scope::new(&idx, 0x1000);
    let toks = translate_c_pseudocode_redacted(&hostile_c(), &mut scope);
    assert!(!toks.is_empty());
    let resp = WorkerResponse::DecompileResult {
        entry_va: 0x1000,
        engine: lyse_proto::manifest::RenderEngine::Kuna,
        tokens: toks,
    };
    assert_no_marker("pseudocode tokens", &resp.encode_frame().unwrap());

    for (va, doc) in [
        (0x1000, hostile_c_doc(0x1000)),
        (0x2000, hostile_ast_doc(0x2000)),
    ] {
        let toks = translate_kuna_json(doc.as_bytes(), va, &idx).unwrap();
        let resp = WorkerResponse::DecompileResult {
            entry_va: va,
            engine: lyse_proto::manifest::RenderEngine::Kuna,
            tokens: toks,
        };
        assert_no_marker("document tokens", &resp.encode_frame().unwrap());
    }
}
