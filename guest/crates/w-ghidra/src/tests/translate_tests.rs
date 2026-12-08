//! Ghidra token JSON to closed Token IR.

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::token::{
    DiagCode, Keyword, Layout, Operator, Punct, Radix, Token, lookup_safe_token,
};
use lyse_proto::wire::MAX_TOKENS_PER_STREAM;

use crate::json::{self, Value};
use crate::translate::{AddrMap, TranslateError, translate_result, translate_tokens, type_id_for};

const NL: Token = Token::Layout(Layout::Newline);
const SP: Token = Token::Layout(Layout::Space);
const IN: Token = Token::Layout(Layout::Indent);
const DE: Token = Token::Layout(Layout::Dedent);

fn tr(src: &str) -> Vec<Token> {
    tr_map(src, AddrMap::default())
}

fn tr_map(src: &str, map: AddrMap) -> Vec<Token> {
    let v = json::parse(src.as_bytes()).expect("test json");
    translate_tokens(v.as_array().expect("array"), map, false).0
}

fn safe(name: &str) -> Token {
    Token::SafeToken(lookup_safe_token(name).expect("allowlisted"))
}

#[test]
fn keywords_operators_and_punctuation() {
    let t = tr(r#"[
        {"k":"syn","t":"if"},{"k":"sp"},{"k":"syn","t":"("},{"k":"syn","t":"!"},
        {"k":"syn","t":"x"},{"k":"syn","t":")"},{"k":"syn","t":"while"},
        {"k":"syn","t":"return"},{"k":"syn","t":"goto"},{"k":"syn","t":"sizeof"},
        {"k":"syn","t":"->"},{"k":"syn","t":"<<="},{"k":"syn","t":"..."},
        {"k":"syn","t":"&&"},{"k":"syn","t":"}"},{"k":"syn","t":";"}
    ]"#);
    assert_eq!(
        t,
        vec![
            Token::Keyword(Keyword::If),
            SP,
            Token::Punct(Punct::LParen),
            Token::Operator(Operator::LogNot),
            Token::Diag(DiagCode::UnknownIntrinsic),
            Token::Punct(Punct::RParen),
            Token::Keyword(Keyword::While),
            Token::Keyword(Keyword::Return),
            Token::Keyword(Keyword::Goto),
            Token::Keyword(Keyword::Sizeof),
            Token::Operator(Operator::Arrow),
            Token::Operator(Operator::ShlAssign),
            Token::Punct(Punct::Ellipsis),
            Token::Operator(Operator::LogAnd),
            Token::Punct(Punct::RBrace),
            Token::Punct(Punct::Semi),
        ]
    );
}

#[test]
fn syntax_text_is_retokenized_with_unary_hint() {
    let t = tr(r#"[
        {"k":"syn","t":" != "},{"k":"syn","t":"*","u":true},{"k":"syn","t":"*"},
        {"k":"syn","t":"&","u":true},{"k":"syn","t":"&"},{"k":"syn","t":"[32]"},
        {"k":"syn","t":"0x1fU"},{"k":"syn","t":"CONCAT44"},
        {"k":"syn","t":"UNKNOWN_INTRIN_99"},{"k":"syn","t":"1.5"}
    ]"#);
    assert_eq!(
        t,
        vec![
            SP,
            Token::Operator(Operator::Ne),
            SP,
            Token::Operator(Operator::Deref),
            Token::Operator(Operator::Mul),
            Token::Operator(Operator::AddrOf),
            Token::Operator(Operator::BitAnd),
            Token::Punct(Punct::LBracket),
            Token::Number {
                value: 32,
                width: 64,
                radix: Radix::Dec
            },
            Token::Punct(Punct::RBracket),
            Token::Number {
                value: 0x1f,
                width: 64,
                radix: Radix::Hex
            },
            safe("CONCAT44"),
            Token::Diag(DiagCode::UnknownIntrinsic),
            Token::Diag(DiagCode::FloatingPointOmitted),
        ]
    );
}

#[test]
fn numbers() {
    let t = tr(r#"[
        {"k":"num","v":"0xffffffffffffffff","w":64,"r":"hex"},
        {"k":"num","v":10,"w":32,"r":"dec"},
        {"k":"num","v":1,"w":8,"neg":true},
        {"k":"num","v":"0x3ff0000000000000","w":64,"fp":true},
        {"k":"num","v":5,"w":0},
        {"k":"num","v":5,"w":999,"r":"oct"},
        {"k":"num"}
    ]"#);
    assert_eq!(
        t,
        vec![
            Token::Number {
                value: u64::MAX,
                width: 64,
                radix: Radix::Hex
            },
            Token::Number {
                value: 10,
                width: 32,
                radix: Radix::Dec
            },
            Token::Operator(Operator::Sub),
            Token::Number {
                value: 1,
                width: 8,
                radix: Radix::Hex
            },
            Token::Diag(DiagCode::FloatingPointOmitted),
            Token::Number {
                value: 5,
                width: 1,
                radix: Radix::Hex
            },
            Token::Number {
                value: 5,
                width: 64,
                radix: Radix::Oct
            },
        ]
    );
}

#[test]
fn types_builtin_allowlisted_and_opaque() {
    let t = tr(r#"[
        {"k":"type","n":"int","bi":true,"sz":4},
        {"k":"type","n":"undefined8","bi":true,"sz":8},
        {"k":"type","n":"ulong","bi":true,"sz":4},
        {"k":"type","n":"uint8_t","bi":true,"sz":1},
        {"k":"type","n":"int","bi":false,"tp":"/target/int"},
        {"k":"type","n":"my_struct","tp":"/DWARF/a.h/my_struct"},
        {"k":"type","n":"malloc","tp":"/malloc"},
        {"k":"type"}
    ]"#);
    assert_eq!(
        t,
        vec![
            Token::Keyword(Keyword::Int),
            Token::Keyword(Keyword::Uint64),
            Token::Keyword(Keyword::Uint32),
            Token::Keyword(Keyword::Uint8),
            Token::TypeRef {
                type_id: type_id_for("/target/int"),
                offset: 0
            },
            Token::TypeRef {
                type_id: type_id_for("/DWARF/a.h/my_struct"),
                offset: 0
            },
            safe("malloc"),
            Token::Diag(DiagCode::TypeInferenceFallback),
        ]
    );
    assert_ne!(type_id_for("/a"), type_id_for("/b"));
    assert_ne!(type_id_for(""), 0);
}

#[test]
fn fields_locals_and_labels_are_numeric() {
    let t = tr(r#"[
        {"k":"field","tp":"/s","o":16,"n":"secret_field"},
        {"k":"field","o":4},
        {"k":"field","tp":"/s","o":-1},
        {"k":"var","v":900},{"k":"var","v":17},{"k":"var","v":900},
        {"k":"label","a":"0x401050"},{"k":"label","a":"0x401010"},{"k":"label","a":"0x401050"}
    ]"#);
    assert_eq!(
        t,
        vec![
            Token::FieldRef {
                type_id: type_id_for("/s"),
                offset: 16
            },
            Token::FieldRef {
                type_id: 0,
                offset: 4
            },
            Token::Local(0),
            Token::Local(1),
            Token::Local(0),
            Token::Label(0),
            Token::Label(1),
            Token::Label(0),
        ]
    );
}

#[test]
fn calls_symbols_globals_and_strings() {
    let map = AddrMap { delta: 0x100000 };
    let t = tr_map(
        r#"[
        {"k":"fn","a":"0x502000","n":"FUN_00502000"},
        {"k":"fn","a":"0x503000","n":"memcpy"},
        {"k":"fn","a":"0x503000","n":"_strlen"},
        {"k":"fn","n":"unknown"},
        {"k":"ext","a":"0x504000","n":"SomeImport"},
        {"k":"ext","a":"0x504008","n":"free"},
        {"k":"ext","a":"0x504010"},
        {"k":"glob","a":"0x505000","n":"DAT_00505000"},
        {"k":"glob","a":"0x505008","n":"errno"},
        {"k":"glob","n":"x"},
        {"k":"str","a":"0x506000","h":"ba7816bf8f01"},
        {"k":"str","a":"0x506100","h":"BA7816BF8F01"},
        {"k":"str","h":"ba7816bf8f01"}
    ]"#,
        map,
    );
    assert_eq!(
        t,
        vec![
            Token::FnRef(0x402000),
            safe("memcpy"),
            safe("strlen"),
            Token::Diag(DiagCode::UnresolvedIndirectCall),
            Token::SymRef(Handle::from_raw_bytes(
                HandleKind::Sym,
                HandleLoc::Va(0x404000),
                b"SomeImport"
            )),
            safe("free"),
            Token::FnRef(0x404010),
            Token::DataRef(0x405000),
            safe("errno"),
            Token::Diag(DiagCode::UnknownIntrinsic),
            Token::StrRef(Handle {
                kind: HandleKind::Str,
                loc: HandleLoc::Va(0x406000),
                hash6: [0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01],
            }),
            Token::DataRef(0x406100),
            Token::Diag(DiagCode::UnknownIntrinsic),
        ]
    );
}

#[test]
fn comments_diags_and_unknown_kinds() {
    let v = json::parse(
        br#"[
        {"k":"cmt","t":"/* WARNING: secret */"},
        {"k":"diag","c":2},{"k":"diag","c":999},{"k":"diag","c":-1},
        {"k":"bogus","t":"x"},{"t":"no kind"},"str",17,null,
        {"k":"syn"}
    ]"#,
    )
    .unwrap();
    let (t, stats) = translate_tokens(v.as_array().unwrap(), AddrMap::default(), false);
    assert_eq!(t, vec![Token::Diag(DiagCode::UnresolvedJumpTable)]);
    assert_eq!(stats.comments_dropped, 1);
    assert_eq!(stats.unknown_dropped, 8);
}

#[test]
fn layout_tracks_indent_levels() {
    let t = tr(r#"[
        {"k":"br","i":0},{"k":"br","i":2},{"k":"br","i":4},{"k":"br","i":4},
        {"k":"br","i":0},{"k":"br"},{"k":"br","i":1}
    ]"#);
    assert_eq!(t, vec![NL, NL, IN, NL, IN, NL, NL, DE, DE, NL, NL, IN]);
}

#[test]
fn oversized_streams_are_truncated_with_a_diag() {
    let one = r#"{"k":"sp"}"#;
    let src = format!("[{}]", vec![one; MAX_TOKENS_PER_STREAM + 10].join(","));
    let t = tr(&src);
    assert_eq!(t.len(), MAX_TOKENS_PER_STREAM);
    assert_eq!(t.last(), Some(&Token::Diag(DiagCode::TruncatedFunction)));
}

#[test]
fn result_envelope_is_checked() {
    let map = AddrMap { delta: 0x10 };
    let ok =
        json::parse(br#"{"entry_va":"0x1010","tokens":[{"k":"sp"}],"truncated":true}"#).unwrap();
    let r = translate_result(&ok, 0x1010, map).unwrap();
    assert_eq!(r.entry_va, 0x1000);
    assert_eq!(r.tokens, vec![SP, Token::Diag(DiagCode::TruncatedFunction)]);
    assert!(r.stats.truncated);

    let cases: [(&[u8], TranslateError); 4] = [
        (b"[]", TranslateError::NotObject),
        (br#"{"tokens":[]}"#, TranslateError::MissingEntry),
        (
            br#"{"entry_va":"0x9","tokens":[]}"#,
            TranslateError::EntryMismatch,
        ),
        (
            br#"{"entry_va":"0x1010","tokens":"x"}"#,
            TranslateError::MissingTokens,
        ),
    ];
    for (src, want) in cases {
        let v: Value = json::parse(src).unwrap();
        assert_eq!(translate_result(&v, 0x1010, map), Err(want));
    }
}

#[test]
fn every_output_token_validates() {
    let src = super::mock::hostile_tokens(0x401000, "MARK");
    let t = tr(&src);
    assert!(!t.is_empty());
    for tok in &t {
        assert!(tok.validate().is_ok(), "{tok:?}");
    }
}
