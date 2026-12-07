#![forbid(unsafe_code)]

//! Unique-marker leak suite for `w-wasm` (INV-RED-7, INV-RED-5).
//!
//! A fresh marker `LYSE_MK_<random>` goes into import module and field names,
//! export names, active and passive data segments (UTF-8 and UTF-16), the
//! module, function, and local names of the `name` section, custom section
//! names and contents, and a duplicate export whose validator error message
//! quotes the name. Valid, invalid, truncated, and corrupt modules run
//! through the built binary, and its stdout and stderr are searched for the
//! marker and both halves of it in UTF-8, UTF-16LE, and UTF-16BE.

use std::ffi::OsStr;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use lyse_proto::hash::sha256;
use w_wasm::fixture::{Names, module};

const BIN: &str = env!("CARGO_BIN_EXE_w-wasm");

fn marker() -> String {
    let seed = format!(
        "{:?}-{}-w-wasm",
        std::time::SystemTime::now(),
        std::process::id()
    );
    let tail: String = sha256(seed.as_bytes())
        .iter()
        .take(16)
        .map(|b| (b'G' + b % 20) as char)
        .collect();
    format!("LYSE_MK_{tail}")
}

fn utf16(s: &str, be: bool) -> Vec<u8> {
    s.encode_utf16()
        .flat_map(|u| if be { u.to_be_bytes() } else { u.to_le_bytes() })
        .collect()
}

fn leaks(hay: &[u8], mk: &str) -> usize {
    let tail = &mk["LYSE_MK_".len()..];
    let (a, b) = tail.split_at(tail.len() / 2);
    [mk, tail, a, b, &mk[..mk.len() / 2]]
        .iter()
        .flat_map(|s| [s.as_bytes().to_vec(), utf16(s, false), utf16(s, true)])
        .map(|n| hay.windows(n.len()).filter(|w| *w == n.as_slice()).count())
        .sum()
}

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("lyse-wwasm-leak-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&OsStr]) -> (Vec<u8>, Option<i32>) {
    let o = Command::new(BIN).args(args).output().unwrap();
    let mut all = o.stdout;
    all.extend_from_slice(&o.stderr);
    (all, o.status.code())
}

fn targets(mk: &str) -> Vec<(&'static str, Vec<u8>)> {
    let s = |x: String| x.into_bytes();
    let (im, imf, ef, em) = (
        s(format!("{mk}_env")),
        s(format!("{mk}_log")),
        s(format!("{mk}_add")),
        s(format!("{mk}_mem")),
    );
    let mut active = s(format!("{mk} active data \0"));
    active.extend_from_slice(&utf16(mk, false));
    active.extend_from_slice(&utf16(mk, true));
    let passive = s(format!("passive {mk}"));
    let (modn, fnn, locn, cn, cd) = (
        s(format!("{mk}_module")),
        s(format!("{mk}_fn")),
        s(format!("{mk}_local")),
        s(format!("{mk}_custom")),
        s(format!("{mk} custom payload")),
    );
    let names = Names {
        import_module: &im,
        import_field: &imf,
        export_func: &ef,
        export_memory: &em,
        data_active: &active,
        data_passive: &passive,
        module_name: &modn,
        func_name: &fnn,
        local_name: &locn,
        custom_name: &cn,
        custom_data: &cd,
    };
    let good = module(&names);
    let mut t = vec![("valid", good.clone())];
    // Duplicate export names: the validator's message quotes the name.
    let dup = Names {
        export_memory: &ef,
        ..names
    };
    t.push(("duplicate_export", module(&dup)));
    let mut trunc = good.clone();
    trunc.truncate(good.len() * 3 / 4);
    t.push(("truncated", trunc));
    // Type error inside a body.
    let mut bad = good.clone();
    let p = bad.windows(3).position(|x| x == [0x20, 1, 0x6a]).unwrap();
    bad[p + 2] = 0x7c;
    t.push(("type_error", bad));
    // Unknown section id carrying the marker, and a corrupt name section length.
    let mut unk = good.clone();
    unk.push(0x2a);
    unk.push(mk.len() as u8);
    unk.extend_from_slice(mk.as_bytes());
    t.push(("unknown_section", unk));
    let mut corrupt = good.clone();
    let np = corrupt.windows(5).position(|x| x == b"\x04name").unwrap();
    corrupt[np + 5] = 0x00;
    corrupt[np + 6] = 0x7f;
    t.push(("corrupt_names", corrupt));
    let mut v2 = good;
    v2[4] = 0x0d;
    v2[6] = 0x01;
    t.push(("component_header", v2));
    t.push(("junk", s(format!("{mk}\0asm"))));
    t
}

#[test]
fn marker_never_leaks_from_analyze() {
    let mk = marker();
    let dir = Dir::new("analyze");
    for (tag, bytes) in targets(&mk) {
        let path = dir.0.join(format!("{mk}-{tag}.wasm"));
        fs::write(&path, &bytes).unwrap();
        let (out, code) = run(&["analyze".as_ref(), path.as_os_str()]);
        assert_eq!(code, Some(0), "{tag}");
        assert_eq!(leaks(&out, &mk), 0, "marker leaked from {tag}");
        let text = String::from_utf8_lossy(&out);
        match tag {
            "valid" => {
                for want in [
                    "\"valid\":true",
                    "\"name\":\"sym@ro:0x",
                    "\"bytes\":\"str@ro:0x",
                    "\"strings\":[\"str@ro:0x",
                    "\"functions\":[[1,\"sym@ro:0x",
                ] {
                    assert!(text.contains(want), "{want}");
                }
            }
            "duplicate_export" | "type_error" => assert!(
                text.contains("\"valid\":false") && text.contains("\"validation_error_offset\":")
            ),
            "truncated" => assert!(text.contains("\"parse_error_offset\":")),
            _ => {}
        }
    }
}

#[test]
fn marker_never_leaks_from_errors_and_args() {
    let mk = marker();
    for args in [
        vec!["analyze".to_string(), format!("/nonexistent/{mk}.wasm")],
        vec!["analyze".into(), format!("--{mk}")],
        vec![mk.clone()],
        vec!["analyze".into(), "a".into(), mk.clone()],
    ] {
        let os: Vec<&OsStr> = args.iter().map(|s| s.as_ref()).collect();
        let (out, code) = run(&os);
        assert_ne!(code, Some(0));
        assert_eq!(leaks(&out, &mk), 0);
    }
}

#[test]
fn needle_set_detects_planted_markers() {
    let mk = marker();
    assert_eq!(leaks(b"clean", &mk), 0);
    assert!(leaks(&utf16(&mk, true), &mk) > 0);
    assert!(leaks(&mk.as_bytes()[16..], &mk) > 0);
}
