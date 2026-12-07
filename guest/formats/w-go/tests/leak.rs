#![forbid(unsafe_code)]

//! Unique-marker leak suite for `w-go` (INV-RED-7, INV-RED-5).
//!
//! A fresh marker `LYSE_MK_<random>` goes into function names, package paths,
//! source file names, section and segment names, the toolchain version,
//! module paths, versions, checksums, build setting keys and values, unknown
//! module-info lines, garble-style names, malformed tables, target file
//! names, and arguments. Synthetic ELF and Mach-O Go binaries for every
//! pclntab layout run through the built binary, and its stdout and stderr are
//! searched for the marker and both halves of it in UTF-8, UTF-16LE, and
//! UTF-16BE.

use std::ffi::OsStr;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use lyse_proto::hash::sha256;
use w_go::buildinfo::build_inline;
use w_go::fixture::{elf64, macho64};
use w_go::pclntab::{GoLayout, build};

const BIN: &str = env!("CARGO_BIN_EXE_w-go");

fn marker() -> String {
    let seed = format!(
        "{:?}-{}-w-go",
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
        let p = std::env::temp_dir().join(format!("lyse-wgo-leak-{tag}-{}", std::process::id()));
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

fn targets(mk: &str) -> Vec<(String, Vec<u8>)> {
    let f1 = format!("main.{mk}");
    let f2 = format!("github.com/{mk}/pkg.(*{mk}).Method");
    let f3 = format!("{mk}.init");
    let garbled = "aZ3kQ9xT.Xq7bLm2P".to_string();
    let funcs: Vec<(u64, &[u8])> = vec![
        (0x40_1000, b"runtime.main"),
        (0x40_1100, f1.as_bytes()),
        (0x40_1200, f2.as_bytes()),
        (0x40_1300, f3.as_bytes()),
        (0x40_1400, garbled.as_bytes()),
    ];
    let file1 = format!("/home/{mk}/main.go");
    let file2 = format!("{mk}.go");
    let files: Vec<&[u8]> = vec![file1.as_bytes(), file2.as_bytes()];
    let modinfo = format!(
        "path\t{mk}/cmd\nmod\t{mk}/mod\tv1.0.0-{mk}\th1:{mk}=\ndep\t{mk}.dev/dep\tv0.0.0-{mk}\th1:{mk}\n=>\t../{mk}\t\t\nbuild\t-ldflags=-X main.v={mk}\nbuild\t{mk}={mk}\nbuild\tGOOS={mk}\nbuild\tvcs.revision={mk}\n{mk}\tline\n"
    );
    let bi = build_inline(format!("go1.22.1 {mk}").as_bytes(), modinfo.as_bytes());
    let mut t = Vec::new();
    let sect = format!(".{mk}");
    for layout in [
        GoLayout::Go12,
        GoLayout::Go116,
        GoLayout::Go118,
        GoLayout::Go120,
    ] {
        let pcln = build(layout, 0x40_1000, &funcs, &files);
        let elf = elf64(
            62,
            &[
                (b".text", 0x40_1000, b"\xc3"),
                (b".gopclntab", 0x50_0000, &pcln),
                (b".go.buildinfo", 0x60_0000, &bi),
                (sect.as_bytes(), 0x70_0000, mk.as_bytes()),
            ],
        );
        t.push((format!("elf_{layout:?}"), elf.clone()));
        let mut trunc = elf.clone();
        trunc.truncate(elf.len() * 2 / 3);
        t.push((format!("elf_{layout:?}_truncated"), trunc));
        let mac = macho64(&[
            (
                mk.as_bytes(),
                0x1_0000_0000,
                vec![
                    (&b"__text"[..], &b"\xc0\x03\x5f\xd6"[..]),
                    (b"__gopclntab", &pcln),
                    (mk.as_bytes(), mk.as_bytes()),
                ],
            ),
            (
                b"__DATA",
                0x1_0010_0000,
                vec![(&b"__go_buildinfo"[..], &bi[..])],
            ),
        ]);
        t.push((format!("macho_{layout:?}"), mac));
        let mut raw = format!("{mk}\0").into_bytes();
        raw.resize(64, 0);
        raw.extend_from_slice(&bi);
        raw.resize(raw.len().div_ceil(16) * 16, 0);
        raw.extend_from_slice(&pcln);
        t.push((format!("raw_{layout:?}"), raw));
    }
    // Corrupt pclntab (bad header) and buildinfo (oversized varint), and a
    // pointer-format buildinfo whose addresses do not map.
    let mut pcln_bad = build(GoLayout::Go120, 0x40_1000, &funcs, &files);
    pcln_bad[7] = 3;
    let mut bi_bad = bi.clone();
    bi_bad[32] = 0xff;
    bi_bad[33] = 0xff;
    t.push((
        "elf_corrupt".into(),
        elf64(
            62,
            &[
                (b".gopclntab", 0x50_0000, &pcln_bad),
                (b".go.buildinfo", 0x60_0000, &bi_bad),
            ],
        ),
    ));
    let mut ptr_bi = b"\xff Go buildinf:\x08\x00".to_vec();
    ptr_bi.resize(32, 0xee);
    ptr_bi.extend_from_slice(mk.as_bytes());
    t.push((
        "elf_ptr_buildinfo".into(),
        elf64(62, &[(b".go.buildinfo", 0x60_0000, &ptr_bi)]),
    ));
    t.push((
        "junk".into(),
        format!("{mk}\u{ff}\u{ff}\u{ff}{mk}").into_bytes(),
    ));
    t
}

#[test]
fn marker_never_leaks_from_analyze() {
    let mk = marker();
    let dir = Dir::new("analyze");
    let mut decoded = 0;
    for (tag, bytes) in targets(&mk) {
        let path = dir.0.join(format!("{mk}-{tag}"));
        fs::write(&path, &bytes).unwrap();
        let (out, code) = run(&["analyze".as_ref(), path.as_os_str()]);
        assert_eq!(code, Some(0), "{tag}");
        assert_eq!(leaks(&out, &mk), 0, "marker leaked from {tag}");
        let text = String::from_utf8_lossy(&out);
        if text.contains("\"nfunc\":5") && text.contains("\"go_version\":[1,22,1]") {
            decoded += 1;
        }
        if tag.starts_with("elf_Go120") && !tag.contains("trunc") {
            for want in [
                "\"layout\":\"go1.20\"",
                "\"start_line\"",
                "\"name\":\"sym@fo:0x",
                "\"key\":\"vcs_revision\"",
                "\"garble\":{\"verdict\"",
            ] {
                assert!(text.contains(want), "{tag}: {want}");
            }
        }
    }
    assert!(decoded >= 12, "decoded {decoded} synthetic Go binaries");
}

#[test]
fn marker_never_leaks_from_errors_and_args() {
    let mk = marker();
    for args in [
        vec!["analyze".to_string(), format!("/nonexistent/{mk}")],
        vec!["analyze".into(), format!("--{mk}"), "x".into()],
        vec![mk.clone()],
        vec![
            "analyze".into(),
            "--max-funcs".into(),
            mk.clone(),
            "x".into(),
        ],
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
    assert!(leaks(&utf16(&mk, false), &mk) > 0);
    assert!(leaks(&mk.as_bytes()[8..16], &mk) > 0);
}
