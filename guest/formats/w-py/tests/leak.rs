#![forbid(unsafe_code)]

//! Unique-marker leak suite for `w-py` (INV-RED-7, INV-RED-5).
//!
//! A fresh marker `LYSE_MK_<random>` goes into every target-controlled
//! channel: code object names, qualnames, file names, `co_names`, local
//! names, constant strings and bytes (UTF-8 and UTF-16), line tables;
//! PyInstaller entry names, library names, runtime options, member data, PYZ
//! names and members; malformed and truncated inputs; target file names and
//! arguments; and the stdout and stderr of a hostile `pycdc` mock. The built
//! binary runs on each, and its stdout and stderr are searched for the marker
//! and both halves of it in UTF-8, UTF-16LE, and UTF-16BE.

use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use lyse_proto::hash::sha256;
use w_py::pyc::build as m;
use w_py::pyinstaller::build as pi;

const BIN: &str = env!("CARGO_BIN_EXE_w-py");

fn marker() -> String {
    let seed = format!(
        "{:?}-{}-w-py",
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
        let p = std::env::temp_dir().join(format!("lyse-wpy-leak-{tag}-{}", std::process::id()));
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

/// A module code object whose every string channel carries the marker.
fn hostile_code(mk: &str, minor: u8) -> Vec<u8> {
    let s = |x: &str| x.as_bytes().to_vec();
    let mut consts = Vec::new();
    let mut c = Vec::new();
    m::unicode(&mut c, format!("{mk} unicode const").as_bytes());
    consts.push(c);
    let mut c = Vec::new();
    m::bytes(&mut c, &utf16(mk, false));
    consts.push(c);
    let mut c = Vec::new();
    m::short_str(&mut c, s(mk).as_slice());
    consts.push(c);
    let inner = m::code(
        minor,
        format!("{mk}_inner").as_bytes(),
        format!("/{mk}/inner.py").as_bytes(),
        b"\x64\x00\x53\x00",
        &[],
        &[mk.as_bytes()],
        None,
    );
    consts.push(inner);
    let n1 = format!("{mk}_name");
    m::code(
        minor,
        format!("{mk}_module").as_bytes(),
        format!("/src/{mk}.py").as_bytes(),
        b"\x64\x00\x64\x01\x53\x00",
        &consts,
        &[n1.as_bytes(), b"print"],
        None,
    )
}

fn targets(mk: &str) -> Vec<(String, Vec<u8>)> {
    let mut t = Vec::new();
    for (magic, minor) in [
        (3413u16, 8u8),
        (3425, 9),
        (3439, 10),
        (3495, 11),
        (3531, 12),
        (3571, 13),
    ] {
        let code = hostile_code(mk, minor);
        let pyc = m::pyc(magic, &code);
        t.push((format!("pyc_3{minor}"), pyc.clone()));
        let mut trunc = pyc.clone();
        trunc.truncate(pyc.len() / 2);
        t.push((format!("pyc_3{minor}_truncated"), trunc));
    }
    // Unsupported 3.7 layout, bad marshal type, and a garbage header.
    t.push(("pyc_37".into(), m::pyc(3394, &hostile_code(mk, 8))));
    let mut bad = m::pyc(3531, format!("u\x10\0\0\0{mk}").as_bytes());
    bad.push(b'!');
    t.push(("pyc_badtype".into(), bad));

    let main = hostile_code(mk, 12);
    let pyz = pi::pyz(
        3531,
        &[
            (format!("{mk}.mod").as_bytes(), 0, &main),
            (format!("{mk}.pkg").as_bytes(), 1, &main),
        ],
    );
    t.push(("pyz".into(), pyz.clone()));
    let mut pyz_bad = pyz.clone();
    let n = pyz_bad.len();
    pyz_bad[n - 10] = b'?';
    t.push(("pyz_bad".into(), pyz_bad));

    let opt = format!("pyi-{mk} option");
    let lib = format!("lib{mk}.so");
    let data = format!("{mk} data member");
    let pyc_member = m::pyc(3531, &main);
    let ar = pi::carchive(
        &[
            (b's', format!("{mk}_script").as_bytes(), &main, true),
            (b'm', format!("{mk}_mod").as_bytes(), &pyc_member, false),
            (b'z', format!("{mk}.pyz").as_bytes(), &pyz, false),
            (
                b'x',
                format!("{mk}/data.txt").as_bytes(),
                data.as_bytes(),
                true,
            ),
            (b'o', opt.as_bytes(), b"", false),
            (b'?', mk.as_bytes(), mk.as_bytes(), false),
        ],
        312,
        lib.as_bytes(),
    );
    let mut exe = format!("\x7fELF bootloader {mk}\0").into_bytes();
    exe.extend_from_slice(&ar);
    t.push(("pyinstaller".into(), exe.clone()));
    // Corrupt a compressed member and shrink the declared package length.
    let mut corrupt = exe.clone();
    let first = format!("\x7fELF bootloader {mk}\0").len();
    corrupt[first] ^= 0xff;
    t.push(("pyinstaller_corrupt".into(), corrupt));
    let mut cookie_bad = exe;
    let n = cookie_bad.len();
    cookie_bad[n - 88 + 8..n - 88 + 12].copy_from_slice(&u32::MAX.to_be_bytes());
    t.push(("pyinstaller_bad_cookie".into(), cookie_bad));
    t.push(("junk".into(), format!("{mk}\r\n{mk}").into_bytes()));
    t
}

#[test]
fn marker_never_leaks_from_analyze() {
    let mk = marker();
    let dir = Dir::new("analyze");
    let mut saw_codes = 0;
    for (tag, bytes) in targets(&mk) {
        let path = dir.0.join(format!("{mk}-{tag}"));
        fs::write(&path, &bytes).unwrap();
        for quota in ["1073741824", "64"] {
            let (out, code) = run(&[
                "analyze".as_ref(),
                "--quota".as_ref(),
                quota.as_ref(),
                path.as_os_str(),
            ]);
            assert_eq!(code, Some(0), "{tag}");
            assert_eq!(
                leaks(&out, &mk),
                0,
                "marker leaked from {tag} (quota {quota})"
            );
            let text = String::from_utf8_lossy(&out);
            if text.contains("\"code_objects\":2") {
                saw_codes += 1;
            }
            if tag == "pyinstaller" && quota != "64" {
                for want in [
                    "\"type\":\"pyz\"",
                    "\"inflated_sha256\"",
                    "\"pylib\":\"str@fo:0x",
                    "\"name\":\"sym@fo:0x",
                ] {
                    assert!(text.contains(want), "{want}");
                }
            }
            if tag == "pyinstaller" && quota == "64" {
                assert!(text.contains("\"status\":\"quota_exceeded\""));
            }
        }
    }
    assert!(
        saw_codes >= 6,
        "walker produced code facts for hostile targets"
    );
}

#[test]
fn marker_never_leaks_from_errors_and_args() {
    let mk = marker();
    let missing = format!("/nonexistent/{mk}.pyc");
    for args in [
        vec!["analyze".to_string(), missing.clone()],
        vec!["analyze".into(), format!("--{mk}"), "x".into()],
        vec![mk.clone()],
        vec!["analyze".into(), "--quota".into(), mk.clone(), "x".into()],
        vec![
            "pycdc".into(),
            "--bin".into(),
            format!("/nonexistent/{mk}"),
            missing.clone(),
        ],
    ] {
        let os: Vec<&OsStr> = args.iter().map(|s| s.as_ref()).collect();
        let (out, code) = run(&os);
        assert_ne!(code, Some(0));
        assert_eq!(leaks(&out, &mk), 0);
    }
    let (out, _) = run(&[
        "pycdc".as_ref(),
        "--bin".as_ref(),
        "/nonexistent/pycdc".as_ref(),
        "x".as_ref(),
    ]);
    assert!(String::from_utf8_lossy(&out).contains("E_UNSUPPORTED(1)"));
}

fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(&p)
        .unwrap();
    f.write_all(body.as_bytes()).unwrap();
    f.sync_all().unwrap();
    p
}

#[test]
fn marker_never_leaks_from_hostile_pycdc() {
    let mk = marker();
    let dir = Dir::new("pycdc");
    let input = dir.0.join(format!("{mk}.pyc"));
    fs::write(&input, m::pyc(3531, &hostile_code(&mk, 12))).unwrap();
    let ok = script(
        &dir.0,
        "pycdc",
        &format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'pycdc 0.8.4 {mk}'; echo {mk} >&2; exit 0; fi\n\
             printf '%s\\n' '# {mk}' 'def {mk}(): return \"{mk}\"' \"$@\"\nprintf '%s\\n' '{mk}' \"$@\" >&2\n"
        ),
    );
    let (out, code) = run(&[
        "pycdc".as_ref(),
        "--bin".as_ref(),
        ok.as_os_str(),
        input.as_os_str(),
    ]);
    assert_eq!(code, Some(0));
    assert!(String::from_utf8_lossy(&out).contains("\"defs\":1"));
    assert_eq!(leaks(&out, &mk), 0);

    let bad = script(&dir.0, "bad", &format!("#!/bin/sh\necho '0.0.0 {mk}'\n"));
    let (out, _) = run(&[
        "pycdc".as_ref(),
        "--bin".as_ref(),
        bad.as_os_str(),
        input.as_os_str(),
    ]);
    assert!(String::from_utf8_lossy(&out).contains("E_UNSUPPORTED(2)"));
    assert_eq!(leaks(&out, &mk), 0);

    let hang = script(
        &dir.0,
        "hang",
        &format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 0.8.4; exit 0; fi\necho {mk}; exec sleep 30\n"
        ),
    );
    let (out, _) = run(&[
        "pycdc".as_ref(),
        "--bin".as_ref(),
        hang.as_os_str(),
        "--timeout-ms".as_ref(),
        "300".as_ref(),
        input.as_os_str(),
    ]);
    assert!(String::from_utf8_lossy(&out).contains("E_TIMEOUT"));
    assert_eq!(leaks(&out, &mk), 0);
}

#[test]
fn needle_set_detects_planted_markers() {
    let mk = marker();
    assert_eq!(leaks(b"clean", &mk), 0);
    assert!(leaks(mk.as_bytes(), &mk) > 0);
    assert!(leaks(&utf16(&mk, true), &mk) > 0);
    let tail = &mk[8..];
    assert!(leaks(&tail.as_bytes()[tail.len() / 2..], &mk) > 0);
}
