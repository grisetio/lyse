#![forbid(unsafe_code)]

//! Unique-marker leak suite for `w-apple` (INV-RED-7, INV-RED-5).
//!
//! A fresh marker `LYSE_MK_<random>` goes into every target-controlled
//! channel: Objective-C class, method, selector, and type-encoding strings;
//! Swift module, type, field, and protocol names; segment and section names;
//! CodeDirectory identifier and team ID; XML and DER entitlement keys and
//! values; XML and binary plist keys, strings, data, and comments; fat and
//! malformed inputs; target file names and arguments; and the stdout and
//! stderr of a hostile `ipsw` mock. The built binary runs on each, and its
//! stdout and stderr are searched for the marker and both halves of it in
//! UTF-8, UTF-16LE, and UTF-16BE.

use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use lyse_proto::hash::sha256;
use w_apple::entitlements::{
    BLOBWRAPPER_MAGIC, CODEDIRECTORY_MAGIC, DER_ENTITLEMENTS_MAGIC, ENTITLEMENTS_MAGIC,
    REQUIREMENTS_MAGIC, der_fixture,
};
use w_apple::fixture::{IMAGE_BASE, Sect, code_directory, macho64, superblob};
use w_apple::plist_parse::build::{B, bplist};
use w_apple::{objc, swift};

const BIN: &str = env!("CARGO_BIN_EXE_w-apple");

fn marker() -> String {
    let seed = format!(
        "{:?}-{}-w-apple",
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
        let p = std::env::temp_dir().join(format!("lyse-wapple-leak-{tag}-{}", std::process::id()));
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

fn ent_xml(mk: &str) -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- {mk} comment -->
<plist version="1.0">
<dict>
	<key>com.apple.security.app-sandbox</key><true/>
	<key>com.apple.security.get-task-allow</key><false/>
	<key>application-identifier</key><string>TEAM.{mk}</string>
	<key>{mk}.custom</key><string>{mk} value &amp; more</string>
	<key>keychain-access-groups</key><array><string>{mk}.group</string><integer>7</integer></array>
	<key>nested.{mk}</key><dict><key>{mk}</key><string>{mk}</string></dict>
	<key>blob</key><data>{mk}</data>
	<key>CFBundleIdentifier</key><string>com.{mk}.app</string>
</dict>
</plist>"#
    )
    .into_bytes()
}

fn blob(magic: u32, payload: &[u8]) -> Vec<u8> {
    let mut b = magic.to_be_bytes().to_vec();
    b.extend_from_slice(&((payload.len() + 8) as u32).to_be_bytes());
    b.extend_from_slice(payload);
    b
}

fn signature(mk: &str) -> Vec<u8> {
    let cd = code_directory(
        format!("com.{mk}.ident").as_bytes(),
        format!("{mk}TEAM").as_bytes(),
    );
    let xml = ent_xml(mk);
    let der = der_fixture(
        &[
            (b"application-identifier", format!("TEAM.{mk}").as_bytes()),
            (format!("{mk}.der").as_bytes(), mk.as_bytes()),
        ],
        &[(b"get-task-allow", true), (mk.as_bytes(), false)],
    );
    let cms = format!("{mk} cms");
    superblob(&[
        (0, CODEDIRECTORY_MAGIC, &cd),
        (2, REQUIREMENTS_MAGIC, mk.as_bytes()),
        (5, ENTITLEMENTS_MAGIC, &xml),
        (7, DER_ENTITLEMENTS_MAGIC, &der),
        (
            0x1000,
            CODEDIRECTORY_MAGIC,
            &code_directory(mk.as_bytes(), b""),
        ),
        (0x10000, BLOBWRAPPER_MAGIC, cms.as_bytes()),
    ])
}

/// A signed image whose segment and section names carry the marker tail.
fn signed_macho(mk: &str) -> Vec<u8> {
    let tail = &mk.as_bytes()["LYSE_MK_".len()..];
    let cstr = format!("{mk}\0{mk} cstring\0");
    let sects = [
        Sect::new(
            b"__TEXT",
            b"__text",
            IMAGE_BASE + 0x1000,
            &[0xc0, 0x03, 0x5f, 0xd6],
        ),
        Sect::new(
            b"__TEXT",
            b"__cstring",
            IMAGE_BASE + 0x1100,
            cstr.as_bytes(),
        ),
        Sect::new(b"__TEXT", tail, IMAGE_BASE + 0x1200, mk.as_bytes()),
        Sect::new(tail, tail, IMAGE_BASE + 0x2000, mk.as_bytes()),
    ];
    macho64(&sects, Some(&signature(mk)))
}

fn fat(slices: &[&[u8]]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
    f.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    let mut off = 0x4000usize;
    let mut body = Vec::new();
    for s in slices {
        for v in [0x0100_000cu32, 0, off as u32, s.len() as u32, 14] {
            f.extend_from_slice(&v.to_be_bytes());
        }
        body.push((off, *s));
        off = (off + s.len()).div_ceil(0x4000) * 0x4000;
    }
    for (o, s) in body {
        f.resize(o, 0);
        f.extend_from_slice(s);
    }
    f
}

fn targets(mk: &str) -> Vec<(String, Vec<u8>)> {
    let mut t = Vec::new();
    let methods = [format!("{mk}:"), format!("init{mk}"), mk.to_string()];
    let mrefs: Vec<&[u8]> = methods.iter().map(|s| s.as_bytes()).collect();
    let types = format!("v24@0:8@\"{mk}\"16");
    let objc_abs = objc::fixture(
        format!("{mk}Class").as_bytes(),
        &mrefs,
        types.as_bytes(),
        false,
    );
    let objc_rel = objc::fixture(
        format!("_TtC{mk}").as_bytes(),
        &mrefs,
        types.as_bytes(),
        true,
    );
    let sw = swift::fixture(
        format!("{mk}Mod").as_bytes(),
        format!("{mk}Type").as_bytes(),
        [format!("{mk}_a").as_bytes(), format!("b_{mk}").as_bytes()],
        format!("{mk}Proto").as_bytes(),
    );
    let signed = signed_macho(mk);
    for (tag, b) in [
        ("objc_abs", &objc_abs),
        ("objc_rel", &objc_rel),
        ("swift", &sw),
        ("signed", &signed),
    ] {
        t.push((tag.to_string(), b.clone()));
        // Truncations cut through load commands, metadata, and signature.
        for frac in [3usize, 2] {
            let mut x = b.clone();
            x.truncate(b.len() * (frac - 1) / frac);
            t.push((format!("{tag}_cut{frac}"), x));
        }
        let mut x = b.clone();
        for i in (0x1000..x.len()).step_by(61) {
            x[i] ^= 0x5a;
        }
        t.push((format!("{tag}_flipped"), x));
    }
    t.push(("fat".into(), fat(&[&objc_abs, &sw, &signed])));
    let mut bad_fat = fat(&[&objc_abs]);
    bad_fat[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
    t.push(("fat_bad".into(), bad_fat));

    let sig = signature(mk);
    t.push(("superblob".into(), sig.clone()));
    let mut sig_bad = sig.clone();
    sig_bad.truncate(sig.len() / 2);
    t.push(("superblob_cut".into(), sig_bad));
    t.push((
        "ent_xml_blob".into(),
        blob(ENTITLEMENTS_MAGIC, &ent_xml(mk)),
    ));
    let der = der_fixture(
        &[(mk.as_bytes(), mk.as_bytes())],
        &[(b"get-task-allow", true)],
    );
    t.push(("ent_der_blob".into(), blob(DER_ENTITLEMENTS_MAGIC, &der)));
    let mut der_bad = der.clone();
    der_bad[3] = 0x7f;
    t.push(("ent_der_bad".into(), blob(DER_ENTITLEMENTS_MAGIC, &der_bad)));
    t.push(("plist_xml".into(), ent_xml(mk)));
    let mut x = ent_xml(mk);
    x.truncate(x.len() - 30);
    t.push(("plist_xml_cut".into(), x));
    t.push((
        "plist_xml_junk".into(),
        format!("<?xml version=\"1.0\"?><plist><{mk}>{mk}</{mk}></plist>").into_bytes(),
    ));
    let u16s = format!("{mk} \u{e9}");
    let bp = bplist(&[
        (
            b"CFBundleIdentifier",
            B::Ascii(format!("com.{mk}").as_bytes()),
        ),
        (mk.as_bytes(), B::Utf16(&u16s)),
        (
            b"UIBackgroundModes",
            B::Array(vec![B::Ascii(mk.as_bytes()), B::Bool(true), B::Int(-3)]),
        ),
    ]);
    t.push(("plist_binary".into(), bp.clone()));
    let mut bp_bad = bp.clone();
    let n = bp_bad.len();
    bp_bad[n - 9] = 0xee;
    t.push(("plist_binary_bad".into(), bp_bad));
    t.push(("junk".into(), format!("{mk}\n{mk}").into_bytes()));
    t
}

#[test]
fn marker_never_leaks_from_analyze() {
    let mk = marker();
    let dir = Dir::new("analyze");
    let mut facts = 0;
    for (tag, bytes) in targets(&mk) {
        let path = dir.0.join(format!("{mk}-{tag}"));
        fs::write(&path, &bytes).unwrap();
        let (out, code) = run(&["analyze".as_ref(), path.as_os_str()]);
        assert_eq!(code, Some(0), "{tag}");
        assert_eq!(leaks(&out, &mk), 0, "marker leaked from {tag}");
        let text = String::from_utf8_lossy(&out);
        let want: &[&str] = match tag.as_str() {
            "objc_abs" | "objc_rel" => &["\"objc\"", "\"name\":\"sym@fo:0x", "\"selrefs\":3"],
            "swift" => &["\"swift\"", "\"field_names\":[\"sym@fo:0x"],
            "signed" | "superblob" => &[
                "\"identifier\":\"str@fo:0x",
                "\"team_id\":\"str@fo:0x",
                "\"key\":\"app_sandbox\"",
                "\"key_handle\":\"str@fo:0x",
                "\"format\":\"der\"",
                "\"key\":\"get_task_allow\"",
            ],
            "fat" => &[
                "\"kind\":\"fat_macho\"",
                "\"objc\"",
                "\"swift\"",
                "\"code_signature\"",
            ],
            "plist_binary" => &[
                "\"format\":\"binary\"",
                "\"key\":\"bundle_identifier\"",
                "\"key\":\"ui_background_modes\"",
            ],
            "plist_xml" => &["\"format\":\"xml\"", "\"type\":\"data\""],
            "ent_der_blob" => &["\"kind\":\"der_entitlements_blob\"", "\"value\":true"],
            _ => &[],
        };
        for w in want {
            assert!(text.contains(w), "{tag}: missing {w}");
        }
        if !want.is_empty() {
            facts += 1;
        }
    }
    assert_eq!(facts, 9, "every well-formed target produced its facts");
}

#[test]
fn marker_never_leaks_from_errors_and_args() {
    let mk = marker();
    let missing = format!("/nonexistent/{mk}.dylib");
    for args in [
        vec!["analyze".to_string(), missing.clone()],
        vec!["analyze".into(), format!("--{mk}"), "x".into()],
        vec![mk.clone()],
        vec!["analyze".into(), "a".into(), mk.clone()],
        vec!["ipsw".into(), "--timeout-ms".into(), mk.clone(), "x".into()],
        vec![
            "ipsw".into(),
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
        "ipsw".as_ref(),
        "--bin".as_ref(),
        "/nonexistent/ipsw".as_ref(),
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
fn marker_never_leaks_from_hostile_ipsw() {
    let mk = marker();
    let dir = Dir::new("ipsw");
    let input = dir.0.join(format!("{mk}.dylib"));
    fs::write(
        &input,
        objc::fixture(mk.as_bytes(), &[mk.as_bytes()], b"v16@0:8", false),
    )
    .unwrap();
    let ok = script(
        &dir.0,
        "ipsw",
        &format!(
            "#!/bin/sh\nif [ \"$1\" = version ]; then echo 'Version: 3.1.758 {mk}'; echo {mk} >&2; exit 0; fi\n\
             printf '%s\\n' '// {mk}' '@interface {mk} : NSObject' '- (void){mk};' '@property int {mk};' '@end' \"$@\"\n\
             printf '%s\\n' '{mk}' \"$@\" >&2\n"
        ),
    );
    let (out, code) = run(&[
        "ipsw".as_ref(),
        "--bin".as_ref(),
        ok.as_os_str(),
        input.as_os_str(),
    ]);
    assert_eq!(code, Some(0));
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("\"interfaces\":1") && text.contains("\"properties\":1"));
    assert_eq!(leaks(&out, &mk), 0);

    let bad = script(&dir.0, "bad", &format!("#!/bin/sh\necho '3.1.757 {mk}'\n"));
    let (out, _) = run(&[
        "ipsw".as_ref(),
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
            "#!/bin/sh\nif [ \"$1\" = version ]; then echo 3.1.758; exit 0; fi\necho {mk}; while :; do :; done\n"
        ),
    );
    let (out, _) = run(&[
        "ipsw".as_ref(),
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
