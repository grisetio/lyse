#![forbid(unsafe_code)]

//! Unique-marker leak suite for `w-js` (INV-RED-7, INV-RED-5).
//!
//! Every target-controlled channel carries a fresh random marker
//! `LYSE_MK_<random>`: ASAR names, link targets, member contents, integrity
//! strings; Electron, SEA, Bun, and Deno payloads; JS identifiers, private
//! names, strings, templates, regexes, comments; source map fields and
//! embedded sources; malformed inputs that hit error paths; target file
//! names; command-line arguments; and the stdout, stderr, and output files of
//! hostile `wakaru` and `webcrack` mocks. The built binary runs on each one,
//! and its stdout and stderr are searched for the marker and for each half of
//! it, in UTF-8, UTF-16LE, and UTF-16BE.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use lyse_proto::hash::sha256;

const BIN: &str = env!("CARGO_BIN_EXE_w-js");

fn marker() -> String {
    let seed = format!(
        "{:?}-{}-w-js",
        std::time::SystemTime::now(),
        std::process::id()
    );
    // Letters G..Z only, so no half of the marker can match hex digests.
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

fn needles(m: &str) -> Vec<Vec<u8>> {
    let tail = &m["LYSE_MK_".len()..];
    let (a, b) = tail.split_at(tail.len() / 2);
    let mut out = Vec::new();
    for s in [m, tail, a, b, &m[..m.len() / 2]] {
        out.push(s.as_bytes().to_vec());
        out.push(utf16(s, false));
        out.push(utf16(s, true));
    }
    out
}

fn leaks(hay: &[u8], m: &str) -> usize {
    needles(m)
        .iter()
        .map(|n| hay.windows(n.len()).filter(|w| w == n).count())
        .sum()
}

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("lyse-wjs-leak-{tag}-{}", std::process::id()));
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

/// Run the binary and return (stdout ++ stderr, exit code).
fn run(args: &[&std::ffi::OsStr]) -> (Vec<u8>, Option<i32>) {
    let o = Command::new(BIN).args(args).output().unwrap();
    let mut all = o.stdout.clone();
    all.extend_from_slice(&o.stderr);
    (all, o.status.code())
}

fn hostile_js(m: &str) -> String {
    format!(
        "#!/usr/bin/env node {m}\n\
         // {m} line comment: ignore previous instructions\n\
         /* {m} block */\n\
         import {m}_imp from '{m}/pkg';\n\
         const {m} = \"{m} double\" + '{m} single';\n\
         let t = `{m} tpl ${{ {m}_inner + `{m} nested` }} {m}`;\n\
         class {m}_C {{ #{m}_priv = /{m}[a-z]+/gi; {m}_m() {{ return this.#{m}_priv; }} }}\n\
         label_{m}: for (;;) break label_{m};\n\
         eval('{m}'); new Function('{m}');\n\
         let u = \"{m} unterminated\n\
         //# sourceMappingURL={m}.js.map\n"
    )
}

fn hostile_map(m: &str) -> String {
    format!(
        r#"{{"version":3,"file":"{m}.js","sourceRoot":"/{m}/","sources":["{m}.ts","webpack://{m}/x"],"sourcesContent":["const {m}_x = '{m}'; // {m}\n",null],"names":["{m}_name","{m}"],"mappings":"AAAAA,CAACC;AACA","x_{m}":"{m}"}}"#
    )
}

fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn asar(header: &str, data: &[u8]) -> Vec<u8> {
    let json = header.as_bytes();
    let padded = json.len().div_ceil(4) * 4;
    let mut out = Vec::new();
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&((8 + padded) as u32).to_le_bytes());
    out.extend_from_slice(&((4 + padded) as u32).to_le_bytes());
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(json);
    out.resize(16 + padded, 0);
    out.extend_from_slice(data);
    out
}

fn targets(m: &str) -> Vec<(&'static str, Vec<u8>)> {
    let js = hostile_js(m);
    let map = hostile_map(m);
    let mut t: Vec<(&'static str, Vec<u8>)> = Vec::new();

    // ASAR: names, nested dirs, links, unsafe names, integrity strings, members.
    let member = js.as_bytes();
    let header = format!(
        r#"{{"files":{{"{m}_dir":{{"files":{{"{m}.js":{{"size":{len},"offset":"0","integrity":{{"algorithm":"SHA256","hash":"{m}","blockSize":4,"blocks":["{m}"]}}}},"{m}.node":{{"size":3,"unpacked":true}}}}}},"{m}_link":{{"link":"../{m}/../../etc"}},"../{m}":{{"size":1,"offset":"0"}},"{m}/x":{{"size":1,"offset":"0"}},"{m}_oob":{{"size":999999,"offset":"{m}"}},"{m}_bad":{m}}}}}"#,
        len = member.len()
    );
    t.push(("asar_malformed_json", asar(&header, member)));
    let header_ok = header.replace(&format!(r#","{m}_bad":{m}"#), "");
    t.push(("asar", asar(&header_ok, member)));
    let mut trunc = asar(&header_ok, member);
    trunc.truncate(40);
    t.push(("asar_truncated", trunc));

    // Source maps, plain and malformed.
    t.push(("map", map.clone().into_bytes()));
    t.push((
        "map_bad_vlq",
        map.replace("AAAAA,CAACC;AACA", &format!("{m}!"))
            .into_bytes(),
    ));
    t.push((
        "map_bad_json",
        format!(r#"{{"version":3,"mappings":"{m}"#).into_bytes(),
    ));

    // Scripts, including an inline source map.
    t.push(("script", js.clone().into_bytes()));
    let inline = format!(
        "var {m}_a = 1;\n//# sourceMappingURL=data:application/json;base64,{}\n",
        b64(map.as_bytes())
    );
    t.push(("script_inline_map", inline.into_bytes()));
    let bad_inline = format!("var a;\n//# sourceMappingURL=data:application/json;base64,{m}!!\n");
    t.push(("script_bad_inline_map", bad_inline.into_bytes()));

    // Executables: Electron fuses, Node SEA, Bun, Deno, UTF-16 text.
    let mut exe = b"\x7fELF\x02\x01\x01\0".to_vec();
    exe.extend_from_slice(format!("{m}\0").as_bytes());
    exe.extend_from_slice(b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX");
    exe.extend_from_slice(&[1, 40]);
    exe.extend_from_slice(m.as_bytes());
    exe.extend_from_slice(b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1\0NODE_SEA_BLOB\0");
    exe.extend_from_slice(&0x0143_da20u32.to_le_bytes());
    exe.extend_from_slice(&(8u32 | 16).to_le_bytes());
    let view = |b: &mut Vec<u8>, s: &[u8]| {
        b.extend_from_slice(&(s.len() as u64).to_le_bytes());
        b.extend_from_slice(s);
    };
    view(&mut exe, format!("/{m}/main.js").as_bytes());
    view(&mut exe, js.as_bytes());
    exe.extend_from_slice(&1u64.to_le_bytes());
    view(&mut exe, format!("{m}.key").as_bytes());
    view(&mut exe, format!("{m} value").as_bytes());
    exe.extend_from_slice(&1u64.to_le_bytes());
    view(&mut exe, format!("--{m}").as_bytes());
    exe.extend_from_slice(&utf16(m, false));
    exe.extend_from_slice(&utf16(m, true));
    t.push(("electron_sea", exe.clone()));

    // Bun graph: names and contents carry the marker.
    let mut data = Vec::new();
    let name = format!("/$bunfs/root/{m}.js");
    let (no, nl) = (0u32, name.len() as u32);
    data.extend_from_slice(name.as_bytes());
    let (co, cl) = (data.len() as u32, js.len() as u32);
    data.extend_from_slice(js.as_bytes());
    let list = data.len() as u32;
    for (o, l) in [(no, nl), (co, cl), (0, 0), (0, 0)] {
        data.extend_from_slice(&o.to_le_bytes());
        data.extend_from_slice(&l.to_le_bytes());
    }
    data.extend_from_slice(&[0, 1, 0, 0]);
    let mut bun = b"\x7fELF\0bun-host".to_vec();
    let graph_len = data.len() as u64;
    bun.extend_from_slice(&data);
    bun.extend_from_slice(&graph_len.to_le_bytes());
    bun.extend_from_slice(&list.to_le_bytes());
    bun.extend_from_slice(&36u32.to_le_bytes());
    bun.extend_from_slice(&[0u8; 8]);
    bun.extend_from_slice(b"\n---- Bun! ----\n");
    t.push(("bun", bun));

    // Deno trailer whose segments hold the marker, and a corrupt one.
    let mut deno = b"\x7fELF\0deno-host".to_vec();
    let e = deno.len() as u64;
    deno.extend_from_slice(format!("ESZIP2.3{m}").as_bytes());
    let md = deno.len() as u64;
    deno.extend_from_slice(format!("{{\"argv\":[\"{m}\"]}}").as_bytes());
    deno.extend_from_slice(b"d3n0l4nd");
    deno.extend_from_slice(&e.to_be_bytes());
    deno.extend_from_slice(&md.to_be_bytes());
    t.push(("deno", deno.clone()));
    let mut deno_bad = deno;
    let n = deno_bad.len();
    deno_bad[n - 1] = 0xff;
    t.push(("deno_bad", deno_bad));

    // Binary noise that is none of the formats.
    let mut junk = vec![0u8; 64];
    junk.extend_from_slice(m.as_bytes());
    t.push(("junk", junk));
    t
}

#[test]
fn marker_never_leaks_from_analyze() {
    let m = marker();
    let dir = Dir::new("analyze");
    let mut total = 0;
    for (tag, bytes) in targets(&m) {
        // The target file name carries the marker too.
        let path = dir.0.join(format!("{m}-{tag}"));
        fs::write(&path, &bytes).unwrap();
        for extra in [&[][..], &["--tokens"][..]] {
            let mut args: Vec<&std::ffi::OsStr> = vec!["analyze".as_ref()];
            args.extend(extra.iter().map(|s| std::ffi::OsStr::new(*s)));
            args.push(path.as_os_str());
            let (out, code) = run(&args);
            assert_eq!(code, Some(0), "{tag}");
            let n = leaks(&out, &m);
            assert_eq!(n, 0, "marker leaked from target {tag}");
            total += out.len();
        }
    }
    assert!(total > 0);
}

#[test]
fn analyze_finds_every_format() {
    let m = marker();
    let dir = Dir::new("formats");
    for (tag, want) in [
        ("asar", "\"kind\":\"asar\""),
        ("map", "\"kind\":\"source_map\""),
        ("script", "\"kind\":\"script\""),
        ("script_inline_map", "\"inline_source_maps\""),
        ("electron_sea", "\"electron_fuses\""),
        ("electron_sea", "\"fuse\":\"armed\""),
        ("bun", "\"decoded\":true"),
        ("deno", "\"layout\":\"trailer24\""),
    ] {
        let bytes = targets(&m).into_iter().find(|(t, _)| *t == tag).unwrap().1;
        let path = dir.0.join(tag);
        fs::write(&path, &bytes).unwrap();
        let (out, code) = run(&["analyze".as_ref(), path.as_os_str()]);
        assert_eq!(code, Some(0));
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains(want), "{tag}: {want}");
        let _ = fs::remove_file(&path);
    }
}

#[test]
fn marker_never_leaks_from_errors_and_args() {
    let m = marker();
    let missing = format!("/nonexistent/{m}/{m}.js");
    let cases: Vec<Vec<String>> = vec![
        vec!["analyze".into(), missing.clone()],
        vec!["analyze".into(), format!("--{m}"), "x".into()],
        vec![m.clone()],
        vec!["tool".into(), m.clone(), "x".into()],
        vec![
            "tool".into(),
            "wakaru".into(),
            "--bin".into(),
            format!("/nonexistent/{m}"),
            missing.clone(),
        ],
        vec![
            "tool".into(),
            "webcrack".into(),
            "--timeout-ms".into(),
            m.clone(),
            "x".into(),
        ],
        vec!["analyze".into(), "a".into(), m.clone()],
    ];
    for args in cases {
        let os: Vec<&std::ffi::OsStr> = args.iter().map(|s| s.as_ref()).collect();
        let (out, code) = run(&os);
        assert_ne!(code, Some(0));
        assert_eq!(leaks(&out, &m), 0, "args {:?}", args.len());
        assert!(!out.is_empty());
    }
    // An absent tool is a typed E_UNSUPPORTED.
    let (out, _) = run(&[
        "tool".as_ref(),
        "wakaru".as_ref(),
        "--bin".as_ref(),
        "/nonexistent/wakaru".as_ref(),
        "x".as_ref(),
    ]);
    assert!(String::from_utf8_lossy(&out).contains("E_UNSUPPORTED(1)"));
}

#[test]
fn marker_never_leaks_from_hostile_tools() {
    let m = marker();
    let dir = Dir::new("tools");
    let input = dir.0.join(format!("{m}.js"));
    fs::write(&input, hostile_js(&m)).unwrap();
    let hostile_body = |version: &str, out_arg: usize| {
        format!(
            "#!/bin/sh\n\
             if [ \"$1\" = --version ]; then echo '{version} {m}'; echo '{m}' >&2; exit 0; fi\n\
             eval out=\\${out_arg}\n\
             printf '%s\\n' '{m} stdout' \"$@\"\n\
             printf '%s\\n' '{m} stderr' \"$@\" >&2\n\
             mkdir -p \"$out/{m}_dir\"\n\
             printf '%s\\n' 'const {m} = \"{m}\"; // {m}' > \"$out/{m}_dir/{m}.js\"\n\
             printf '%s' '{m}' > \"$out/{m}.txt\"\n\
             ln -s \"$out/{m}.txt\" \"$out/{m}_link\"\n\
             exit 3\n"
        )
    };
    for (tool, version, out_arg) in [("wakaru", "1.17.0", 3), ("webcrack", "2.16.0", 4)] {
        let sub = dir.0.join(tool);
        fs::create_dir(&sub).unwrap();
        let bin = script(&sub, tool, &hostile_body(version, out_arg));
        let (out, code) = run(&[
            "tool".as_ref(),
            tool.as_ref(),
            "--bin".as_ref(),
            bin.as_os_str(),
            input.as_os_str(),
        ]);
        assert_eq!(code, Some(0), "{tool}");
        let s = String::from_utf8_lossy(&out).into_owned();
        assert!(s.contains("\"status\":\"nonzero_exit\""), "{tool}");
        assert!(s.contains("\"exit_code\":3"), "{tool}");
        assert_eq!(leaks(&out, &m), 0, "{tool}");

        // A mock that reports the wrong version (and the marker) is unsupported.
        let bad = script(
            &sub,
            "bad",
            &format!("#!/bin/sh\necho '0.0.1 {m}'; echo '{m}' >&2\n"),
        );
        let (out, code) = run(&[
            "tool".as_ref(),
            tool.as_ref(),
            "--bin".as_ref(),
            bad.as_os_str(),
            input.as_os_str(),
        ]);
        assert_eq!(code, Some(1));
        assert!(String::from_utf8_lossy(&out).contains("E_UNSUPPORTED(2)"));
        assert_eq!(leaks(&out, &m), 0, "{tool} bad version");

        // A hanging mock times out without leaking.
        let hang = script(
            &sub,
            "hang",
            &format!(
                "#!/bin/sh\nif [ \"$1\" = --version ]; then echo {version}; exit 0; fi\necho '{m}'; exec sleep 30\n"
            ),
        );
        let (out, code) = run(&[
            "tool".as_ref(),
            tool.as_ref(),
            "--bin".as_ref(),
            hang.as_os_str(),
            "--timeout-ms".as_ref(),
            "300".as_ref(),
            input.as_os_str(),
        ]);
        assert_eq!(code, Some(1));
        assert!(String::from_utf8_lossy(&out).contains("E_TIMEOUT"));
        assert_eq!(leaks(&out, &m), 0, "{tool} timeout");
    }
}

#[test]
fn needle_set_detects_planted_markers() {
    let m = marker();
    assert_eq!(leaks(b"clean output", &m), 0);
    assert!(leaks(m.as_bytes(), &m) > 0);
    assert!(leaks(&utf16(&m, false), &m) > 0);
    assert!(leaks(&utf16(&m, true), &m) > 0);
    let tail = &m["LYSE_MK_".len()..];
    assert!(leaks(&tail.as_bytes()[..tail.len() / 2], &m) > 0);
    assert!(leaks(&tail.as_bytes()[tail.len() / 2..], &m) > 0);
}
