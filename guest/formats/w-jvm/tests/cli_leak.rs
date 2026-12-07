#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const MARKER: &str = "LYSE_MK_jvm7c1a9f2e4b608";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "lyse_wjvm_cli_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn assert_zero_leaks(what: &str, bytes: &[u8]) {
    let half = MARKER.len() / 2;
    for part in [MARKER, &MARKER[..half], &MARKER[half..]] {
        let utf8 = part.as_bytes();
        let utf16le: Vec<u8> = part.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let utf16be: Vec<u8> = part.encode_utf16().flat_map(u16::to_be_bytes).collect();
        for (enc, needle) in [
            ("utf-8", utf8),
            ("utf-16le", utf16le.as_slice()),
            ("utf-16be", utf16be.as_slice()),
        ] {
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle),
                "{what}: leaked marker part {part:?} as {enc}"
            );
        }
    }
}

fn build_canary_classfile() -> Vec<u8> {
    let mut cp = Vec::new();
    let push_utf8 = |cp: &mut Vec<u8>, s: &str| {
        cp.push(1);
        cp.extend_from_slice(&(s.len() as u16).to_be_bytes());
        cp.extend_from_slice(s.as_bytes());
    };
    push_utf8(&mut cp, &format!("com/{MARKER}/App"));
    cp.push(7);
    cp.extend_from_slice(&1u16.to_be_bytes());
    push_utf8(&mut cp, "java/lang/Object");
    cp.push(7);
    cp.extend_from_slice(&3u16.to_be_bytes());
    push_utf8(&mut cp, &format!("ignore {MARKER}"));
    cp.push(8);
    cp.extend_from_slice(&5u16.to_be_bytes());

    let mut out = Vec::new();
    out.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&69u16.to_be_bytes());
    out.extend_from_slice(&7u16.to_be_bytes()); // cp_count
    out.extend_from_slice(&cp);
    out.extend_from_slice(&0x0021u16.to_be_bytes());
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // interfaces
    out.extend_from_slice(&0u16.to_be_bytes()); // fields
    out.extend_from_slice(&0u16.to_be_bytes()); // methods
    out.extend_from_slice(&0u16.to_be_bytes()); // attrs
    out
}

#[test]
fn cli_stdout_and_stderr_have_zero_canary_leaks() {
    let dir = TempDir::new();
    let cls_path = dir.0.join(format!("{MARKER}.class"));
    std::fs::write(&cls_path, build_canary_classfile()).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_w-jvm"))
        .arg("--sample")
        .arg(&cls_path)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert!(stdout_str.contains("sym@cp:1#"));
    assert!(stdout_str.contains("str@cp:5#"));
    assert_zero_leaks("w-jvm stdout", &out.stdout);
    assert_zero_leaks("w-jvm stderr", &out.stderr);

    let bad_path = dir.0.join(format!("{MARKER}_bad.class"));
    std::fs::write(&bad_path, format!("NOTCLASS {MARKER}").as_bytes()).unwrap();
    let bad_out = Command::new(env!("CARGO_BIN_EXE_w-jvm"))
        .arg("--sample")
        .arg(&bad_path)
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    assert_zero_leaks("w-jvm bad stdout", &bad_out.stdout);
    assert_zero_leaks("w-jvm bad stderr", &bad_out.stderr);

    let decomp_out = Command::new(env!("CARGO_BIN_EXE_w-jvm"))
        .arg("--sample")
        .arg(&cls_path)
        .arg("--decompile")
        .output()
        .unwrap();
    assert_eq!(decomp_out.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&decomp_out.stderr).contains("E_UNSUPPORTED"));
    assert_zero_leaks("w-jvm decomp stdout", &decomp_out.stdout);
    assert_zero_leaks("w-jvm decomp stderr", &decomp_out.stderr);
}
