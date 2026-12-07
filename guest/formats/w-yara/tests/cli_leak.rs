#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const MARKER: &str = "LYSE_MK_y4r4f8a2d1c9e307";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "lyse_wyara_cli_{}_{nanos}",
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

#[test]
fn cli_stdout_and_stderr_have_zero_canary_leaks() {
    let dir = TempDir::new();
    let m = MARKER;
    let rules = format!(
        r#"
        rule {m}_hit {{
            meta:
                desc = "{m}"
            strings:
                $a = "{m}" ascii
                $w = "{m}" wide
            condition:
                all of them
        }}
        "#
    );
    let mut target = format!("lead {m} mid ").into_bytes();
    for u in m.encode_utf16() {
        target.extend_from_slice(&u.to_le_bytes());
    }

    let rules_path = dir.0.join(format!("{m}.yar"));
    let sample_path = dir.0.join(format!("{m}.bin"));
    std::fs::write(&rules_path, &rules).unwrap();
    std::fs::write(&sample_path, &target).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_w-yara"))
        .arg("--rules")
        .arg(&rules_path)
        .arg("--sample")
        .arg(&sample_path)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert!(stdout_str.contains("rules_matched=1"));
    assert!(stdout_str.contains("str@fo:0x"));
    assert_zero_leaks("w-yara stdout", &out.stdout);
    assert_zero_leaks("w-yara stderr", &out.stderr);

    let bad_rules = dir.0.join(format!("{m}_bad.yar"));
    std::fs::write(&bad_rules, format!("rule {m} {{ bad {m} }}")).unwrap();
    let bad_out = Command::new(env!("CARGO_BIN_EXE_w-yara"))
        .arg("--rules")
        .arg(&bad_rules)
        .arg("--sample")
        .arg(&sample_path)
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    assert_zero_leaks("w-yara bad stdout", &bad_out.stdout);
    assert_zero_leaks("w-yara bad stderr", &bad_out.stderr);
}
