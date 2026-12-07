#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use w_firmware::uefi::{GUID_FFS2, GUID_UEFI_FMP_CAPSULE};

const MARKER: &str = "LYSE_MK_f1rmw4r3e7b9a204";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "lyse_wfw_cli_{}_{nanos}",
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

fn build_canary_uefi_capsule() -> Vec<u8> {
    let ui_utf16: Vec<u8> = format!("{MARKER}_Driver\0")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let total_sec = 4 + ui_utf16.len();
    let mut sec = vec![
        (total_sec & 0xff) as u8,
        ((total_sec >> 8) & 0xff) as u8,
        ((total_sec >> 16) & 0xff) as u8,
        0x15, // USER_INTERFACE
    ];
    sec.extend_from_slice(&ui_utf16);
    while !sec.len().is_multiple_of(4) {
        sec.push(0);
    }
    let total_ffs = 24 + sec.len();
    let mut ffs = vec![0xaa; 16];
    ffs.extend_from_slice(&[
        0,
        0,
        0x07, // DRIVER
        0,
        (total_ffs & 0xff) as u8,
        ((total_ffs >> 8) & 0xff) as u8,
        ((total_ffs >> 16) & 0xff) as u8,
        0xf8,
    ]);
    ffs.extend_from_slice(&sec);
    while !ffs.len().is_multiple_of(8) {
        ffs.push(0xff);
    }

    let hdr_len = 72u16;
    let fv_len = (usize::from(hdr_len) + ffs.len() + 32) as u64;
    let mut hdr = vec![0u8; usize::from(hdr_len)];
    hdr[0x10..0x20].copy_from_slice(&GUID_FFS2);
    hdr[0x20..0x28].copy_from_slice(&fv_len.to_le_bytes());
    hdr[0x28..0x2c].copy_from_slice(b"_FVH");
    hdr[0x30..0x32].copy_from_slice(&hdr_len.to_le_bytes());
    hdr[0x37] = 2;
    let mut sum = 0u16;
    for chunk in hdr.as_chunks::<2>().0 {
        sum = sum.wrapping_add(u16::from_le_bytes(*chunk));
    }
    hdr[0x32..0x34].copy_from_slice(&0u16.wrapping_sub(sum).to_le_bytes());
    let mut fv = hdr;
    fv.extend_from_slice(&ffs);
    fv.resize(fv_len as usize, 0xff);

    let mut cap = vec![0u8; 32];
    cap[0..16].copy_from_slice(&GUID_UEFI_FMP_CAPSULE);
    cap[16..20].copy_from_slice(&32u32.to_le_bytes());
    cap[24..28].copy_from_slice(&((32 + fv.len()) as u32).to_le_bytes());
    cap.extend_from_slice(&fv);
    cap
}

#[test]
fn cli_stdout_and_stderr_have_zero_canary_leaks() {
    let dir = TempDir::new();
    let cap_path = dir.0.join(format!("{MARKER}.cap"));
    std::fs::write(&cap_path, build_canary_uefi_capsule()).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_w-firmware"))
        .arg("--sample")
        .arg(&cap_path)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert!(stdout_str.contains("format=uefi"));
    assert!(stdout_str.contains("str@fo:0x"));
    assert_zero_leaks("w-firmware stdout", &out.stdout);
    assert_zero_leaks("w-firmware stderr", &out.stderr);

    let bad_path = dir.0.join(format!("{MARKER}_bad.fw"));
    std::fs::write(&bad_path, format!("BADFW {MARKER}").as_bytes()).unwrap();
    let bad_out = Command::new(env!("CARGO_BIN_EXE_w-firmware"))
        .arg("--sample")
        .arg(&bad_path)
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    assert_zero_leaks("w-firmware bad stdout", &bad_out.stdout);
    assert_zero_leaks("w-firmware bad stderr", &bad_out.stderr);

    // Absent unblob sidecar returns E_UNSUPPORTED without leaking sample path
    let unblob_out = Command::new(env!("CARGO_BIN_EXE_w-firmware"))
        .arg("--sample")
        .arg(&cap_path)
        .arg("--unblob-bin")
        .arg("/nonexistent/unblob")
        .output()
        .unwrap();
    assert_eq!(unblob_out.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&unblob_out.stderr).contains("E_UNSUPPORTED"));
    assert_zero_leaks("w-firmware unblob stdout", &unblob_out.stdout);
    assert_zero_leaks("w-firmware unblob stderr", &unblob_out.stderr);
}
