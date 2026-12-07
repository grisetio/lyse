#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const MARKER: &str = "LYSE_MK_d0tn3t8c2b7a1f49";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "lyse_wdotnet_cli_{}_{nanos}",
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

fn build_canary_dotnet_pe() -> Vec<u8> {
    let mut strings_heap = vec![0u8];
    let mut add_str = |s: &str| -> u16 {
        let off = strings_heap.len() as u16;
        strings_heap.extend_from_slice(s.as_bytes());
        strings_heap.push(0);
        off
    };
    let mod_i = add_str(&format!("{MARKER}.dll"));
    let td_name = add_str(&format!("{MARKER}_Type"));
    let td_ns = add_str(&format!("{MARKER}_NS"));
    while !strings_heap.len().is_multiple_of(4) {
        strings_heap.push(0);
    }

    let mut us_heap = vec![0u8];
    let utf16: Vec<u8> = format!("secret {MARKER}")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    us_heap.push((utf16.len() + 1) as u8);
    us_heap.extend_from_slice(&utf16);
    us_heap.push(1);
    while !us_heap.len().is_multiple_of(4) {
        us_heap.push(0);
    }

    let valid_mask: u64 = (1 << 0x00) | (1 << 0x02);
    let mut tables = Vec::new();
    tables.extend_from_slice(&0u32.to_le_bytes());
    tables.extend_from_slice(&[2, 0, 0, 1]);
    tables.extend_from_slice(&valid_mask.to_le_bytes());
    tables.extend_from_slice(&0u64.to_le_bytes());
    tables.extend_from_slice(&1u32.to_le_bytes());
    tables.extend_from_slice(&1u32.to_le_bytes());
    // Module row
    tables.extend_from_slice(&0u16.to_le_bytes());
    tables.extend_from_slice(&mod_i.to_le_bytes());
    tables.extend_from_slice(&[0; 6]);
    // TypeDef row
    tables.extend_from_slice(&1u32.to_le_bytes());
    tables.extend_from_slice(&td_name.to_le_bytes());
    tables.extend_from_slice(&td_ns.to_le_bytes());
    tables.extend_from_slice(&[0; 6]);
    while !tables.len().is_multiple_of(4) {
        tables.push(0);
    }

    let mut ver = format!("v4.{MARKER}").into_bytes();
    ver.push(0);
    while !ver.len().is_multiple_of(4) {
        ver.push(0);
    }

    let streams: [(&[u8], &[u8]); 3] = [
        (b"#~", &tables),
        (b"#Strings", &strings_heap),
        (b"#US", &us_heap),
    ];
    let mut hdr_len = 16 + ver.len() + 4;
    for (n, _) in streams {
        hdr_len += 8 + ((n.len() + 4) & !3);
    }
    let mut meta = Vec::new();
    meta.extend_from_slice(&0x424a_5342u32.to_le_bytes());
    meta.extend_from_slice(&1u16.to_le_bytes());
    meta.extend_from_slice(&1u16.to_le_bytes());
    meta.extend_from_slice(&0u32.to_le_bytes());
    meta.extend_from_slice(&(ver.len() as u32).to_le_bytes());
    meta.extend_from_slice(&ver);
    meta.extend_from_slice(&0u16.to_le_bytes());
    meta.extend_from_slice(&(streams.len() as u16).to_le_bytes());
    let mut off = hdr_len as u32;
    for (n, p) in streams {
        meta.extend_from_slice(&off.to_le_bytes());
        meta.extend_from_slice(&(p.len() as u32).to_le_bytes());
        meta.extend_from_slice(n);
        let al = (n.len() + 4) & !3;
        meta.resize(meta.len() + (al - n.len()), 0);
        off += p.len() as u32;
    }
    for (_, p) in streams {
        meta.extend_from_slice(p);
    }

    let text_rva: u32 = 0x2000;
    let mut text = vec![0u8; 0x80];
    text[0..4].copy_from_slice(&72u32.to_le_bytes());
    text[4..6].copy_from_slice(&2u16.to_le_bytes());
    text[6..8].copy_from_slice(&5u16.to_le_bytes());
    text[8..12].copy_from_slice(&(text_rva + 0x80).to_le_bytes());
    text[12..16].copy_from_slice(&(meta.len() as u32).to_le_bytes());
    text[16..20].copy_from_slice(&1u32.to_le_bytes());
    text.extend_from_slice(&meta);
    while !text.len().is_multiple_of(0x200) {
        text.push(0);
    }

    let mut pe = vec![0u8; 0x200];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    pe[0x96..0x98].copy_from_slice(&0x22u16.to_le_bytes());
    let opt = 0x98;
    pe[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
    pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 36..opt + 40].copy_from_slice(&0x0200u32.to_le_bytes());
    let img_sz = text_rva + ((text.len() as u32 + 0xfff) & !0xfff);
    pe[opt + 56..opt + 60].copy_from_slice(&img_sz.to_le_bytes());
    pe[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
    pe[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
    pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let clr = opt + 112 + 14 * 8;
    pe[clr..clr + 4].copy_from_slice(&text_rva.to_le_bytes());
    pe[clr + 4..clr + 8].copy_from_slice(&72u32.to_le_bytes());
    let sec = opt + 240;
    pe[sec..sec + 5].copy_from_slice(b".text");
    pe[sec + 8..sec + 12].copy_from_slice(&(text.len() as u32).to_le_bytes());
    pe[sec + 12..sec + 16].copy_from_slice(&text_rva.to_le_bytes());
    pe[sec + 16..sec + 20].copy_from_slice(&(text.len() as u32).to_le_bytes());
    pe[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    pe.extend_from_slice(&text);
    pe
}

#[test]
fn cli_stdout_and_stderr_have_zero_canary_leaks() {
    let dir = TempDir::new();
    let pe_path = dir.0.join(format!("{MARKER}.dll"));
    std::fs::write(&pe_path, build_canary_dotnet_pe()).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_w-dotnet"))
        .arg("--sample")
        .arg(&pe_path)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert!(stdout_str.contains("str@us:0x"));
    assert!(stdout_str.contains("sym@fo:0x"));
    assert_zero_leaks("w-dotnet stdout", &out.stdout);
    assert_zero_leaks("w-dotnet stderr", &out.stderr);

    let bad_path = dir.0.join(format!("{MARKER}_bad.dll"));
    std::fs::write(&bad_path, format!("NOTAPE {MARKER}").as_bytes()).unwrap();
    let bad_out = Command::new(env!("CARGO_BIN_EXE_w-dotnet"))
        .arg("--sample")
        .arg(&bad_path)
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    assert_zero_leaks("w-dotnet bad stdout", &bad_out.stdout);
    assert_zero_leaks("w-dotnet bad stderr", &bad_out.stderr);

    let decomp_out = Command::new(env!("CARGO_BIN_EXE_w-dotnet"))
        .arg("--sample")
        .arg(&pe_path)
        .arg("--decompile")
        .output()
        .unwrap();
    assert_eq!(decomp_out.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&decomp_out.stderr).contains("E_UNSUPPORTED"));
    assert_zero_leaks("w-dotnet decomp stdout", &decomp_out.stdout);
    assert_zero_leaks("w-dotnet decomp stderr", &decomp_out.stderr);
}
