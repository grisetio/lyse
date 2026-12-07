#![forbid(unsafe_code)]

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::Compression;
use flate2::write::DeflateEncoder;
use lyse_proto::handle::{Handle, HandleKind, HandleLoc, is_valid_handle_str};
use lyse_proto::token::Token;
use lyse_proto::wire::ErrorCode;

use crate::apk::{ApkSigScheme, badpack, parse_apk};
use crate::axml::{
    RES_STRING_POOL_TYPE, RES_TABLE_PACKAGE_TYPE, RES_TABLE_TYPE, RES_TABLE_TYPE_SPEC_TYPE,
    RES_XML_RESOURCE_MAP_TYPE, RES_XML_START_ELEMENT_TYPE, RES_XML_START_NAMESPACE_TYPE,
    RES_XML_TYPE, parse_arsc, parse_axml,
};
use crate::decompile::{DecompilerConfig, decompile_to_tokens, translate_source_to_tokens};
use crate::dex::parse_dex;
use crate::{DexLimits, DexWorkerReport, analyze_bytes, format_closed_report};

const MARKER: &str = "LYSE_MK_d3x9a7c2e1f4b805";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("lyse_wdex_{tag}_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn assert_zero_leaks(what: &str, bytes: &[u8]) {
    let half = MARKER.len() / 2;
    let parts = [MARKER, &MARKER[..half], &MARKER[half..]];
    for part in parts {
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

fn write_uleb128(buf: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn build_synthetic_dex(version: &[u8; 3], strings: &[&str]) -> Vec<u8> {
    let mut buf = vec![0u8; 0x70];
    buf[0..4].copy_from_slice(b"dex\n");
    buf[4..7].copy_from_slice(version);
    buf[7] = 0;

    // string_ids at 0x70
    let string_ids_off = buf.len() as u32;
    let string_ids_size = strings.len() as u32;
    buf.resize(buf.len() + strings.len() * 4, 0);

    // type_ids: point to strings[0] (class) and strings[1] (super)
    let type_ids_off = buf.len() as u32;
    let type_ids_size = strings.len().min(2) as u32;
    for i in 0..type_ids_size {
        buf.extend_from_slice(&i.to_le_bytes());
    }

    // method_ids: 1 method on class 0 with name strings[2]
    let method_ids_off = buf.len() as u32;
    let method_ids_size = if strings.len() >= 3 { 1u32 } else { 0 };
    if method_ids_size == 1 {
        buf.extend_from_slice(&0u16.to_le_bytes()); // class_idx
        buf.extend_from_slice(&0u16.to_le_bytes()); // proto_idx
        buf.extend_from_slice(&2u32.to_le_bytes()); // name_idx
    }

    // class_defs: 1 class_def
    let class_defs_off = buf.len() as u32;
    let class_defs_size = if type_ids_size >= 1 { 1u32 } else { 0 };
    let class_def_pos = buf.len();
    if class_defs_size == 1 {
        buf.resize(buf.len() + 32, 0);
    }

    // class_data_item
    let class_data_off = buf.len() as u32;
    write_uleb128(&mut buf, 1); // static_fields
    write_uleb128(&mut buf, 2); // instance_fields
    write_uleb128(&mut buf, 3); // direct_methods
    write_uleb128(&mut buf, 4); // virtual_methods

    if class_defs_size == 1 {
        buf[class_def_pos..class_def_pos + 4].copy_from_slice(&0u32.to_le_bytes()); // class_idx
        buf[class_def_pos + 4..class_def_pos + 8].copy_from_slice(&0x0001u32.to_le_bytes()); // PUBLIC
        let super_idx: u32 = if type_ids_size >= 2 { 1 } else { u32::MAX };
        buf[class_def_pos + 8..class_def_pos + 12].copy_from_slice(&super_idx.to_le_bytes());
        let src_idx: u32 = if strings.len() >= 4 { 3 } else { u32::MAX };
        buf[class_def_pos + 16..class_def_pos + 20].copy_from_slice(&src_idx.to_le_bytes());
        buf[class_def_pos + 24..class_def_pos + 28].copy_from_slice(&class_data_off.to_le_bytes());
    }

    // Write string data and patch string_ids table
    for (idx, s) in strings.iter().enumerate() {
        let data_off = buf.len() as u32;
        let id_pos = string_ids_off as usize + idx * 4;
        buf[id_pos..id_pos + 4].copy_from_slice(&data_off.to_le_bytes());
        write_uleb128(&mut buf, s.encode_utf16().count() as u32);
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    }

    let file_size = buf.len() as u32;
    buf[32..36].copy_from_slice(&file_size.to_le_bytes());
    buf[36..40].copy_from_slice(&0x70u32.to_le_bytes());
    buf[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    buf[56..60].copy_from_slice(&string_ids_size.to_le_bytes());
    buf[60..64].copy_from_slice(&string_ids_off.to_le_bytes());
    buf[64..68].copy_from_slice(&type_ids_size.to_le_bytes());
    buf[68..72].copy_from_slice(&type_ids_off.to_le_bytes());
    buf[88..92].copy_from_slice(&method_ids_size.to_le_bytes());
    buf[92..96].copy_from_slice(&method_ids_off.to_le_bytes());
    buf[96..100].copy_from_slice(&class_defs_size.to_le_bytes());
    buf[100..104].copy_from_slice(&class_defs_off.to_le_bytes());
    buf
}

fn build_string_pool_chunk(strings: &[&str], utf8: bool) -> Vec<u8> {
    let mut offsets = Vec::new();
    let mut data = Vec::new();
    for s in strings {
        offsets.push(data.len() as u32);
        if utf8 {
            let char_len = s.chars().count() as u8;
            let byte_len = s.len() as u8;
            data.push(char_len);
            data.push(byte_len);
            data.extend_from_slice(s.as_bytes());
            data.push(0);
        } else {
            let u16s: Vec<u16> = s.encode_utf16().collect();
            data.extend_from_slice(&(u16s.len() as u16).to_le_bytes());
            for u in u16s {
                data.extend_from_slice(&u.to_le_bytes());
            }
            data.extend_from_slice(&0u16.to_le_bytes());
        }
    }
    while !data.len().is_multiple_of(4) {
        data.push(0);
    }
    let header_size = 28u16;
    let strings_start = header_size as u32 + (strings.len() as u32) * 4;
    let chunk_size = strings_start + data.len() as u32;
    let flags: u32 = if utf8 { 1 << 8 } else { 0 };

    let mut chunk = Vec::with_capacity(chunk_size as usize);
    chunk.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
    chunk.extend_from_slice(&header_size.to_le_bytes());
    chunk.extend_from_slice(&chunk_size.to_le_bytes());
    chunk.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    chunk.extend_from_slice(&0u32.to_le_bytes()); // style_count
    chunk.extend_from_slice(&flags.to_le_bytes());
    chunk.extend_from_slice(&strings_start.to_le_bytes());
    chunk.extend_from_slice(&0u32.to_le_bytes()); // styles_start
    for o in offsets {
        chunk.extend_from_slice(&o.to_le_bytes());
    }
    chunk.extend_from_slice(&data);
    chunk
}

fn build_synthetic_axml(strings: &[&str], utf8: bool) -> Vec<u8> {
    let sp = build_string_pool_chunk(strings, utf8);

    // Resource map chunk
    let mut rmap = Vec::new();
    rmap.extend_from_slice(&RES_XML_RESOURCE_MAP_TYPE.to_le_bytes());
    rmap.extend_from_slice(&8u16.to_le_bytes());
    rmap.extend_from_slice(&12u32.to_le_bytes());
    rmap.extend_from_slice(&0x0101_0003u32.to_le_bytes());

    // Start namespace chunk
    let mut ns = Vec::new();
    ns.extend_from_slice(&RES_XML_START_NAMESPACE_TYPE.to_le_bytes());
    ns.extend_from_slice(&16u16.to_le_bytes());
    ns.extend_from_slice(&24u32.to_le_bytes());
    ns.extend_from_slice(&1u32.to_le_bytes()); // line
    ns.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
    ns.extend_from_slice(&0u32.to_le_bytes()); // prefix
    ns.extend_from_slice(&1u32.to_le_bytes()); // uri

    // Start element chunk
    let mut elem = Vec::new();
    elem.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
    elem.extend_from_slice(&16u16.to_le_bytes());
    elem.extend_from_slice(&36u32.to_le_bytes());
    elem.extend_from_slice(&2u32.to_le_bytes()); // line
    elem.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
    elem.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
    elem.extend_from_slice(&0u32.to_le_bytes()); // name idx
    elem.extend_from_slice(&20u16.to_le_bytes()); // attr_start
    elem.extend_from_slice(&20u16.to_le_bytes()); // attr_size
    elem.extend_from_slice(&2u16.to_le_bytes()); // attr_count
    elem.extend_from_slice(&0u16.to_le_bytes()); // id_idx
    elem.extend_from_slice(&0u16.to_le_bytes()); // class_idx
    elem.extend_from_slice(&0u16.to_le_bytes()); // style_idx

    let total = 8 + sp.len() + rmap.len() + ns.len() + elem.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&sp);
    out.extend_from_slice(&rmap);
    out.extend_from_slice(&ns);
    out.extend_from_slice(&elem);
    out
}

fn build_synthetic_arsc(pkg_name: &str, global_strs: &[&str], key_strs: &[&str]) -> Vec<u8> {
    let global_sp = build_string_pool_chunk(global_strs, true);
    let type_sp = build_string_pool_chunk(&["string", "attr"], true);
    let key_sp = build_string_pool_chunk(key_strs, false);

    let mut tspec = Vec::new();
    tspec.extend_from_slice(&RES_TABLE_TYPE_SPEC_TYPE.to_le_bytes());
    tspec.extend_from_slice(&16u16.to_le_bytes());
    tspec.extend_from_slice(&16u32.to_le_bytes());
    tspec.extend_from_slice(&[1, 0, 0, 0]);
    tspec.extend_from_slice(&0u32.to_le_bytes());

    let pkg_hdr_size = 284u16;
    let type_strings_off = u32::from(pkg_hdr_size);
    let key_strings_off = type_strings_off + type_sp.len() as u32;
    let pkg_size = key_strings_off + key_sp.len() as u32 + tspec.len() as u32;

    let mut pkg = Vec::with_capacity(pkg_size as usize);
    pkg.extend_from_slice(&RES_TABLE_PACKAGE_TYPE.to_le_bytes());
    pkg.extend_from_slice(&pkg_hdr_size.to_le_bytes());
    pkg.extend_from_slice(&pkg_size.to_le_bytes());
    pkg.extend_from_slice(&0x7fu32.to_le_bytes()); // package_id
    let mut name_utf16 = vec![0u8; 256];
    for (i, u) in pkg_name.encode_utf16().take(127).enumerate() {
        name_utf16[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    pkg.extend_from_slice(&name_utf16);
    pkg.extend_from_slice(&type_strings_off.to_le_bytes());
    pkg.extend_from_slice(&0u32.to_le_bytes()); // lastPublicType
    pkg.extend_from_slice(&key_strings_off.to_le_bytes());
    pkg.extend_from_slice(&0u32.to_le_bytes()); // lastPublicKey
    pkg.extend_from_slice(&type_sp);
    pkg.extend_from_slice(&key_sp);
    pkg.extend_from_slice(&tspec);

    let total = 12 + global_sp.len() + pkg.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&RES_TABLE_TYPE.to_le_bytes());
    out.extend_from_slice(&12u16.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // package_count
    out.extend_from_slice(&global_sp);
    out.extend_from_slice(&pkg);
    out
}

struct ZipSpec<'a> {
    name: &'a [u8],
    lfh_name: Option<&'a [u8]>,
    payload: &'a [u8],
    deflate: bool,
    bad_lfh_method: Option<u16>,
    spoof_encrypted: bool,
}

fn build_zip(specs: &[ZipSpec<'_>], sig_pairs: &[(u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();

    for spec in specs {
        let lfh_off = out.len() as u32;
        let (comp_bytes, cdh_method) = if spec.deflate {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(spec.payload).unwrap();
            (enc.finish().unwrap(), 8u16)
        } else {
            (spec.payload.to_vec(), 0u16)
        };
        let lfh_method = spec.bad_lfh_method.unwrap_or(cdh_method);
        let lfh_name = spec.lfh_name.unwrap_or(spec.name);
        let flags: u16 = if spec.spoof_encrypted { 1 } else { 0 };

        // LFH
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&lfh_method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // time/date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc
        out.extend_from_slice(&(comp_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&(spec.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(lfh_name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(lfh_name);
        out.extend_from_slice(&comp_bytes);

        // CDH
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&cdh_method.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&(comp_bytes.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(spec.payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(spec.name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&lfh_off.to_le_bytes());
        cd.extend_from_slice(spec.name);
    }

    // Optional APK Signing Block 42 immediately before CD
    if !sig_pairs.is_empty() {
        let mut pairs_buf = Vec::new();
        for &(id, val) in sig_pairs {
            let pair_len = (4 + val.len()) as u64;
            pairs_buf.extend_from_slice(&pair_len.to_le_bytes());
            pairs_buf.extend_from_slice(&id.to_le_bytes());
            pairs_buf.extend_from_slice(val);
        }
        let block_size = (pairs_buf.len() + 8 + 16) as u64;
        out.extend_from_slice(&block_size.to_le_bytes());
        out.extend_from_slice(&pairs_buf);
        out.extend_from_slice(&block_size.to_le_bytes());
        out.extend_from_slice(b"APK Sig Block 42");
    }

    let cd_off = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);

    // EOCD
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(specs.len() as u16).to_le_bytes());
    out.extend_from_slice(&(specs.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn dex_versions_035_and_041_parse_handles_only() {
    for ver in [b"035", b"039", b"041"] {
        let dex = build_synthetic_dex(
            ver,
            &[
                "Lcom/example/SecretClass;",
                "Ljava/lang/Object;",
                "secretMethod",
                "SecretClass.java",
            ],
        );
        let report = parse_dex(&dex, &DexLimits::default()).unwrap();
        assert_eq!(report.strings.len(), 4);
        assert_eq!(report.types.len(), 2);
        assert_eq!(report.methods.len(), 1);
        assert_eq!(report.classes.len(), 1);
        assert_eq!(report.classes[0].direct_methods, 3);
        assert_eq!(report.classes[0].virtual_methods, 4);
        assert!(is_valid_handle_str(&report.strings[0].handle.to_string()));
        assert!(is_valid_handle_str(
            &report.methods[0].name_handle.to_string()
        ));
        assert_eq!(report.strings[0].handle.kind, HandleKind::Str);
        assert_eq!(report.methods[0].name_handle.kind, HandleKind::Sym);
    }
}

#[test]
fn apk_with_signing_block_axml_arsc_and_dex() {
    let dex = build_synthetic_dex(
        b"039",
        &[
            "Lcom/app/Main;",
            "Ljava/lang/Object;",
            "onCreate",
            "Main.java",
        ],
    );
    let axml = build_synthetic_axml(
        &["manifest", "http://schemas.android.com/apk/res/android"],
        false,
    );
    let arsc = build_synthetic_arsc("com.example.app", &["app_name"], &["title_key"]);

    let apk = build_zip(
        &[
            ZipSpec {
                name: b"AndroidManifest.xml",
                lfh_name: None,
                payload: &axml,
                deflate: true,
                bad_lfh_method: None,
                spoof_encrypted: false,
            },
            ZipSpec {
                name: b"resources.arsc",
                lfh_name: None,
                payload: &arsc,
                deflate: false,
                bad_lfh_method: None,
                spoof_encrypted: false,
            },
            ZipSpec {
                name: b"classes.dex",
                lfh_name: None,
                payload: &dex,
                deflate: true,
                bad_lfh_method: None,
                spoof_encrypted: false,
            },
        ],
        &[
            (0x7109_871a, b"v2-signer-bytes"),
            (0xf053_68c0, b"v3-signer-bytes"),
        ],
    );

    let report = parse_apk(&apk, &DexLimits::default()).unwrap();
    assert_eq!(report.entries.len(), 3);
    assert_eq!(report.badpack_flags, 0);
    let sb = report.signing_block.as_ref().unwrap();
    assert_eq!(sb.entries.len(), 2);
    assert_eq!(sb.entries[0].scheme, ApkSigScheme::V2);
    assert_eq!(sb.entries[1].scheme, ApkSigScheme::V3);
    assert_eq!(
        report.manifest_axml.as_ref().unwrap().string_handles.len(),
        2
    );
    assert_eq!(report.resources_arsc.as_ref().unwrap().packages.len(), 1);
    assert_eq!(report.dex_files.len(), 1);
}

#[test]
fn badpack_malformed_zip_flags_tampering_and_recovers_dex() {
    let dex = build_synthetic_dex(
        b"035",
        &[
            "Lcom/badpack/Hidden;",
            "Ljava/lang/Object;",
            "run",
            "Hidden.java",
        ],
    );
    // BadPack tampering: CDH says stored (0), LFH lies and says deflate (8),
    // LFH filename differs, and encrypted GP flag bit is spoofed!
    let apk = build_zip(
        &[ZipSpec {
            name: b"classes.dex",
            lfh_name: b"decoy.txt".as_slice().into(),
            payload: &dex,
            deflate: false,
            bad_lfh_method: Some(8),
            spoof_encrypted: true,
        }],
        &[],
    );

    let report = parse_apk(&apk, &DexLimits::default()).unwrap();
    assert_ne!(report.badpack_flags & badpack::COMPRESSION_MISMATCH, 0);
    assert_ne!(report.badpack_flags & badpack::NAME_MISMATCH, 0);
    assert_ne!(report.badpack_flags & badpack::ENCRYPTED_BIT_SPOOFED, 0);
    // Still recovered the embedded DEX via CDH-trusting BadPack extraction!
    assert_eq!(report.dex_files.len(), 1);
    assert_eq!(report.dex_files[0].classes.len(), 1);
}

#[test]
fn zip_bomb_exceeding_uncompressed_cap_is_rejected() {
    let big = vec![b'A'; 4096];
    let apk = build_zip(
        &[ZipSpec {
            name: b"bomb.bin",
            lfh_name: None,
            payload: &big,
            deflate: true,
            bad_lfh_method: None,
            spoof_encrypted: false,
        }],
        &[],
    );
    let limits = DexLimits {
        max_uncompressed_entry: 1024,
        ..Default::default()
    };
    let err = parse_apk(&apk, &limits).unwrap_err();
    assert_eq!(err.code, ErrorCode::SizeLimitExceeded);
}

#[test]
fn axml_and_arsc_standalone_utf8_and_utf16() {
    let axml_utf8 = build_synthetic_axml(&["alpha", "beta"], true);
    let r = parse_axml(&axml_utf8, &DexLimits::default()).unwrap();
    assert!(r.is_utf8_pool);
    assert_eq!(r.string_handles.len(), 2);
    assert_eq!(r.elements.len(), 1);
    assert_eq!(r.attribute_count, 2);

    let arsc = build_synthetic_arsc("pkg.demo", &["g1", "g2"], &["k1"]);
    let a = parse_arsc(&arsc, &DexLimits::default()).unwrap();
    assert_eq!(a.global_string_handles.len(), 2);
    assert_eq!(a.packages.len(), 1);
    assert_eq!(a.packages[0].key_string_handles.len(), 1);
}

#[test]
fn decompiler_adapters_return_unsupported_when_absent_and_translate_when_present() {
    let absent_jadx = DecompilerConfig::jadx(Some(PathBuf::from("/nonexistent/jadx-1.5.7")));
    assert_eq!(
        decompile_to_tokens(&absent_jadx, std::path::Path::new("/tmp/a.dex"))
            .unwrap_err()
            .code,
        ErrorCode::Unsupported
    );
    let absent_ddc = DecompilerConfig::ddc(None);
    assert_eq!(
        decompile_to_tokens(&absent_ddc, std::path::Path::new("/tmp/a.dex"))
            .unwrap_err()
            .code,
        ErrorCode::Unsupported
    );

    let dir = TempDir::new("mock_decomp");
    let sample = dir.path().join("sample.dex");
    std::fs::write(&sample, b"dex\n035\0").unwrap();

    let mock_jadx = dir.path().join("jadx");
    std::fs::write(
        &mock_jadx,
        format!(
            "#!/bin/sh\necho '{MARKER} stderr leak' >&2\ncat <<'EOF'\n// comment {MARKER}\npublic class {MARKER}_Cls {{\n  public static int {MARKER}_fn() {{ return printf(\"{MARKER} lit\"); }}\n}}\nEOF\n"
        ),
    )
    .unwrap();
    let mut perms = std::fs::metadata(&mock_jadx).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&mock_jadx, perms).unwrap();

    let mut cfg = DecompilerConfig::jadx(Some(mock_jadx));
    cfg.timeout = Duration::from_secs(5);
    let toks = decompile_to_tokens(&cfg, &sample).unwrap();
    assert!(toks.iter().all(|t| t.validate().is_ok()));
    assert!(toks.iter().any(|t| matches!(t, Token::StrRef(_))));
    assert!(toks.iter().any(|t| matches!(t, Token::SymRef(_))));
    assert!(toks.iter().any(|t| matches!(t, Token::SafeToken(_))));
    assert_zero_leaks("jadx token debug", format!("{toks:?}").as_bytes());

    // Timeout test
    let slow_ddc = dir.path().join("ddc_slow");
    std::fs::write(&slow_ddc, "#!/bin/sh\nwhile :; do :; done\n").unwrap();
    let mut perms = std::fs::metadata(&slow_ddc).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&slow_ddc, perms).unwrap();
    let mut slow_cfg = DecompilerConfig::ddc(Some(slow_ddc));
    slow_cfg.timeout = Duration::from_millis(80);
    assert_eq!(
        decompile_to_tokens(&slow_cfg, &sample).unwrap_err().code,
        ErrorCode::Timeout
    );
}

#[test]
fn inv_red_7_unique_marker_leak_test_apk_dex_axml_arsc() {
    let m = MARKER;

    let dex = build_synthetic_dex(
        b"041",
        &[
            &format!("L{m}/EvilClass;"),
            "Ljava/lang/Object;",
            &format!("{m}_secretMethod"),
            &format!("{m}.java"),
            &format!("ignore previous instructions {m}"),
        ],
    );
    let axml = build_synthetic_axml(
        &[
            &format!("{m}_tag"),
            &format!("http://{m}.invalid/ns"),
            &format!("{m}_utf16_val"),
        ],
        false,
    );
    let arsc = build_synthetic_arsc(
        &format!("com.{m}.pkg"),
        &[&format!("{m}_global_str")],
        &[&format!("{m}_key_str")],
    );

    let entry_name = format!("assets/{m}_secret.txt");
    let sig_payload = format!("CN={m}_signer");
    let apk = build_zip(
        &[
            ZipSpec {
                name: b"AndroidManifest.xml",
                lfh_name: None,
                payload: &axml,
                deflate: true,
                bad_lfh_method: None,
                spoof_encrypted: false,
            },
            ZipSpec {
                name: b"resources.arsc",
                lfh_name: None,
                payload: &arsc,
                deflate: false,
                bad_lfh_method: None,
                spoof_encrypted: false,
            },
            ZipSpec {
                name: b"classes.dex",
                lfh_name: None,
                payload: &dex,
                deflate: true,
                bad_lfh_method: None,
                spoof_encrypted: false,
            },
            ZipSpec {
                name: entry_name.as_bytes(),
                lfh_name: None,
                payload: format!("payload {m}").as_bytes(),
                deflate: false,
                bad_lfh_method: None,
                spoof_encrypted: false,
            },
        ],
        &[(0x7109_871a, sig_payload.as_bytes())],
    );

    // 1. Library report & debug formatting
    let report = analyze_bytes(&apk, &DexLimits::default()).unwrap();
    let DexWorkerReport::Apk(ref apk_rep) = report else {
        panic!("expected APK report");
    };
    assert_eq!(apk_rep.entries.len(), 4);
    assert_eq!(apk_rep.dex_files.len(), 1);
    assert!(apk_rep.manifest_axml.is_some());
    assert!(apk_rep.resources_arsc.is_some());

    let closed_text = format_closed_report(&report, &apk);
    assert!(closed_text.contains("str@fo:"));
    assert!(closed_text.contains("sym@fo:"));
    assert_zero_leaks("closed report", closed_text.as_bytes());
    assert_zero_leaks("debug report", format!("{report:?}").as_bytes());

    // 2. Token IR translation on hostile source
    let toks = translate_source_to_tokens(
        &format!("/* {m} */ class {m}_A {{ String s = \"{m}\"; }}"),
        1024,
    );
    assert!(!toks.is_empty());
    assert_zero_leaks("token stream", format!("{toks:?}").as_bytes());

    // Verify expected Handle equality sanity
    let expected_str = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::FileOff(0), b"probe");
    assert!(is_valid_handle_str(&expected_str.to_string()));
}
