#![forbid(unsafe_code)]

//! Zone 2A APK wire mode: `MobileContainerFacts`, native `.so` slice discovery and
//! chunked extraction, non-APK fallthrough, hostile entries, and INV-RED canary checks.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::Compression;
use flate2::write::DeflateEncoder;
use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::handle::HandleKind;
use lyse_proto::hash::sha256;
use lyse_proto::id::{BinarySha256, SliceSha256};
use lyse_proto::wire::{
    ContainerKind, ErrorCode, MAX_FRAME_LEN, MobileContainerFacts, TypedError, WireCodec,
    WorkerRequest, WorkerResponse,
};
use w_dex::DexLimits;
use w_dex::apk::{extract_apk_slice_chunk, inspect_apk_facts, signing_scheme};
use w_dex::axml::{RES_STRING_POOL_TYPE, RES_XML_START_ELEMENT_TYPE, RES_XML_TYPE};
use w_dex::handle_wire_request;

const CANARY: &str = "CANARY_APK_SECRET_991122";

const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

// ---------------------------------------------------------------------------
// Synthetic sample builders
// ---------------------------------------------------------------------------

/// Minimal 64-bit little-endian ELF shared object header followed by `body_len` bytes.
fn build_elf(machine: u16, body_len: usize, seed: u8) -> Vec<u8> {
    let mut h = vec![0u8; 64];
    h[..4].copy_from_slice(b"\x7fELF");
    h[4] = 2; // ELFCLASS64
    h[5] = 1; // ELFDATA2LSB
    h[6] = 1; // EV_CURRENT
    h[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    h[18..20].copy_from_slice(&machine.to_le_bytes());
    h[20..24].copy_from_slice(&1u32.to_le_bytes());
    h[52..54].copy_from_slice(&64u16.to_le_bytes());
    h.extend((0..body_len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) ^ (i >> 7) as u8));
    h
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

/// DEX 041 with one class (`class_desc`), one method (`method_name`), and extra strings.
fn build_dex(class_desc: &str, method_name: &str, extra: &[&str]) -> Vec<u8> {
    let mut strings = vec![class_desc, "Ljava/lang/Object;", method_name];
    strings.extend_from_slice(extra);
    let mut buf = vec![0u8; 0x70];
    buf[0..8].copy_from_slice(b"dex\n041\0");
    let string_ids_off = buf.len() as u32;
    buf.resize(buf.len() + strings.len() * 4, 0);
    let type_ids_off = buf.len() as u32;
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes());
    let method_ids_off = buf.len() as u32;
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&2u32.to_le_bytes());
    let class_defs_off = buf.len() as u32;
    let cpos = buf.len();
    buf.resize(buf.len() + 32, 0);
    buf[cpos..cpos + 4].copy_from_slice(&0u32.to_le_bytes());
    buf[cpos + 4..cpos + 8].copy_from_slice(&1u32.to_le_bytes());
    buf[cpos + 8..cpos + 12].copy_from_slice(&1u32.to_le_bytes());
    buf[cpos + 16..cpos + 20].copy_from_slice(&u32::MAX.to_le_bytes());

    for (idx, s) in strings.iter().enumerate() {
        let off = buf.len() as u32;
        let slot = string_ids_off as usize + idx * 4;
        buf[slot..slot + 4].copy_from_slice(&off.to_le_bytes());
        write_uleb128(&mut buf, s.len() as u32);
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    }
    let fsize = buf.len() as u32;
    buf[32..36].copy_from_slice(&fsize.to_le_bytes());
    buf[36..40].copy_from_slice(&0x70u32.to_le_bytes());
    buf[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    buf[56..60].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    buf[60..64].copy_from_slice(&string_ids_off.to_le_bytes());
    buf[64..68].copy_from_slice(&2u32.to_le_bytes());
    buf[68..72].copy_from_slice(&type_ids_off.to_le_bytes());
    buf[88..92].copy_from_slice(&1u32.to_le_bytes());
    buf[92..96].copy_from_slice(&method_ids_off.to_le_bytes());
    buf[96..100].copy_from_slice(&1u32.to_le_bytes());
    buf[100..104].copy_from_slice(&class_defs_off.to_le_bytes());
    buf
}

fn build_string_pool(strings: &[&str], utf8: bool) -> Vec<u8> {
    let mut offsets = Vec::new();
    let mut data = Vec::new();
    for s in strings {
        offsets.push(data.len() as u32);
        if utf8 {
            data.push(s.chars().count() as u8);
            data.push(s.len() as u8);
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
    while data.len() % 4 != 0 {
        data.push(0);
    }
    let header_size = 28u16;
    let strings_start = u32::from(header_size) + strings.len() as u32 * 4;
    let chunk_size = strings_start + data.len() as u32;
    let flags: u32 = if utf8 { 1 << 8 } else { 0 };
    let mut chunk = Vec::new();
    chunk.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
    chunk.extend_from_slice(&header_size.to_le_bytes());
    chunk.extend_from_slice(&chunk_size.to_le_bytes());
    chunk.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    chunk.extend_from_slice(&0u32.to_le_bytes());
    chunk.extend_from_slice(&flags.to_le_bytes());
    chunk.extend_from_slice(&strings_start.to_le_bytes());
    chunk.extend_from_slice(&0u32.to_le_bytes());
    for o in offsets {
        chunk.extend_from_slice(&o.to_le_bytes());
    }
    chunk.extend_from_slice(&data);
    chunk
}

/// AXML document with string pool `strings` and one start element per entry of
/// `element_names` (indices into `strings`).
fn build_axml(strings: &[&str], element_names: &[u32], utf8: bool) -> Vec<u8> {
    let mut body = build_string_pool(strings, utf8);
    for (line, &name_idx) in element_names.iter().enumerate() {
        body.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
        body.extend_from_slice(&16u16.to_le_bytes());
        body.extend_from_slice(&36u32.to_le_bytes());
        body.extend_from_slice(&(line as u32 + 1).to_le_bytes());
        body.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
        body.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
        body.extend_from_slice(&name_idx.to_le_bytes());
        body.extend_from_slice(&20u16.to_le_bytes()); // attr_start
        body.extend_from_slice(&20u16.to_le_bytes()); // attr_size
        body.extend_from_slice(&0u16.to_le_bytes()); // attr_count
        body.extend_from_slice(&[0u8; 6]); // id/class/style idx
    }
    let mut out = Vec::new();
    out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32 + 8).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// Manifest with 2 permissions and 2 components; extra strings go into the pool.
fn build_manifest(extra: &[&str], utf8: bool) -> Vec<u8> {
    let mut strings = vec![
        "manifest",
        "uses-permission",
        "application",
        "activity",
        "service",
        "uses-permission-sdk-23",
    ];
    strings.extend_from_slice(extra);
    build_axml(&strings, &[0, 1, 5, 2, 3, 4], utf8)
}

struct Entry<'a> {
    name: &'a [u8],
    payload: &'a [u8],
    deflate: bool,
}

fn entry<'a>(name: &'a str, payload: &'a [u8], deflate: bool) -> Entry<'a> {
    Entry {
        name: name.as_bytes(),
        payload,
        deflate,
    }
}

fn build_zip(entries: &[Entry<'_>], sig_ids: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for e in entries {
        let lfh_off = out.len() as u32;
        let (comp, method) = if e.deflate {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(e.payload).unwrap();
            (enc.finish().unwrap(), 8u16)
        } else {
            (e.payload.to_vec(), 0u16)
        };
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&(e.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(e.name);
        out.extend_from_slice(&comp);

        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(e.payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&[0u8; 12]); // extra, comment, disk, int attr, ext attr
        cd.extend_from_slice(&lfh_off.to_le_bytes());
        cd.extend_from_slice(e.name);
    }
    if !sig_ids.is_empty() {
        let mut pairs = Vec::new();
        for &id in sig_ids {
            pairs.extend_from_slice(&12u64.to_le_bytes());
            pairs.extend_from_slice(&id.to_le_bytes());
            pairs.extend_from_slice(b"sigdata!");
        }
        let block_size = (pairs.len() + 24) as u64;
        out.extend_from_slice(&block_size.to_le_bytes());
        out.extend_from_slice(&pairs);
        out.extend_from_slice(&block_size.to_le_bytes());
        out.extend_from_slice(b"APK Sig Block 42");
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Synthetic APK plus the expected native slices `(entry_index, format, bytes)`.
struct DemoApk {
    bytes: Vec<u8>,
    slices: Vec<(u32, TargetFormatIsa, Vec<u8>)>,
    dex_index: u32,
    traversal_index: u32,
    fake_so_index: u32,
    mislabeled_index: u32,
}

fn demo_apk() -> DemoApk {
    let manifest = build_manifest(&["com.example.demo"], false);
    let dex = build_dex("Lcom/example/Demo;", "run", &[]);
    let x86 = build_elf(EM_X86_64, 6000, 3);
    let arm_stored = build_elf(EM_AARCH64, 5000, 7);
    let arm_deflated = build_elf(EM_AARCH64, 9000, 11);
    let x86_in_arm_dir = build_elf(EM_X86_64, 100, 13);
    let traversal = build_elf(EM_AARCH64, 100, 17);
    let fake = b"MZ not an elf, padded to look like a header ............................".to_vec();
    let bytes = build_zip(
        &[
            entry("AndroidManifest.xml", &manifest, true), // 0
            entry("classes.dex", &dex, true),              // 1
            entry("lib/x86_64/libdemo.so", &x86, true),    // 2
            entry("assets/readme.txt", b"hello", false),   // 3
            entry("lib/arm64-v8a/libdemo.so", &arm_stored, false), // 4
            entry("lib/arm64-v8a/../../evil.so", &traversal, false), // 5
            entry("lib/arm64-v8a/libfake.so", &fake, false), // 6
            entry("lib/arm64-v8a/libz.so", &arm_deflated, true), // 7
            entry("lib/arm64-v8a/libwrong.so", &x86_in_arm_dir, false), // 8
            entry("lib/armeabi-v7a/libdemo.so", &arm_stored, false), // 9
            entry("lib\\arm64-v8a\\libbs.so", &arm_stored, false), // 10
        ],
        &[0x7109_871a, 0xf053_68c0],
    );
    DemoApk {
        bytes,
        slices: vec![
            (2, TargetFormatIsa::ElfX86_64, x86),
            (4, TargetFormatIsa::ElfAarch64, arm_stored),
            (7, TargetFormatIsa::ElfAarch64, arm_deflated),
        ],
        dex_index: 1,
        traversal_index: 5,
        fake_so_index: 6,
        mislabeled_index: 8,
    }
}

fn facts_frame(facts: &MobileContainerFacts) -> Vec<u8> {
    WorkerResponse::MobileContainerResult(Box::new(facts.clone()))
        .encode_frame()
        .unwrap()
}

fn read_all_chunks(apk: &[u8], index: u32, max_len: u32) -> Vec<u8> {
    let limits = DexLimits::default();
    let mut out = Vec::new();
    loop {
        let (chunk, eof) =
            extract_apk_slice_chunk(apk, index, out.len() as u64, max_len, &limits).unwrap();
        assert!(chunk.len() <= max_len as usize);
        assert!(!chunk.is_empty() || eof, "empty chunk must set eof");
        out.extend_from_slice(&chunk);
        if eof {
            return out;
        }
    }
}

fn assert_no_canary(what: &str, bytes: &[u8]) {
    let utf16le: Vec<u8> = CANARY.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let half = CANARY.len() / 2;
    for needle in [
        CANARY.as_bytes(),
        &CANARY.as_bytes()[..half],
        &CANARY.as_bytes()[half..],
        utf16le.as_slice(),
    ] {
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle),
            "{what}: leaked canary fragment"
        );
    }
}

fn err_code(r: WorkerResponse) -> ErrorCode {
    match r {
        WorkerResponse::Error(e) => e.code,
        other => panic!("expected error response, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Library tests
// ---------------------------------------------------------------------------

#[test]
fn facts_list_verified_native_slices_in_cd_order_with_arm64_primary() {
    let demo = demo_apk();
    let facts = inspect_apk_facts(&demo.bytes, &DexLimits::default()).unwrap();

    assert_eq!(facts.kind, ContainerKind::Apk);
    assert_eq!(facts.entry_count, 11);
    assert_eq!(facts.dex_count, 1);
    assert_eq!(facts.dex_class_count, 1);
    assert_eq!(facts.dex_method_count, 1);
    assert_eq!(facts.axml_permission_count, 2);
    assert_eq!(facts.axml_component_count, 2);
    assert_eq!(facts.arsc_entry_count, 0);
    assert_eq!(
        facts.signing_scheme_mask,
        signing_scheme::V2 | signing_scheme::V3
    );
    assert!(!facts.info_plist_present);
    assert_eq!(
        (
            facts.entitlements_count,
            facts.objc_class_count,
            facts.objc_method_count,
            facts.swift_type_count,
            facts.code_sig_flags
        ),
        (0, 0, 0, 0, 0)
    );
    assert!(!facts.fact_handles.is_empty());

    assert_eq!(facts.embedded_slices.len(), demo.slices.len());
    for (meta, (index, format, bytes)) in facts.embedded_slices.iter().zip(&demo.slices) {
        assert_eq!(meta.entry_index, *index);
        assert_eq!(meta.format, *format);
        assert_eq!(meta.name_handle.kind, HandleKind::Str);
        assert_eq!(meta.uncompressed_size, bytes.len() as u64);
        assert_eq!(*meta.sha256.as_bytes(), sha256(bytes));
    }
    assert!(
        facts
            .embedded_slices
            .windows(2)
            .all(|w| w[0].entry_index < w[1].entry_index)
    );
    // The first arm64-v8a slice is primary even though an x86_64 slice comes first.
    let primaries: Vec<u32> = facts
        .embedded_slices
        .iter()
        .filter(|s| s.is_primary)
        .map(|s| s.entry_index)
        .collect();
    assert_eq!(primaries, vec![4]);

    // Wire roundtrip through the validating codec.
    let frame = facts_frame(&facts);
    let decoded = WorkerResponse::decode_frame(&frame, MAX_FRAME_LEN).unwrap();
    assert_eq!(
        decoded,
        WorkerResponse::MobileContainerResult(Box::new(facts))
    );
}

#[test]
fn x86_64_is_primary_without_arm64_and_utf8_manifest_counts() {
    let manifest = build_manifest(&[], true);
    let x86 = build_elf(EM_X86_64, 300, 1);
    let apk = build_zip(
        &[
            entry("AndroidManifest.xml", &manifest, false),
            entry("lib/x86_64/liba.so", &x86, true),
            entry("lib/x86_64/libb.so", &x86, false),
        ],
        &[],
    );
    let facts = inspect_apk_facts(&apk, &DexLimits::default()).unwrap();
    assert_eq!(facts.axml_permission_count, 2);
    assert_eq!(facts.axml_component_count, 2);
    assert_eq!(facts.signing_scheme_mask, 0);
    let flags: Vec<(u32, bool)> = facts
        .embedded_slices
        .iter()
        .map(|s| (s.entry_index, s.is_primary))
        .collect();
    assert_eq!(flags, vec![(1, true), (2, false)]);
}

#[test]
fn chunked_extraction_reconstructs_byte_exact_slices() {
    let demo = demo_apk();
    let limits = DexLimits::default();
    let facts = inspect_apk_facts(&demo.bytes, &limits).unwrap();
    for meta in &facts.embedded_slices {
        let expected = &demo
            .slices
            .iter()
            .find(|s| s.0 == meta.entry_index)
            .unwrap()
            .2;
        for max_len in [1u32, 7, 64, 4096, expected.len() as u32, 4 * 1024 * 1024] {
            let got = read_all_chunks(&demo.bytes, meta.entry_index, max_len);
            assert_eq!(&got, expected, "max_len={max_len}");
            assert_eq!(sha256(&got), *meta.sha256.as_bytes());
        }

        let len = expected.len() as u64;
        // A chunk ending exactly at the end reports eof with data.
        let (tail, eof) =
            extract_apk_slice_chunk(&demo.bytes, meta.entry_index, len - 5, 5, &limits).unwrap();
        assert_eq!(
            (tail.as_slice(), eof),
            (&expected[expected.len() - 5..], true)
        );
        // A chunk stopping before the end does not.
        let (mid, eof) =
            extract_apk_slice_chunk(&demo.bytes, meta.entry_index, len - 6, 5, &limits).unwrap();
        assert_eq!(mid.len(), 5);
        assert!(!eof);
        // offset >= len yields an empty eof chunk.
        for offset in [len, len + 1, u64::MAX] {
            let (empty, eof) =
                extract_apk_slice_chunk(&demo.bytes, meta.entry_index, offset, 16, &limits)
                    .unwrap();
            assert!(empty.is_empty() && eof);
        }
    }
}

#[test]
fn extraction_refuses_non_slice_hostile_and_invalid_requests() {
    let demo = demo_apk();
    let limits = DexLimits::default();
    let code = |index: u32, max_len: u32| {
        extract_apk_slice_chunk(&demo.bytes, index, 0, max_len, &limits)
            .unwrap_err()
            .code
    };
    assert_eq!(code(demo.dex_index, 16), ErrorCode::InvalidRequest);
    assert_eq!(code(0, 16), ErrorCode::InvalidRequest); // AndroidManifest.xml
    assert_eq!(code(demo.traversal_index, 16), ErrorCode::InvalidRequest);
    assert_eq!(code(demo.fake_so_index, 16), ErrorCode::InvalidRequest);
    assert_eq!(code(demo.mislabeled_index, 16), ErrorCode::InvalidRequest);
    assert_eq!(code(9, 16), ErrorCode::InvalidRequest); // unsupported ABI
    assert_eq!(code(10, 16), ErrorCode::InvalidRequest); // backslash path
    assert_eq!(code(11, 16), ErrorCode::NotFound);
    assert_eq!(code(u32::MAX, 16), ErrorCode::NotFound);
    assert_eq!(code(4, 0), ErrorCode::InvalidRequest);
    assert_eq!(code(4, 4 * 1024 * 1024 + 1), ErrorCode::InvalidRequest);

    // None of the refused entries appear as slices.
    let facts = inspect_apk_facts(&demo.bytes, &limits).unwrap();
    let listed: Vec<u32> = facts
        .embedded_slices
        .iter()
        .map(|s| s.entry_index)
        .collect();
    for refused in [
        demo.dex_index,
        demo.traversal_index,
        demo.fake_so_index,
        demo.mislabeled_index,
        9,
        10,
    ] {
        assert!(!listed.contains(&refused));
    }
}

#[test]
fn hostile_native_paths_are_never_slices() {
    let elf = build_elf(EM_AARCH64, 64, 5);
    let manifest = build_manifest(&[], true);
    for name in [
        "lib/arm64-v8a/../../evil.so",
        "lib/arm64-v8a/../libup.so",
        "/lib/arm64-v8a/libabs.so",
        "lib/arm64-v8a/./libdot.so",
        "lib//arm64-v8a/libempty.so",
        "lib/arm64-v8a/sub/libnested.so",
        "lib/arm64-v8a/.so",
        "lib/arm64-v8a/libnul\0.so",
        "lib\\arm64-v8a\\libbs.so",
        "assets/lib/arm64-v8a/libdeep.so",
    ] {
        let apk = build_zip(
            &[
                entry("AndroidManifest.xml", &manifest, false),
                entry(name, &elf, false),
            ],
            &[],
        );
        let facts = inspect_apk_facts(&apk, &DexLimits::default()).unwrap();
        assert!(facts.embedded_slices.is_empty(), "{name:?} became a slice");
        assert!(extract_apk_slice_chunk(&apk, 1, 0, 16, &DexLimits::default()).is_err());
    }
}

#[test]
fn non_apk_zips_are_unsupported_so_lysed_falls_through_to_ipa() {
    let macho = b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01 fake mach-o".to_vec();
    let ipa = build_zip(
        &[
            entry("Payload/Demo.app/Info.plist", b"<plist/>", true),
            entry("Payload/Demo.app/Demo", &macho, false),
        ],
        &[],
    );
    let plain = build_zip(&[entry("readme.txt", b"hi", false)], &[]);
    // A root classes.dex without DEX magic is not an APK marker.
    let fake_dex = build_zip(&[entry("classes.dex", b"not a dex file", false)], &[]);
    let unsupported = TypedError::new(ErrorCode::Unsupported, 1);
    for zip in [&ipa, &plain, &fake_dex] {
        assert_eq!(
            inspect_apk_facts(zip, &DexLimits::default()),
            Err(unsupported)
        );
        assert_eq!(
            extract_apk_slice_chunk(zip, 0, 0, 16, &DexLimits::default()),
            Err(unsupported)
        );
    }
}

#[test]
fn dex_only_and_signing_block_only_zips_are_apks() {
    let dex = build_dex("LA;", "m", &[]);
    let dex_only = build_zip(&[entry("classes2.dex", &dex, true)], &[]);
    let facts = inspect_apk_facts(&dex_only, &DexLimits::default()).unwrap();
    assert_eq!(facts.dex_count, 1);

    let sig_only = build_zip(&[entry("readme.txt", b"hi", false)], &[0x1b93_ad61]);
    let facts = inspect_apk_facts(&sig_only, &DexLimits::default()).unwrap();
    assert_eq!(facts.signing_scheme_mask, signing_scheme::V3_1);
}

#[test]
fn oversized_native_slice_is_rejected_by_entry_cap() {
    let manifest = build_manifest(&[], true);
    let big = build_elf(EM_AARCH64, 1 << 20, 0);
    let apk = build_zip(
        &[
            entry("AndroidManifest.xml", &manifest, false),
            entry("lib/arm64-v8a/libbig.so", &big, true),
        ],
        &[],
    );
    let limits = DexLimits {
        max_uncompressed_entry: 64 * 1024,
        ..DexLimits::default()
    };
    assert_eq!(
        inspect_apk_facts(&apk, &limits).unwrap_err().code,
        ErrorCode::SizeLimitExceeded
    );
    assert_eq!(
        extract_apk_slice_chunk(&apk, 1, 0, 16, &limits)
            .unwrap_err()
            .code,
        ErrorCode::SizeLimitExceeded
    );
}

#[test]
fn slices_are_capped_at_max_slices_per_binary() {
    let manifest = build_manifest(&[], true);
    let elf = build_elf(EM_AARCH64, 16, 0);
    let names: Vec<String> = (0..40)
        .map(|i| format!("lib/arm64-v8a/lib{i}.so"))
        .collect();
    let mut entries = vec![entry("AndroidManifest.xml", &manifest, false)];
    entries.extend(names.iter().map(|n| entry(n, &elf, false)));
    let apk = build_zip(&entries, &[]);
    let facts = inspect_apk_facts(&apk, &DexLimits::default()).unwrap();
    assert_eq!(facts.embedded_slices.len(), 32);
    assert_eq!(
        facts
            .embedded_slices
            .iter()
            .filter(|s| s.is_primary)
            .count(),
        1
    );
    facts_frame(&facts);
}

#[test]
fn canary_in_names_axml_and_dex_never_reaches_wire_frames() {
    let manifest = build_manifest(
        &[
            &format!("com.{CANARY}.app"),
            &format!("android.permission.{CANARY}"),
            &format!("{CANARY}Activity"),
        ],
        false,
    );
    let dex = build_dex(
        &format!("L{CANARY}/Main;"),
        &format!("{CANARY}_method"),
        &[&format!("const-string {CANARY}")],
    );
    let elf = build_elf(EM_AARCH64, 512, 9);
    let so_name = format!("lib/arm64-v8a/lib{CANARY}.so");
    let asset_name = format!("assets/{CANARY}.txt");
    let traversal_name = format!("lib/arm64-v8a/../{CANARY}.so");
    let apk = build_zip(
        &[
            entry("AndroidManifest.xml", &manifest, true),
            entry("classes.dex", &dex, false),
            entry(&so_name, &elf, true),
            entry(&asset_name, CANARY.as_bytes(), false),
            entry(&traversal_name, &elf, false),
        ],
        &[0x7109_871a],
    );

    // The sample itself carries the canary, so the checks below are not vacuous.
    assert!(apk.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()));

    let facts = inspect_apk_facts(&apk, &DexLimits::default()).unwrap();
    assert_eq!(facts.embedded_slices.len(), 1);
    assert_eq!(facts.axml_permission_count, 2);
    assert_eq!(facts.dex_class_count, 1);
    assert!(facts.fact_handles.len() > 5);
    assert_no_canary("facts frame", &facts_frame(&facts));
    assert_no_canary("facts debug", format!("{facts:?}").as_bytes());

    // Every error path is closed too.
    for index in [0u32, 1, 3, 4, 99] {
        let resp = handle_wire_request(
            &WorkerRequest::ExtractContainerSlice {
                kind: ContainerKind::Apk,
                entry_index: index,
                offset: 0,
                max_len: 1024,
            },
            &apk,
            &DexLimits::default(),
        );
        assert!(matches!(resp, WorkerResponse::Error(_)));
        assert_no_canary("error frame", &resp.encode_frame().unwrap());
    }
}

#[test]
fn wire_handler_checks_sample_identity_and_request_kind() {
    let demo = demo_apk();
    let limits = DexLimits::default();
    let sha = BinarySha256::digest(&demo.bytes);
    let size = demo.bytes.len() as u64;

    let ok = handle_wire_request(
        &WorkerRequest::InspectApk {
            binary_sha256: sha,
            file_size: size,
        },
        &demo.bytes,
        &limits,
    );
    assert!(matches!(ok, WorkerResponse::MobileContainerResult(_)));

    let wrong_size = handle_wire_request(
        &WorkerRequest::InspectApk {
            binary_sha256: sha,
            file_size: size + 1,
        },
        &demo.bytes,
        &limits,
    );
    assert_eq!(err_code(wrong_size), ErrorCode::SampleHashMismatch);
    let wrong_hash = handle_wire_request(
        &WorkerRequest::InspectApk {
            binary_sha256: BinarySha256::digest(b"other"),
            file_size: size,
        },
        &demo.bytes,
        &limits,
    );
    assert_eq!(err_code(wrong_hash), ErrorCode::SampleHashMismatch);

    let chunk = handle_wire_request(
        &WorkerRequest::ExtractContainerSlice {
            kind: ContainerKind::Apk,
            entry_index: 4,
            offset: 0,
            max_len: 10,
        },
        &demo.bytes,
        &limits,
    );
    assert_eq!(
        chunk,
        WorkerResponse::SliceChunk {
            bytes: demo.slices[1].2[..10].to_vec(),
            eof: false
        }
    );

    let ipa_kind = handle_wire_request(
        &WorkerRequest::ExtractContainerSlice {
            kind: ContainerKind::Ipa,
            entry_index: 4,
            offset: 0,
            max_len: 10,
        },
        &demo.bytes,
        &limits,
    );
    assert_eq!(err_code(ipa_kind), ErrorCode::Unsupported);
    let inspect_ipa = handle_wire_request(
        &WorkerRequest::InspectIpa {
            binary_sha256: sha,
            file_size: size,
        },
        &demo.bytes,
        &limits,
    );
    assert_eq!(err_code(inspect_ipa), ErrorCode::Unsupported);
    let scan = handle_wire_request(
        &WorkerRequest::DecompileT2 {
            slice_sha256: SliceSha256::from_bytes([0; 32]),
            entry_va: 0,
        },
        &demo.bytes,
        &limits,
    );
    assert_eq!(err_code(scan), ErrorCode::Unsupported);
}

// ---------------------------------------------------------------------------
// Subprocess wire test
// ---------------------------------------------------------------------------

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("lyse_wdex_wire_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run `w-dex --wire --sample <path>` with `stdin` bytes; returns the decoded response
/// and raw stdout, after asserting exit 0 and an empty stderr.
fn run_wire(sample: &std::path::Path, stdin: &[u8]) -> (WorkerResponse, Vec<u8>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_w-dex"))
        .arg("--wire")
        .arg("--sample")
        .arg(sample)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert!(out.stderr.is_empty());
    let resp = WorkerResponse::decode_frame(&out.stdout, MAX_FRAME_LEN).unwrap();
    (resp, out.stdout)
}

#[test]
fn wire_subprocess_inspects_and_extracts_over_pipes() {
    let demo = demo_apk();
    let dir = TempDir::new();
    let path = dir.0.join(format!("{CANARY}.apk"));
    std::fs::write(&path, &demo.bytes).unwrap();

    let inspect = WorkerRequest::InspectApk {
        binary_sha256: BinarySha256::digest(&demo.bytes),
        file_size: demo.bytes.len() as u64,
    };
    let (resp, stdout) = run_wire(&path, &inspect.encode_frame().unwrap());
    assert_no_canary("wire stdout", &stdout);
    let WorkerResponse::MobileContainerResult(facts) = resp else {
        panic!("expected facts, got {resp:?}");
    };
    assert_eq!(
        *facts,
        inspect_apk_facts(&demo.bytes, &DexLimits::default()).unwrap()
    );

    // Pull the deflated arm64 slice in 4000-byte chunks, one process per chunk.
    let meta = facts
        .embedded_slices
        .iter()
        .find(|s| s.entry_index == 7)
        .unwrap();
    let mut got = Vec::new();
    loop {
        let req = WorkerRequest::ExtractContainerSlice {
            kind: ContainerKind::Apk,
            entry_index: meta.entry_index,
            offset: got.len() as u64,
            max_len: 4000,
        };
        let (resp, _) = run_wire(&path, &req.encode_frame().unwrap());
        let WorkerResponse::SliceChunk { bytes, eof } = resp else {
            panic!("expected chunk, got {resp:?}");
        };
        assert!(bytes.len() <= 4000);
        got.extend_from_slice(&bytes);
        if eof {
            break;
        }
    }
    assert_eq!(sha256(&got), *meta.sha256.as_bytes());

    // Wrong hash, malformed frame, and missing sample all answer with an error frame.
    let mismatch = WorkerRequest::InspectApk {
        binary_sha256: BinarySha256::digest(b"x"),
        file_size: demo.bytes.len() as u64,
    };
    let (resp, _) = run_wire(&path, &mismatch.encode_frame().unwrap());
    assert_eq!(err_code(resp), ErrorCode::SampleHashMismatch);
    let (resp, _) = run_wire(&path, b"\x02\x00\x00\x00\xff\xff");
    assert_eq!(err_code(resp), ErrorCode::InvalidRequest);
    let (resp, stdout) = run_wire(
        &dir.0.join(format!("missing_{CANARY}.apk")),
        &inspect.encode_frame().unwrap(),
    );
    assert_eq!(err_code(resp), ErrorCode::NotFound);
    assert_no_canary("missing sample stdout", &stdout);
}
