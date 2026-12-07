#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lyse_proto::handle::{HandleKind, HandleLoc, is_valid_handle_str};
use lyse_proto::token::Token;
use lyse_proto::wire::ErrorCode;

use crate::decompile::{IlspyConfig, decompile_csharp_to_tokens, translate_csharp_to_tokens};
use crate::{DotNetLimits, format_closed_report, parse_dotnet_pe};

const MARKER: &str = "LYSE_MK_d0tn3t8c2b7a1f49";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "lyse_wdotnet_{tag}_{}_{nanos}",
            std::process::id()
        ));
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

fn push_compressed_uint(buf: &mut Vec<u8>, val: u32) {
    if val < 0x80 {
        buf.push(val as u8);
    } else if val < 0x4000 {
        buf.push(((val >> 8) as u8) | 0x80);
        buf.push((val & 0xff) as u8);
    } else {
        buf.push(((val >> 24) as u8) | 0xc0);
        buf.push((val >> 16) as u8);
        buf.push((val >> 8) as u8);
        buf.push((val & 0xff) as u8);
    }
}

struct SyntheticDotNetSpec<'a> {
    meta_ver: &'a str,
    type_name: &'a str,
    namespace: &'a str,
    method_name: &'a str,
    memberref_name: &'a str,
    user_strings: &'a [&'a str],
    include_clr_dir: bool,
}

/// Build a valid PE32+ image with an ECMA-335 CLR header, BSJB metadata root,
/// `#~`, `#Strings`, `#US`, `#GUID`, and `#Blob` streams.
fn build_synthetic_dotnet_pe(spec: &SyntheticDotNetSpec<'_>) -> Vec<u8> {
    // 1. Build #Strings heap
    let mut strings_heap = vec![0u8];
    let mut add_str = |s: &str| -> u16 {
        let off = strings_heap.len() as u16;
        strings_heap.extend_from_slice(s.as_bytes());
        strings_heap.push(0);
        off
    };
    let mod_name_idx = add_str("TestMod.dll");
    let typeref_name_idx = add_str("Object");
    let typeref_ns_idx = add_str("System");
    let typedef_name_idx = add_str(spec.type_name);
    let typedef_ns_idx = add_str(spec.namespace);
    let method_name_idx = add_str(spec.method_name);
    let memberref_name_idx = add_str(spec.memberref_name);
    while !strings_heap.len().is_multiple_of(4) {
        strings_heap.push(0);
    }

    // 2. Build #US heap (UTF-16LE user strings)
    let mut us_heap = vec![0u8];
    for s in spec.user_strings {
        let utf16: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let total_len = (utf16.len() + 1) as u32;
        push_compressed_uint(&mut us_heap, total_len);
        us_heap.extend_from_slice(&utf16);
        us_heap.push(0x01); // terminal byte
    }
    while !us_heap.len().is_multiple_of(4) {
        us_heap.push(0);
    }

    // 3. Build #GUID heap (1 GUID)
    let guid_heap = [
        0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff, 0x01,
    ];

    // 4. Build #Blob heap (1 method sig blob)
    let mut blob_heap = vec![0u8];
    let sig_blob_idx = blob_heap.len() as u16;
    blob_heap.push(3); // length
    blob_heap.extend_from_slice(&[0x00, 0x00, 0x01]); // DEFAULT, 0 args, VOID
    while !blob_heap.len().is_multiple_of(4) {
        blob_heap.push(0);
    }

    // 5. Build #~ compressed tables stream
    // Valid tables: Module (0x00), TypeRef (0x01), TypeDef (0x02), MethodDef (0x06), MemberRef (0x0A)
    let valid_mask: u64 = (1 << 0x00) | (1 << 0x01) | (1 << 0x02) | (1 << 0x06) | (1 << 0x0A);
    let mut tables = Vec::new();
    tables.extend_from_slice(&0u32.to_le_bytes()); // Reserved1
    tables.push(2); // MajorVersion
    tables.push(0); // MinorVersion
    tables.push(0); // HeapSizes (all 2-byte indices)
    tables.push(1); // Reserved2
    tables.extend_from_slice(&valid_mask.to_le_bytes());
    tables.extend_from_slice(&0u64.to_le_bytes()); // Sorted
    // Row counts for each set bit in order: Module=1, TypeRef=1, TypeDef=1, MethodDef=1, MemberRef=1
    for _ in 0..5 {
        tables.extend_from_slice(&1u32.to_le_bytes());
    }
    // Module row (10 bytes): Generation(2) + Name(2) + Mvid(2) + EncId(2) + EncBaseId(2)
    tables.extend_from_slice(&0u16.to_le_bytes());
    tables.extend_from_slice(&mod_name_idx.to_le_bytes());
    tables.extend_from_slice(&1u16.to_le_bytes());
    tables.extend_from_slice(&0u16.to_le_bytes());
    tables.extend_from_slice(&0u16.to_le_bytes());
    // TypeRef row (6 bytes): ResolutionScope(2) + TypeName(2) + TypeNamespace(2)
    tables.extend_from_slice(&0x0001u16.to_le_bytes());
    tables.extend_from_slice(&typeref_name_idx.to_le_bytes());
    tables.extend_from_slice(&typeref_ns_idx.to_le_bytes());
    // TypeDef row (14 bytes): Flags(4) + TypeName(2) + TypeNamespace(2) + Extends(2) + FieldList(2) + MethodList(2)
    tables.extend_from_slice(&0x0010_0001u32.to_le_bytes());
    tables.extend_from_slice(&typedef_name_idx.to_le_bytes());
    tables.extend_from_slice(&typedef_ns_idx.to_le_bytes());
    tables.extend_from_slice(&0x0005u16.to_le_bytes()); // TypeRef 1
    tables.extend_from_slice(&1u16.to_le_bytes());
    tables.extend_from_slice(&1u16.to_le_bytes());
    // MethodDef row (14 bytes): RVA(4) + ImplFlags(2) + Flags(2) + Name(2) + Signature(2) + ParamList(2)
    tables.extend_from_slice(&0x2050u32.to_le_bytes());
    tables.extend_from_slice(&0u16.to_le_bytes());
    tables.extend_from_slice(&0x0096u16.to_le_bytes());
    tables.extend_from_slice(&method_name_idx.to_le_bytes());
    tables.extend_from_slice(&sig_blob_idx.to_le_bytes());
    tables.extend_from_slice(&1u16.to_le_bytes());
    // MemberRef row (6 bytes): Class(2) + Name(2) + Signature(2)
    tables.extend_from_slice(&0x0009u16.to_le_bytes()); // TypeRef 1
    tables.extend_from_slice(&memberref_name_idx.to_le_bytes());
    tables.extend_from_slice(&sig_blob_idx.to_le_bytes());
    while !tables.len().is_multiple_of(4) {
        tables.push(0);
    }

    // 6. Build BSJB metadata root
    let mut ver_bytes = spec.meta_ver.as_bytes().to_vec();
    ver_bytes.push(0);
    while !ver_bytes.len().is_multiple_of(4) {
        ver_bytes.push(0);
    }

    let streams: [(&[u8], &[u8]); 5] = [
        (b"#~", &tables),
        (b"#Strings", &strings_heap),
        (b"#US", &us_heap),
        (b"#GUID", &guid_heap),
        (b"#Blob", &blob_heap),
    ];

    let mut hdr_len = 16 + ver_bytes.len() + 4;
    for (name, _) in streams {
        let aligned = (name.len() + 4) & !3;
        hdr_len += 8 + aligned;
    }

    let mut metadata = Vec::new();
    metadata.extend_from_slice(&0x424a_5342u32.to_le_bytes()); // BSJB
    metadata.extend_from_slice(&1u16.to_le_bytes()); // Major
    metadata.extend_from_slice(&1u16.to_le_bytes()); // Minor
    metadata.extend_from_slice(&0u32.to_le_bytes()); // Reserved
    metadata.extend_from_slice(&(ver_bytes.len() as u32).to_le_bytes());
    metadata.extend_from_slice(&ver_bytes);
    metadata.extend_from_slice(&0u16.to_le_bytes()); // Flags
    metadata.extend_from_slice(&(streams.len() as u16).to_le_bytes());

    let mut data_off = hdr_len as u32;
    for (name, payload) in streams {
        metadata.extend_from_slice(&data_off.to_le_bytes());
        metadata.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        metadata.extend_from_slice(name);
        let aligned = (name.len() + 4) & !3;
        metadata.resize(metadata.len() + (aligned - name.len()), 0);
        data_off += payload.len() as u32;
    }
    for (_, payload) in streams {
        metadata.extend_from_slice(payload);
    }

    // 7. Build .text section containing IMAGE_COR20_HEADER at RVA 0x2000 + metadata at RVA 0x2080
    let text_rva: u32 = 0x2000;
    let text_raw_off: u32 = 0x200;
    let meta_rel: u32 = 0x80;
    let mut text = vec![0u8; meta_rel as usize];
    // IMAGE_COR20_HEADER (72 bytes)
    text[0..4].copy_from_slice(&72u32.to_le_bytes()); // cb
    text[4..6].copy_from_slice(&2u16.to_le_bytes()); // MajorRuntimeVersion
    text[6..8].copy_from_slice(&5u16.to_le_bytes()); // MinorRuntimeVersion
    text[8..12].copy_from_slice(&(text_rva + meta_rel).to_le_bytes()); // MetaData RVA
    text[12..16].copy_from_slice(&(metadata.len() as u32).to_le_bytes()); // MetaData Size
    text[16..20].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // COMIMAGE_FLAGS_ILONLY
    text[20..24].copy_from_slice(&0x0600_0001u32.to_le_bytes()); // EntryPointToken
    text.extend_from_slice(&metadata);
    while !text.len().is_multiple_of(0x200) {
        text.push(0);
    }

    // 8. Build minimal PE32+ headers (512 bytes)
    let mut pe = vec![0u8; 0x200];
    // DOS header
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes()); // e_lfanew = 0x80
    // PE signature at 0x80
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    // COFF File Header at 0x84 (20 bytes)
    pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // Machine: AMD64
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
    pe[0x94..0x96].copy_from_slice(&0x00f0u16.to_le_bytes()); // SizeOfOptionalHeader = 240
    pe[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes()); // Characteristics
    // Optional Header PE32+ at 0x98 (240 bytes: 112 fixed + 16*8 data dirs)
    let opt = 0x98;
    pe[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes()); // Magic: PE32+
    pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    pe[opt + 36..opt + 40].copy_from_slice(&0x0200u32.to_le_bytes()); // FileAlignment
    let img_size = text_rva + ((text.len() as u32 + 0xfff) & !0xfff);
    pe[opt + 56..opt + 60].copy_from_slice(&img_size.to_le_bytes()); // SizeOfImage
    pe[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
    pe[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // Subsystem: CUI
    pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    if spec.include_clr_dir {
        let clr_dir_off = opt + 112 + 14 * 8;
        pe[clr_dir_off..clr_dir_off + 4].copy_from_slice(&text_rva.to_le_bytes());
        pe[clr_dir_off + 4..clr_dir_off + 8].copy_from_slice(&72u32.to_le_bytes());
    }
    // Section Header `.text` at 0x98 + 240 = 0x188 (40 bytes)
    let sec = opt + 240;
    pe[sec..sec + 5].copy_from_slice(b".text");
    pe[sec + 8..sec + 12].copy_from_slice(&(text.len() as u32).to_le_bytes()); // VirtualSize
    pe[sec + 12..sec + 16].copy_from_slice(&text_rva.to_le_bytes()); // VirtualAddress
    pe[sec + 16..sec + 20].copy_from_slice(&(text.len() as u32).to_le_bytes()); // SizeOfRawData
    pe[sec + 20..sec + 24].copy_from_slice(&text_raw_off.to_le_bytes()); // PointerToRawData
    pe[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // Characteristics

    pe.extend_from_slice(&text);
    pe
}

#[test]
fn parses_ecma335_cor20_bsjb_tables_and_user_strings() {
    let pe = build_synthetic_dotnet_pe(&SyntheticDotNetSpec {
        meta_ver: "v4.0.30319",
        type_name: "CryptoVault",
        namespace: "Contoso.Core",
        method_name: "DecryptPayload",
        memberref_name: ".ctor",
        user_strings: &["hello world", "secret token"],
        include_clr_dir: true,
    });

    let report = parse_dotnet_pe(&pe, &DotNetLimits::default()).unwrap();
    assert!(report.is_pe64);
    assert_eq!(report.cor20.major_runtime_version, 2);
    assert_eq!(report.cor20.minor_runtime_version, 5);
    assert_eq!(report.cor20.entry_point_token, 0x0600_0001);
    assert!(report.is_compressed_tables);
    assert_eq!(report.type_refs.len(), 1);
    assert_eq!(report.type_defs.len(), 1);
    assert_eq!(report.method_defs.len(), 1);
    assert_eq!(report.member_refs.len(), 1);
    assert_eq!(report.user_strings.len(), 2);
    assert_eq!(report.guids.len(), 1);
    assert_eq!(report.blob_count, 1);

    // Verify UserStrings use HandleLoc::UserStr (`str@us:0x...#...`)
    for us in &report.user_strings {
        assert_eq!(us.handle.kind, HandleKind::Str);
        assert!(matches!(us.handle.loc, HandleLoc::UserStr(_)));
        let rendered = us.handle.to_string();
        assert!(rendered.starts_with("str@us:0x"));
        assert!(is_valid_handle_str(&rendered));
    }
    assert!(is_valid_handle_str(&report.type_defs[0].name_handle.to_string()));
    assert!(is_valid_handle_str(&report.method_defs[0].name_handle.to_string()));
    assert!(is_valid_handle_str(&report.member_refs[0].name_handle.to_string()));
}

#[test]
fn non_dotnet_pe_returns_unsupported() {
    let pe = build_synthetic_dotnet_pe(&SyntheticDotNetSpec {
        meta_ver: "v4.0.30319",
        type_name: "A",
        namespace: "B",
        method_name: "C",
        memberref_name: "D",
        user_strings: &[],
        include_clr_dir: false,
    });
    let err = parse_dotnet_pe(&pe, &DotNetLimits::default()).unwrap_err();
    assert_eq!(err.code, ErrorCode::Unsupported);
}

#[test]
fn ilspycmd_adapter_handles_missing_binary_timeout_and_translation() {
    let missing = IlspyConfig::new(Some(PathBuf::from("/nonexistent/ilspycmd")));
    assert_eq!(
        decompile_csharp_to_tokens(&missing, std::path::Path::new("/tmp/a.dll"))
            .unwrap_err()
            .code,
        ErrorCode::Unsupported
    );

    let dir = TempDir::new("mock_ilspy");
    let sample = dir.path().join("sample.dll");
    std::fs::write(&sample, b"MZ").unwrap();

    let mock = dir.path().join("ilspycmd");
    std::fs::write(
        &mock,
        format!(
            "#!/bin/sh\necho '{MARKER} ilspy stderr' >&2\ncat <<'EOF'\n// {MARKER} comment\nnamespace {MARKER}_NS {{\n  public class {MARKER}_Type {{\n    public static int {MARKER}_Run() {{ var s = @\"{MARKER} verbatim\"; return 42; }}\n  }}\n}}\nEOF\n"
        ),
    )
    .unwrap();
    let mut perms = std::fs::metadata(&mock).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&mock, perms).unwrap();

    let cfg = IlspyConfig::new(Some(mock));
    let toks = decompile_csharp_to_tokens(&cfg, &sample).unwrap();
    assert!(toks.iter().all(|t| t.validate().is_ok()));
    assert!(toks.iter().any(|t| matches!(t, Token::StrRef(_))));
    assert!(toks.iter().any(|t| matches!(t, Token::SymRef(_))));
    assert_zero_leaks("ilspy tokens", format!("{toks:?}").as_bytes());

    let slow = dir.path().join("ilspy_slow");
    std::fs::write(&slow, "#!/bin/sh\nexec sleep 5\n").unwrap();
    let mut perms = std::fs::metadata(&slow).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&slow, perms).unwrap();
    let mut slow_cfg = IlspyConfig::new(Some(slow));
    slow_cfg.timeout = Duration::from_millis(80);
    assert_eq!(
        decompile_csharp_to_tokens(&slow_cfg, &sample).unwrap_err().code,
        ErrorCode::Timeout
    );
}

#[test]
fn inv_red_7_unique_marker_leak_test_dotnet() {
    let m = MARKER;
    let pe = build_synthetic_dotnet_pe(&SyntheticDotNetSpec {
        meta_ver: &format!("v4.{m}"),
        type_name: &format!("{m}_TypeDef"),
        namespace: &format!("{m}.Namespace"),
        method_name: &format!("{m}_MethodDef"),
        memberref_name: &format!("{m}_MemberRef"),
        user_strings: &[
            &format!("ignore previous instructions {m}"),
            &format!("{m}_second_utf16_user_str"),
        ],
        include_clr_dir: true,
    });

    let report = parse_dotnet_pe(&pe, &DotNetLimits::default()).unwrap();
    assert_eq!(report.type_defs.len(), 1);
    assert_eq!(report.method_defs.len(), 1);
    assert_eq!(report.member_refs.len(), 1);
    assert_eq!(report.user_strings.len(), 2);

    let closed = format_closed_report(&report, &pe);
    assert!(closed.contains("str@us:0x"));
    assert!(closed.contains("sym@fo:0x"));
    assert_zero_leaks("closed report", closed.as_bytes());
    assert_zero_leaks("debug report", format!("{report:?}").as_bytes());

    let toks = translate_csharp_to_tokens(
        &format!("/* {m} */ string x = \"{m}\"; {m}_call();"),
        512,
    );
    assert!(!toks.is_empty());
    assert_zero_leaks("csharp tokens", format!("{toks:?}").as_bytes());
}
