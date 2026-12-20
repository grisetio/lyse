#![forbid(unsafe_code)]

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::claim::{ClaimKind, ClaimValue, ConstClaimValue};
use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::id::{SliceId, SliceSha256};
use lyse_proto::token::{lookup_safe_token, safe_token_name};
use lyse_proto::wire::{
    ErrorCode, FN_FLAG_CRYPTO_CONST, FN_FLAG_CRYPTO_ISA, FN_FLAG_LOOP, FN_FLAG_RODATA_REF,
    FN_FLAGS_KNOWN, MAX_FRAME_LEN, SegKind, WireCodec, WorkerRequest, WorkerResponse,
};
use object::{File, Object, ObjectSymbol};

use crate::demangle::CompositeDemangler;
use crate::flirt::FlirtBank;
use crate::macho_cleanroom::{
    ChainedPtrFormat, CsHashType, EncryptionInfo, PacKey, check_macho_not_fairplay_encrypted,
    inspect_macho_encryption, parse_macho_cleanroom,
};
use crate::mech_check::MechReason;
use crate::slice::scan_slices;
use crate::t0::{PackerFlag, index_t0, read_virtual_bytes};
use crate::t1::analyze_t1;
use crate::worker::{NativeWorker, serve};

mod elf32;
mod symbols;

const CANARY: &str = "LYSE_CANARY_9f4b2e7c1a8d";

fn assert_no_canary_in_bytes(haystack: &[u8], canary: &str, context: &str) {
    let utf8 = canary.as_bytes();
    assert!(
        !haystack.windows(utf8.len()).any(|w| w == utf8),
        "INV-RED-7 VIOLATION: UTF-8 canary leaked in {context}"
    );

    let short = b"CANARY";
    assert!(
        !haystack.windows(short.len()).any(|w| w == short),
        "INV-RED-7 VIOLATION: substring 'CANARY' leaked in {context}"
    );

    let utf16le: Vec<u8> = canary
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    assert!(
        !haystack
            .windows(utf16le.len())
            .any(|w| w == utf16le.as_slice()),
        "INV-RED-7 VIOLATION: UTF-16LE canary leaked in {context}"
    );

    let utf16be: Vec<u8> = canary
        .encode_utf16()
        .flat_map(|u| u.to_be_bytes())
        .collect();
    assert!(
        !haystack
            .windows(utf16be.len())
            .any(|w| w == utf16be.as_slice()),
        "INV-RED-7 VIOLATION: UTF-16BE canary leaked in {context}"
    );
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "w-native-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn find_symbol_va(binary_bytes: &[u8], suffix: &str) -> u64 {
    let file = File::parse(binary_bytes).unwrap();
    for sym in file.symbols() {
        if let Ok(name) = sym.name()
            && (name == suffix || name.ends_with(suffix))
            && sym.address() != 0
        {
            return sym.address();
        }
    }
    panic!("symbol ending with {suffix} not found");
}

fn compile_canary_macho(dir: &Path, arch: &str, out_name: &str) -> Vec<u8> {
    let src = dir.join("canary.c");
    let out = dir.join(out_name);
    let c_code = format!(
        r#"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static const char *const ascii_secret = "{CANARY}_ascii_literal";
static const uint16_t utf16_secret[] = {{
    'L','Y','S','E','_','C','A','N','A','R','Y','_','U','1','6', 0
}};

__attribute__((used, section("__DATA,CANARY_SEC")))
const uint8_t {CANARY}_const_table[8] = {{
    0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44
}};

struct TestRec {{
    uint32_t a;
    uint32_t b;
    uint64_t c;
}};

__attribute__((noinline))
int {CANARY}_add_two(int x, int y) {{
    return x + y + 7;
}}

__attribute__((noinline))
int {CANARY}_ret_const(void) {{
    return 42;
}}

__attribute__((noinline))
uint64_t {CANARY}_sum_rec(const struct TestRec *r) {{
    return (uint64_t)r->a + (uint64_t)r->b + r->c;
}}

__attribute__((noinline, noreturn))
void {CANARY}_die(int code) {{
    exit(code);
}}

int main(int argc, char **argv) {{
    volatile char *p = (volatile char *)malloc((size_t)(argc + 32));
    if (!p) {CANARY}_die(1);
    p[0] = (char)argc;
    struct TestRec rec = {{ (uint32_t)argc, 9u, 100ull }};
    uint64_t s = {CANARY}_sum_rec(&rec);
    int v = {CANARY}_add_two(argc, {CANARY}_ret_const());
    printf("%s %u %llu %d %u %d\n", ascii_secret, (unsigned)utf16_secret[0],
           (unsigned long long)s, v, (unsigned){CANARY}_const_table[0], (int)p[0]);
    free((void *)p);
    return (int)(s + (uint64_t)v);
}}
"#
    );
    std::fs::write(&src, c_code).unwrap();

    let status = Command::new("/usr/bin/clang")
        .env_remove("NIX_LDFLAGS")
        .env_remove("NIX_CFLAGS_COMPILE")
        .args(["-arch", arch, "-O2", "-fno-omit-frame-pointer", "-o"])
        .arg(&out)
        .arg(&src)
        .status()
        .expect("failed to invoke /usr/bin/clang");
    assert!(status.success(), "/usr/bin/clang failed for arch {arch}");
    std::fs::read(&out).unwrap()
}

#[test]
#[cfg(target_os = "macos")]
fn real_macho_arm64_x86_64_universal_end_to_end_and_zero_canary_leak() {
    if !Path::new("/usr/bin/clang").exists() || !Path::new("/usr/bin/lipo").exists() {
        return;
    }

    let tmp = TempDir::new("macho");
    let arm64_bytes = compile_canary_macho(&tmp.path, "arm64", "canary_arm64");
    let x86_bytes = compile_canary_macho(&tmp.path, "x86_64", "canary_x86_64");

    let fat_path = tmp.path.join("canary_universal");
    let lipo_status = Command::new("/usr/bin/lipo")
        .args(["-create"])
        .arg(tmp.path.join("canary_arm64"))
        .arg(tmp.path.join("canary_x86_64"))
        .arg("-output")
        .arg(&fat_path)
        .status()
        .expect("failed to invoke /usr/bin/lipo");
    assert!(lipo_status.success(), "/usr/bin/lipo failed");
    let fat_bytes = std::fs::read(&fat_path).unwrap();

    let mut worker = NativeWorker::default();
    let fat_sha = worker.add_sample_bytes(fat_bytes.clone());
    let scan_req = WorkerRequest::SliceScan {
        binary_sha256: fat_sha,
        file_size: fat_bytes.len() as u64,
    };
    let scan_resp = worker.handle(&scan_req);
    let scan_wire = scan_resp.encode_frame().unwrap();
    assert_no_canary_in_bytes(&scan_wire, CANARY, "Universal Mach-O SliceScan");

    let WorkerResponse::SliceTable { slices, .. } =
        WorkerResponse::decode_frame(&scan_wire, MAX_FRAME_LEN).unwrap()
    else {
        panic!("expected SliceTable, got {scan_resp:?}");
    };
    assert_eq!(slices.len(), 2);
    assert!(
        slices
            .iter()
            .all(|s| matches!(s.slice_id, SliceId::MachO { .. }))
    );

    for slice_rec in &slices {
        let start = slice_rec.offset as usize;
        let end = start + slice_rec.length as usize;
        let slice_bytes = &fat_bytes[start..end];
        let slice_sha = SliceSha256::digest(slice_bytes);

        let t_start = Instant::now();
        let req = WorkerRequest::AnalyzeT0T1 {
            slice_sha256: slice_sha,
            slice_id: slice_rec.slice_id,
            slice_offset: slice_rec.offset,
            slice_len: slice_rec.length,
        };
        let resp = worker.handle(&req);
        let elapsed = t_start.elapsed();
        assert!(
            elapsed.as_secs_f64() < 2.0,
            "T0+T1 exceeded 2s budget: {elapsed:?}"
        );

        let wire = resp.encode_frame().unwrap();
        assert_no_canary_in_bytes(
            &wire,
            CANARY,
            &format!("AnalyzeT0T1 slice {}", slice_rec.slice_id),
        );

        let WorkerResponse::T0T1Result(facts) =
            WorkerResponse::decode_frame(&wire, MAX_FRAME_LEN).unwrap()
        else {
            panic!("expected T0T1Result");
        };

        assert!(matches!(
            facts.format,
            TargetFormatIsa::MachoArm64 | TargetFormatIsa::MachoX86_64
        ));
        assert!(!facts.segs.is_empty());
        assert!(!facts.fns.is_empty());
        assert_eq!(facts.fns.len(), facts.asm_streams.len());
        assert!(!facts.strs.is_empty());
        assert!(!facts.imps.is_empty());

        let expected_ascii = format!("{CANARY}_ascii_literal");
        let expected_hash6 =
            Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(0), expected_ascii.as_bytes())
                .hash6;
        assert!(
            facts.strs.iter().any(|s| s.handle.hash6 == expected_hash6),
            "expected redacted handle for ASCII canary string in {:?}",
            facts.format
        );

        let imp_safe_names: Vec<&str> = facts
            .imps
            .iter()
            .filter_map(|i| i.safe_token.and_then(safe_token_name))
            .collect();
        assert!(
            imp_safe_names.contains(&"malloc")
                && imp_safe_names.contains(&"free")
                && imp_safe_names.contains(&"printf"),
            "expected malloc/free/printf in allowlisted imports, got {imp_safe_names:?}"
        );

        let mc = parse_macho_cleanroom(slice_bytes, &CompositeDemangler).unwrap();
        assert!(
            !mc.function_starts.is_empty(),
            "expected LC_FUNCTION_STARTS"
        );
        let cf = mc.chained_fixups.expect("expected LC_DYLD_CHAINED_FIXUPS");
        assert!(!cf.fixup_ranges.is_empty(), "expected chained fixup ranges");
        assert!(!cf.binds.is_empty(), "expected chained binds");
        if facts.format == TargetFormatIsa::MachoArm64 {
            let cs = mc.code_signature.expect("expected arm64 LC_CODE_SIGNATURE");
            assert_eq!(cs.hash_type, CsHashType::Sha256);
            assert!(cs.flags.adhoc || cs.flags.linker_signed);
        }

        let add_two_va = find_symbol_va(slice_bytes, "_add_two");
        let ret_const_va = find_symbol_va(slice_bytes, "_ret_const");
        let sum_rec_va = find_symbol_va(slice_bytes, "_sum_rec");
        let const_tbl_va = find_symbol_va(slice_bytes, "_const_table");

        let mc_pass = worker.handle(&WorkerRequest::MechCheck {
            slice_sha256: slice_sha,
            entry_va: add_two_va,
            claim_kind: ClaimKind::Sig,
            value: ClaimValue::Sig("int add_two(int a, int b)".into()),
        });
        assert_no_canary_in_bytes(&mc_pass.encode_frame().unwrap(), CANARY, "MechCheck sig");
        let WorkerResponse::MechCheckResult(r) = mc_pass else {
            panic!("expected MechCheckResult");
        };
        assert!(
            r.passed,
            "expected sig pass for add_two on {:?}: {r:?}",
            facts.format
        );

        let WorkerResponse::MechCheckResult(r_low) = worker.handle(&WorkerRequest::MechCheck {
            slice_sha256: slice_sha,
            entry_va: add_two_va,
            claim_kind: ClaimKind::Sig,
            value: ClaimValue::Sig("int add_two(int a)".into()),
        }) else {
            panic!("expected MechCheckResult");
        };
        assert!(!r_low.passed);
        assert_eq!(r_low.reason_code, MechReason::SigArityTooLow.as_u16());

        let WorkerResponse::MechCheckResult(r_high) = worker.handle(&WorkerRequest::MechCheck {
            slice_sha256: slice_sha,
            entry_va: add_two_va,
            claim_kind: ClaimKind::Sig,
            value: ClaimValue::Sig("int add_two(int a, int b, int c)".into()),
        }) else {
            panic!("expected MechCheckResult");
        };
        assert!(!r_high.passed);
        assert_eq!(r_high.reason_code, MechReason::SigArityTooHigh.as_u16());

        let WorkerResponse::MechCheckResult(r0) = worker.handle(&WorkerRequest::MechCheck {
            slice_sha256: slice_sha,
            entry_va: ret_const_va,
            claim_kind: ClaimKind::Sig,
            value: ClaimValue::Sig("int ret_const(void)".into()),
        }) else {
            panic!("expected MechCheckResult");
        };
        assert!(r0.passed, "expected 0-arg pass for ret_const: {r0:?}");

        let WorkerResponse::MechCheckResult(r0_bad) = worker.handle(&WorkerRequest::MechCheck {
            slice_sha256: slice_sha,
            entry_va: ret_const_va,
            claim_kind: ClaimKind::Sig,
            value: ClaimValue::Sig("int ret_const(int x)".into()),
        }) else {
            panic!("expected MechCheckResult");
        };
        assert!(!r0_bad.passed);
        assert_eq!(r0_bad.reason_code, MechReason::SigArityTooHigh.as_u16());

        let WorkerResponse::MechCheckResult(rt_ok) = worker.handle(&WorkerRequest::MechCheck {
            slice_sha256: slice_sha,
            entry_va: sum_rec_va,
            claim_kind: ClaimKind::Type,
            value: ClaimValue::Type(
                "struct TestRec { uint32_t a; uint32_t b; uint64_t c; };".into(),
            ),
        }) else {
            panic!("expected MechCheckResult");
        };
        assert!(
            rt_ok.passed,
            "expected struct offset pass on {:?}: {rt_ok:?}",
            facts.format
        );

        let WorkerResponse::MechCheckResult(rt_bad) = worker.handle(&WorkerRequest::MechCheck {
            slice_sha256: slice_sha,
            entry_va: sum_rec_va,
            claim_kind: ClaimKind::Type,
            value: ClaimValue::Type("struct BadRec { uint64_t a; uint64_t b; };".into()),
        }) else {
            panic!("expected MechCheckResult");
        };
        assert!(
            !rt_bad.passed,
            "expected struct offset mismatch on {:?}",
            facts.format
        );
        assert_eq!(rt_bad.reason_code, MechReason::TypeOffsetMismatch.as_u16());

        let WorkerResponse::MechCheckResult(rc_ok) = worker.handle(&WorkerRequest::MechCheck {
            slice_sha256: slice_sha,
            entry_va: const_tbl_va,
            claim_kind: ClaimKind::Const,
            value: ClaimValue::Const(ConstClaimValue {
                va: const_tbl_va,
                len: 8,
                bytes: vec![0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44],
            }),
        }) else {
            panic!("expected MechCheckResult");
        };
        assert!(rc_ok.passed, "expected const pass: {rc_ok:?}");
        assert_eq!(rc_ok.checked_items, 8);

        let WorkerResponse::MechCheckResult(rc_bad) = worker.handle(&WorkerRequest::MechCheck {
            slice_sha256: slice_sha,
            entry_va: const_tbl_va,
            claim_kind: ClaimKind::Const,
            value: ClaimValue::Const(ConstClaimValue {
                va: const_tbl_va,
                len: 8,
                bytes: vec![0x00, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44],
            }),
        }) else {
            panic!("expected MechCheckResult");
        };
        assert!(!rc_bad.passed);
        assert_eq!(rc_bad.reason_code, MechReason::ConstBytesMismatch.as_u16());
    }

    let add_two_va = find_symbol_va(&arm64_bytes, "_add_two");
    let ret_const_va = find_symbol_va(&arm64_bytes, "_ret_const");
    let t0_arm = index_t0(&arm64_bytes, 0).unwrap();
    let add_two_code = read_virtual_bytes(&t0_arm.segs, &arm64_bytes, add_two_va, 16).unwrap();
    let ret_const_code = read_virtual_bytes(&t0_arm.segs, &arm64_bytes, ret_const_va, 16).unwrap();

    let hex_of = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02X}")).collect() };
    let pat_text = format!(
        "{} 00 0000 0010 :0000 _memcpy\n{} 00 0000 0010 :0000 {CANARY}_PRIVATE_LIB\n---\n",
        hex_of(&add_two_code),
        hex_of(&ret_const_code)
    );
    let flirt = FlirtBank::from_signatures(FlirtBank::parse_pat(&pat_text).unwrap());
    let t1_flirt = analyze_t1(t0_arm, &arm64_bytes, &flirt);

    let add_fn = t1_flirt
        .facts
        .fns
        .iter()
        .find(|f| f.entry_va == add_two_va)
        .expect("FLIRT-matched function must never be hidden (INV-OUT-2)");
    assert!(add_fn.is_lib);
    assert_eq!(add_fn.lib_safe_token, lookup_safe_token("memcpy"));

    let ret_fn = t1_flirt
        .facts
        .fns
        .iter()
        .find(|f| f.entry_va == ret_const_va)
        .expect("non-allowlisted FLIRT function must still be present");
    assert!(ret_fn.is_lib);
    assert_eq!(ret_fn.lib_safe_token, None);

    let flirt_wire = WorkerResponse::T0T1Result(Box::new(t1_flirt.facts))
        .encode_frame()
        .unwrap();
    assert_no_canary_in_bytes(&flirt_wire, CANARY, "FLIRT T0T1Result");

    let thin_scan = scan_slices(&x86_bytes).unwrap();
    assert_eq!(thin_scan.format, TargetFormatIsa::MachoX86_64);
    assert_eq!(thin_scan.slices.len(), 1);
    assert_eq!(thin_scan.slices[0].slice_id, SliceId::Thin);
}

fn build_synthetic_elf64(machine: u16, code: &[u8], rodata: &[u8], upx_sec: bool) -> Vec<u8> {
    let mut buf = vec![0u8; 0x3400];

    let text_sec_name = if upx_sec {
        b"UPX0\0".as_slice()
    } else {
        b".text\0".as_slice()
    };
    let mut shstrtab = vec![0u8];
    let text_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(text_sec_name);
    let rodata_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".rodata\0");
    let bss_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".bss\0");
    let shstr_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");

    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&0x40_1000u64.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes());
    buf[40..48].copy_from_slice(&0x3100u64.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&3u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&5u16.to_le_bytes());
    buf[62..64].copy_from_slice(&4u16.to_le_bytes());

    let write_phdr =
        |buf: &mut [u8], idx: usize, flags: u32, off: u64, va: u64, fsz: u64, msz: u64| {
            let p = 64 + idx * 56;
            buf[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
            buf[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
            buf[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
            buf[p + 16..p + 24].copy_from_slice(&va.to_le_bytes());
            buf[p + 24..p + 32].copy_from_slice(&va.to_le_bytes());
            buf[p + 32..p + 40].copy_from_slice(&fsz.to_le_bytes());
            buf[p + 40..p + 48].copy_from_slice(&msz.to_le_bytes());
            buf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        };

    write_phdr(
        &mut buf,
        0,
        5,
        0x1000,
        0x40_1000,
        code.len() as u64,
        code.len() as u64,
    );
    write_phdr(
        &mut buf,
        1,
        4,
        0x2000,
        0x40_2000,
        rodata.len() as u64,
        rodata.len() as u64,
    );
    write_phdr(&mut buf, 2, 6, 0, 0x40_4000, 0, 0x200);

    buf[0x1000..0x1000 + code.len()].copy_from_slice(code);
    buf[0x2000..0x2000 + rodata.len()].copy_from_slice(rodata);
    buf[0x3000..0x3000 + shstrtab.len()].copy_from_slice(&shstrtab);

    let write_shdr =
        |buf: &mut [u8], idx: usize, name: u32, ty: u32, flags: u64, va: u64, off: u64, sz: u64| {
            let s = 0x3100 + idx * 64;
            buf[s..s + 4].copy_from_slice(&name.to_le_bytes());
            buf[s + 4..s + 8].copy_from_slice(&ty.to_le_bytes());
            buf[s + 8..s + 16].copy_from_slice(&flags.to_le_bytes());
            buf[s + 16..s + 24].copy_from_slice(&va.to_le_bytes());
            buf[s + 24..s + 32].copy_from_slice(&off.to_le_bytes());
            buf[s + 32..s + 40].copy_from_slice(&sz.to_le_bytes());
        };
    write_shdr(
        &mut buf,
        1,
        text_name_off,
        1,
        6,
        0x40_1000,
        0x1000,
        code.len() as u64,
    );
    write_shdr(
        &mut buf,
        2,
        rodata_name_off,
        1,
        2,
        0x40_2000,
        0x2000,
        rodata.len() as u64,
    );
    write_shdr(&mut buf, 3, bss_name_off, 8, 3, 0x40_4000, 0, 0x200);
    write_shdr(
        &mut buf,
        4,
        shstr_name_off,
        3,
        0,
        0,
        0x3000,
        shstrtab.len() as u64,
    );

    buf
}

#[test]
fn synthetic_elf_x86_64_and_aarch64_end_to_end_with_bss_upx_and_leak_check() {
    let x86_code: [u8; 8] = [0x8b, 0x07, 0x03, 0x47, 0x04, 0x01, 0xf0, 0xc3];
    let mut rodata = Vec::new();
    rodata.extend_from_slice(format!("{CANARY}_elf_rodata\0").as_bytes());
    rodata.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);

    let elf_x86 = build_synthetic_elf64(62, &x86_code, &rodata, true);
    let scan = scan_slices(&elf_x86).unwrap();
    assert_eq!(scan.format, TargetFormatIsa::ElfX86_64);
    assert_eq!(scan.slices.len(), 1);

    let t0 = index_t0(&elf_x86, 0).unwrap();
    assert!(t0.metadata.packer_flags.contains(&PackerFlag::UpxSection));
    assert!(t0.segs.iter().any(|s| s.kind == SegKind::Bss));

    let mut worker = NativeWorker::default();
    let sha = worker.add_sample_bytes(elf_x86.clone());
    let slice_sha = SliceSha256::from_bytes(*sha.as_bytes());

    let resp = worker.handle(&WorkerRequest::AnalyzeT0T1 {
        slice_sha256: slice_sha,
        slice_id: SliceId::Thin,
        slice_offset: 0,
        slice_len: elf_x86.len() as u64,
    });
    let wire = resp.encode_frame().unwrap();
    assert_no_canary_in_bytes(&wire, CANARY, "ELF x86_64 AnalyzeT0T1");

    let WorkerResponse::MechCheckResult(r_sig_ok) = worker.handle(&WorkerRequest::MechCheck {
        slice_sha256: slice_sha,
        entry_va: 0x40_1000,
        claim_kind: ClaimKind::Sig,
        value: ClaimValue::Sig("int sum2(const void *p, int bias)".into()),
    }) else {
        panic!("expected MechCheckResult");
    };
    assert!(r_sig_ok.passed);

    let WorkerResponse::MechCheckResult(r_sig_bad) = worker.handle(&WorkerRequest::MechCheck {
        slice_sha256: slice_sha,
        entry_va: 0x40_1000,
        claim_kind: ClaimKind::Sig,
        value: ClaimValue::Sig("int sum2(const void *p)".into()),
    }) else {
        panic!("expected MechCheckResult");
    };
    assert!(!r_sig_bad.passed);

    let WorkerResponse::MechCheckResult(r_type_ok) = worker.handle(&WorkerRequest::MechCheck {
        slice_sha256: slice_sha,
        entry_va: 0x40_1000,
        claim_kind: ClaimKind::Type,
        value: ClaimValue::Type("struct Pair { uint32_t a; uint32_t b; };".into()),
    }) else {
        panic!("expected MechCheckResult");
    };
    assert!(r_type_ok.passed);

    let WorkerResponse::MechCheckResult(r_bss_ok) = worker.handle(&WorkerRequest::MechCheck {
        slice_sha256: slice_sha,
        entry_va: 0x40_1000,
        claim_kind: ClaimKind::Const,
        value: ClaimValue::Const(ConstClaimValue {
            va: 0x40_4000,
            len: 4,
            bytes: vec![0, 0, 0, 0],
        }),
    }) else {
        panic!("expected MechCheckResult");
    };
    assert!(r_bss_ok.passed);

    let arm_code: [u8; 8] = [0x00, 0x00, 0x01, 0x0b, 0xc0, 0x03, 0x5f, 0xd6];
    let elf_arm = build_synthetic_elf64(183, &arm_code, &rodata, false);
    let scan_arm = scan_slices(&elf_arm).unwrap();
    assert_eq!(scan_arm.format, TargetFormatIsa::ElfAarch64);

    let mut worker_arm = NativeWorker::default();
    let sha_arm = worker_arm.add_sample_bytes(elf_arm.clone());
    let slice_sha_arm = SliceSha256::from_bytes(*sha_arm.as_bytes());
    let resp_arm = worker_arm.handle(&WorkerRequest::AnalyzeT0T1 {
        slice_sha256: slice_sha_arm,
        slice_id: SliceId::Thin,
        slice_offset: 0,
        slice_len: elf_arm.len() as u64,
    });
    let wire_arm = resp_arm.encode_frame().unwrap();
    assert_no_canary_in_bytes(&wire_arm, CANARY, "ELF aarch64 AnalyzeT0T1");

    let WorkerResponse::MechCheckResult(r_arm_sig) = worker_arm.handle(&WorkerRequest::MechCheck {
        slice_sha256: slice_sha_arm,
        entry_va: 0x40_1000,
        claim_kind: ClaimKind::Sig,
        value: ClaimValue::Sig("int add_arm(int a, int b)".into()),
    }) else {
        panic!("expected MechCheckResult");
    };
    assert!(r_arm_sig.passed);
}

fn build_synthetic_pe64(code: &[u8], rdata: &[u8], pdata_entries: &[(u32, u32)]) -> Vec<u8> {
    let mut buf = vec![0u8; 0x1000];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    buf[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    buf[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&3u16.to_le_bytes());
    buf[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());

    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    buf[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes());
    buf[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    buf[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

    let sec_base = opt + 240;
    let write_sec = |buf: &mut [u8],
                     idx: usize,
                     name: &[u8; 8],
                     vsize: u32,
                     rva: u32,
                     raw_sz: u32,
                     raw_off: u32,
                     chars: u32| {
        let s = sec_base + idx * 40;
        buf[s..s + 8].copy_from_slice(name);
        buf[s + 8..s + 12].copy_from_slice(&vsize.to_le_bytes());
        buf[s + 12..s + 16].copy_from_slice(&rva.to_le_bytes());
        buf[s + 16..s + 20].copy_from_slice(&raw_sz.to_le_bytes());
        buf[s + 20..s + 24].copy_from_slice(&raw_off.to_le_bytes());
        buf[s + 36..s + 40].copy_from_slice(&chars.to_le_bytes());
    };

    let pdata_len = (pdata_entries.len() * 12) as u32;
    write_sec(
        &mut buf,
        0,
        b".text\0\0\0",
        code.len() as u32,
        0x1000,
        0x200,
        0x400,
        0x6000_0020,
    );
    write_sec(
        &mut buf,
        1,
        b".rdata\0\0",
        rdata.len() as u32,
        0x2000,
        0x200,
        0x600,
        0x4000_0040,
    );
    write_sec(
        &mut buf,
        2,
        b".pdata\0\0",
        pdata_len,
        0x3000,
        0x200,
        0x800,
        0x4000_0040,
    );

    buf[0x400..0x400 + code.len()].copy_from_slice(code);
    buf[0x600..0x600 + rdata.len()].copy_from_slice(rdata);
    for (i, &(begin_rva, end_rva)) in pdata_entries.iter().enumerate() {
        let off = 0x800 + i * 12;
        buf[off..off + 4].copy_from_slice(&begin_rva.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&end_rva.to_le_bytes());
        buf[off + 8..off + 12].copy_from_slice(&0u32.to_le_bytes());
    }

    buf
}

#[test]
fn synthetic_pe_x86_64_with_pdata_win64_mech_check_and_leak_check() {
    let mut code = vec![0x90u8; 0x20];
    code[0..4].copy_from_slice(&[0x8d, 0x04, 0x11, 0xc3]);
    code[0x10..0x14].copy_from_slice(&[0x8b, 0x41, 0x08, 0xc3]);

    let mut rdata = Vec::new();
    rdata.extend_from_slice(format!("{CANARY}_pe_rdata\0").as_bytes());
    for u in format!("{CANARY}_pe_u16").encode_utf16() {
        rdata.extend_from_slice(&u.to_le_bytes());
    }
    rdata.extend_from_slice(&[0, 0]);

    let pe = build_synthetic_pe64(&code, &rdata, &[(0x1000, 0x1004), (0x1010, 0x1014)]);

    let scan = scan_slices(&pe).unwrap();
    assert_eq!(scan.format, TargetFormatIsa::PeX86_64);
    assert_eq!(scan.slices.len(), 1);

    let mut worker = NativeWorker::default();
    let sha = worker.add_sample_bytes(pe.clone());
    let slice_sha = SliceSha256::from_bytes(*sha.as_bytes());

    let resp = worker.handle(&WorkerRequest::AnalyzeT0T1 {
        slice_sha256: slice_sha,
        slice_id: SliceId::Thin,
        slice_offset: 0,
        slice_len: pe.len() as u64,
    });
    let wire = resp.encode_frame().unwrap();
    assert_no_canary_in_bytes(&wire, CANARY, "PE x86_64 AnalyzeT0T1");

    let WorkerResponse::T0T1Result(facts) =
        WorkerResponse::decode_frame(&wire, MAX_FRAME_LEN).unwrap()
    else {
        panic!("expected T0T1Result");
    };
    assert_eq!(facts.format, TargetFormatIsa::PeX86_64);
    assert!(facts.fns.iter().any(|f| f.entry_va == 0x1_4000_1000));
    assert!(facts.fns.iter().any(|f| f.entry_va == 0x1_4000_1010));
    assert!(
        facts.strs.len() >= 2,
        "expected both ASCII and UTF-16LE strings"
    );

    let WorkerResponse::MechCheckResult(r_ok) = worker.handle(&WorkerRequest::MechCheck {
        slice_sha256: slice_sha,
        entry_va: 0x1_4000_1000,
        claim_kind: ClaimKind::Sig,
        value: ClaimValue::Sig("int win_add(int a, int b)".into()),
    }) else {
        panic!("expected MechCheckResult");
    };
    assert!(r_ok.passed);

    let WorkerResponse::MechCheckResult(r_ty_ok) = worker.handle(&WorkerRequest::MechCheck {
        slice_sha256: slice_sha,
        entry_va: 0x1_4000_1010,
        claim_kind: ClaimKind::Type,
        value: ClaimValue::Type("struct WinS { long a; long b; int c; };".into()),
    }) else {
        panic!("expected MechCheckResult");
    };
    assert!(
        r_ty_ok.passed,
        "expected LLP64 offset +8 match: {r_ty_ok:?}"
    );
}

#[test]
fn cleanroom_macho_arm64e_userland24_pac_chained_fixups_walk_and_redaction() {
    let mut img = vec![0u8; 0x2400];

    img[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    img[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    img[8..12].copy_from_slice(&0x8000_0002u32.to_le_bytes());
    img[12..16].copy_from_slice(&2u32.to_le_bytes());
    img[16..20].copy_from_slice(&4u32.to_le_bytes());
    let sizeofcmds: u32 = 72 + 72 + 16 + 16;
    img[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());

    let mut pos = 32usize;
    let mut write_seg = |name: &[u8], vmaddr: u64, vmsize: u64, fileoff: u64, filesize: u64| {
        img[pos..pos + 4].copy_from_slice(&0x19u32.to_le_bytes());
        img[pos + 4..pos + 8].copy_from_slice(&72u32.to_le_bytes());
        img[pos + 8..pos + 8 + name.len()].copy_from_slice(name);
        img[pos + 24..pos + 32].copy_from_slice(&vmaddr.to_le_bytes());
        img[pos + 32..pos + 40].copy_from_slice(&vmsize.to_le_bytes());
        img[pos + 40..pos + 48].copy_from_slice(&fileoff.to_le_bytes());
        img[pos + 48..pos + 56].copy_from_slice(&filesize.to_le_bytes());
        pos += 72;
    };
    write_seg(b"__TEXT", 0x1_0000_0000, 0x1000, 0, 0x1000);
    write_seg(b"__DATA", 0x1_0000_1000, 0x1000, 0x1000, 0x1000);

    img[pos..pos + 4].copy_from_slice(&0x8000_0034u32.to_le_bytes());
    img[pos + 4..pos + 8].copy_from_slice(&16u32.to_le_bytes());
    img[pos + 8..pos + 12].copy_from_slice(&0x2000u32.to_le_bytes());
    img[pos + 12..pos + 16].copy_from_slice(&0x200u32.to_le_bytes());
    pos += 16;

    img[pos..pos + 4].copy_from_slice(&0x26u32.to_le_bytes());
    img[pos + 4..pos + 8].copy_from_slice(&16u32.to_le_bytes());
    img[pos + 8..pos + 12].copy_from_slice(&0x2200u32.to_le_bytes());
    img[pos + 12..pos + 16].copy_from_slice(&8u32.to_le_bytes());

    let ptr0: u64 = (1u64 << 63) | (2u64 << 51) | (1u64 << 48) | (0x55aau64 << 32) | 0x400;
    let ptr1: u64 = (1u64 << 63) | (1u64 << 62) | (2u64 << 51) | (1u64 << 49);
    let ptr2: u64 = (1u64 << 63) | (1u64 << 62) | (2u64 << 49) | 1u64;
    img[0x1000..0x1008].copy_from_slice(&ptr0.to_le_bytes());
    img[0x1008..0x1010].copy_from_slice(&ptr1.to_le_bytes());
    img[0x1010..0x1018].copy_from_slice(&ptr2.to_le_bytes());

    let cf = 0x2000usize;
    img[cf..cf + 4].copy_from_slice(&0u32.to_le_bytes());
    img[cf + 4..cf + 8].copy_from_slice(&0x20u32.to_le_bytes());
    img[cf + 8..cf + 12].copy_from_slice(&0x60u32.to_le_bytes());
    img[cf + 12..cf + 16].copy_from_slice(&0x80u32.to_le_bytes());
    img[cf + 16..cf + 20].copy_from_slice(&2u32.to_le_bytes());
    img[cf + 20..cf + 24].copy_from_slice(&1u32.to_le_bytes());
    img[cf + 24..cf + 28].copy_from_slice(&0u32.to_le_bytes());

    img[cf + 0x20..cf + 0x24].copy_from_slice(&2u32.to_le_bytes());
    img[cf + 0x24..cf + 0x28].copy_from_slice(&0u32.to_le_bytes());
    img[cf + 0x28..cf + 0x2c].copy_from_slice(&0x10u32.to_le_bytes());

    img[cf + 0x30..cf + 0x34].copy_from_slice(&24u32.to_le_bytes());
    img[cf + 0x34..cf + 0x36].copy_from_slice(&4096u16.to_le_bytes());
    img[cf + 0x36..cf + 0x38].copy_from_slice(&12u16.to_le_bytes());
    img[cf + 0x38..cf + 0x40].copy_from_slice(&0x1000u64.to_le_bytes());
    img[cf + 0x44..cf + 0x46].copy_from_slice(&1u16.to_le_bytes());
    img[cf + 0x46..cf + 0x48].copy_from_slice(&0u16.to_le_bytes());

    let imp0: u32 = 1;
    let imp1: u32 = 1 | (6 << 9);
    img[cf + 0x60..cf + 0x64].copy_from_slice(&imp0.to_le_bytes());
    img[cf + 0x64..cf + 0x68].copy_from_slice(&imp1.to_le_bytes());

    let syms = format!("_exit\0{CANARY}_secret_sym\0");
    img[cf + 0x80..cf + 0x80 + syms.len()].copy_from_slice(syms.as_bytes());

    img[0x2200..0x2203].copy_from_slice(&[0x80, 0x08, 0x00]);

    let mc = parse_macho_cleanroom(&img, &CompositeDemangler).unwrap();
    assert_eq!(mc.function_starts, vec![0x1_0000_0400]);

    let info = mc.chained_fixups.unwrap();
    assert!(
        info.pointer_formats
            .contains(&ChainedPtrFormat::Arm64eUserland24)
    );
    assert_eq!(info.pac_fixup_count, 3);
    assert_eq!(
        info.fixup_ranges,
        vec![(0x1_0000_1000, 8), (0x1_0000_1008, 8), (0x1_0000_1010, 8)]
    );
    assert_eq!(info.rebases.len(), 1);
    assert_eq!(info.rebases[0].target_va, 0x1_0000_0400);
    assert_eq!(info.rebases[0].pac.unwrap().key, PacKey::Ia);
    assert!(info.rebases[0].pac.unwrap().addr_diversified);
    assert_eq!(info.rebases[0].pac.unwrap().diversity, 0x55aa);

    assert_eq!(info.binds.len(), 2);
    assert_eq!(
        info.binds[0].safe_token.and_then(safe_token_name),
        Some("_exit")
    );
    assert!(info.binds[0].is_noreturn);
    assert_eq!(info.binds[0].pac.unwrap().key, PacKey::Ib);

    assert_eq!(info.binds[1].safe_token, None);
    assert!(!info.binds[1].is_noreturn);
    assert_eq!(info.binds[1].pac.unwrap().key, PacKey::Da);

    let dbg = format!("{info:?}");
    assert_no_canary_in_bytes(dbg.as_bytes(), CANARY, "ChainedFixupsInfo debug");
}

#[derive(Clone, Copy)]
struct EncCmd {
    is_64: bool,
    cmdsize: u32,
    cryptid: u32,
}

fn build_synthetic_macho_with_encryption(
    is_64: bool,
    big_endian: bool,
    cputype: u32,
    cpusubtype: u32,
    enc: EncCmd,
) -> Vec<u8> {
    const FILE_LEN: usize = 0x1000;
    let mut img = vec![0u8; FILE_LEN];
    let put32 = |img: &mut [u8], off: usize, v: u32| {
        let b = if big_endian {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        img[off..off + 4].copy_from_slice(&b);
    };
    let put64 = |img: &mut [u8], off: usize, v: u64| {
        let b = if big_endian {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        img[off..off + 8].copy_from_slice(&b);
    };

    let (magic, header_size, seg_cmd, seg_size) = if is_64 {
        (0xfeed_facfu32, 32usize, 0x19u32, 72u32)
    } else {
        (0xfeed_faceu32, 28usize, 0x01u32, 56u32)
    };
    put32(&mut img, 0, magic);
    put32(&mut img, 4, cputype);
    put32(&mut img, 8, cpusubtype);
    put32(&mut img, 12, 2);
    put32(&mut img, 16, 2);
    put32(&mut img, 20, seg_size + enc.cmdsize);

    let mut pos = header_size;
    put32(&mut img, pos, seg_cmd);
    put32(&mut img, pos + 4, seg_size);
    img[pos + 8..pos + 14].copy_from_slice(b"__TEXT");
    if is_64 {
        put64(&mut img, pos + 24, 0x1_0000_0000);
        put64(&mut img, pos + 32, FILE_LEN as u64);
        put64(&mut img, pos + 40, 0);
        put64(&mut img, pos + 48, FILE_LEN as u64);
        put32(&mut img, pos + 56, 5);
        put32(&mut img, pos + 60, 5);
    } else {
        put32(&mut img, pos + 24, 0x4000);
        put32(&mut img, pos + 28, FILE_LEN as u32);
        put32(&mut img, pos + 32, 0);
        put32(&mut img, pos + 36, FILE_LEN as u32);
        put32(&mut img, pos + 40, 5);
        put32(&mut img, pos + 44, 5);
    }
    pos += seg_size as usize;

    let fields: [u32; 5] = [
        if enc.is_64 { 0x2c } else { 0x21 },
        enc.cmdsize,
        0x400,
        0x800,
        enc.cryptid,
    ];
    for (i, v) in fields.iter().enumerate() {
        if (i + 1) * 4 <= enc.cmdsize as usize {
            put32(&mut img, pos + i * 4, *v);
        }
    }
    img
}

const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const CPU_TYPE_ARM: u32 = 12;
const ENC64: EncCmd = EncCmd {
    is_64: true,
    cmdsize: 24,
    cryptid: 0,
};

fn worker_slice_scan(worker: &mut NativeWorker, bytes: &[u8]) -> WorkerResponse {
    let bin_sha = worker.add_sample_bytes(bytes.to_vec());
    worker.handle(&WorkerRequest::SliceScan {
        binary_sha256: bin_sha,
        file_size: bytes.len() as u64,
    })
}

fn worker_analyze_thin(worker: &mut NativeWorker, bytes: &[u8]) -> WorkerResponse {
    worker.handle(&WorkerRequest::AnalyzeT0T1 {
        slice_sha256: SliceSha256::digest(bytes),
        slice_id: SliceId::Thin,
        slice_offset: 0,
        slice_len: bytes.len() as u64,
    })
}

fn assert_fairplay(resp: &WorkerResponse, cryptid: u64, context: &str) {
    match resp {
        WorkerResponse::Error(e) => {
            assert_eq!(e.code, ErrorCode::FairplayEncrypted, "{context}");
            assert_eq!(e.detail, cryptid, "{context}");
        }
        other => panic!("{context}: expected E_FAIRPLAY_ENCRYPTED, got {other:?}"),
    }
}

#[test]
fn fairplay_encrypted_macho64_fails_closed_in_slice_scan_and_analyze() {
    let enc = EncCmd {
        cryptid: 1,
        ..ENC64
    };
    let img = build_synthetic_macho_with_encryption(true, false, CPU_TYPE_ARM64, 0, enc);

    let err = check_macho_not_fairplay_encrypted(&img).unwrap_err();
    assert_eq!((err.code, err.detail), (ErrorCode::FairplayEncrypted, 1));
    assert_eq!(
        scan_slices(&img).unwrap_err().code,
        ErrorCode::FairplayEncrypted
    );
    assert_eq!(
        index_t0(&img, 0).unwrap_err().code,
        ErrorCode::FairplayEncrypted
    );

    let mut worker = NativeWorker::default();
    let resp = worker_slice_scan(&mut worker, &img);
    assert_fairplay(&resp, 1, "SliceScan on encrypted Mach-O 64");
    let resp = worker_analyze_thin(&mut worker, &img);
    assert_fairplay(&resp, 1, "AnalyzeT0T1 on encrypted Mach-O 64");

    assert_eq!(
        inspect_macho_encryption(&img),
        Some(EncryptionInfo {
            cryptoff: 0x400,
            cryptsize: 0x800,
            cryptid: 1,
            is_64: true,
        })
    );

    let be = build_synthetic_macho_with_encryption(true, true, CPU_TYPE_ARM64, 0, enc);
    let err = check_macho_not_fairplay_encrypted(&be).unwrap_err();
    assert_eq!((err.code, err.detail), (ErrorCode::FairplayEncrypted, 1));
}

#[test]
fn fairplay_encrypted_macho32_fails_closed_both_endiannesses() {
    for big_endian in [false, true] {
        let enc = EncCmd {
            is_64: false,
            cmdsize: 20,
            cryptid: 1,
        };
        let img = build_synthetic_macho_with_encryption(false, big_endian, CPU_TYPE_ARM, 9, enc);
        let err = check_macho_not_fairplay_encrypted(&img).unwrap_err();
        assert_eq!((err.code, err.detail), (ErrorCode::FairplayEncrypted, 1));
        assert_eq!(
            scan_slices(&img).unwrap_err().code,
            ErrorCode::FairplayEncrypted
        );
        let info = inspect_macho_encryption(&img).unwrap();
        assert!(!info.is_64);
        assert_eq!(info.cryptid, 1);
    }
}

#[test]
fn decrypted_macho64_cryptid_zero_passes_gate_and_slice_scan() {
    let img = build_synthetic_macho_with_encryption(true, false, CPU_TYPE_ARM64, 0, ENC64);
    check_macho_not_fairplay_encrypted(&img).unwrap();

    let mut worker = NativeWorker::default();
    match worker_slice_scan(&mut worker, &img) {
        WorkerResponse::SliceTable { format, slices } => {
            assert_eq!(format, TargetFormatIsa::MachoArm64);
            assert_eq!(slices.len(), 1);
            assert_eq!(slices[0].slice_id, SliceId::Thin);
        }
        other => panic!("expected SliceTable, got {other:?}"),
    }

    let mc = parse_macho_cleanroom(&img, &CompositeDemangler).unwrap();
    assert_eq!(
        mc.encryption_info,
        Some(EncryptionInfo {
            cryptoff: 0x400,
            cryptsize: 0x800,
            cryptid: 0,
            is_64: true,
        })
    );
}

#[test]
fn fat_macho_with_one_encrypted_slice_fails_closed() {
    let clean = build_synthetic_macho_with_encryption(true, false, CPU_TYPE_ARM64, 0, ENC64);
    let encrypted = build_synthetic_macho_with_encryption(
        true,
        false,
        CPU_TYPE_X86_64,
        3,
        EncCmd {
            cryptid: 1,
            ..ENC64
        },
    );

    let mut fat = vec![0u8; 0x3000];
    fat[0..4].copy_from_slice(&0xcafe_babeu32.to_be_bytes());
    fat[4..8].copy_from_slice(&2u32.to_be_bytes());
    for (i, (cputype, cpusubtype, offset)) in [
        (CPU_TYPE_ARM64, 0u32, 0x1000u32),
        (CPU_TYPE_X86_64, 3u32, 0x2000u32),
    ]
    .into_iter()
    .enumerate()
    {
        let a = 8 + i * 20;
        fat[a..a + 4].copy_from_slice(&cputype.to_be_bytes());
        fat[a + 4..a + 8].copy_from_slice(&cpusubtype.to_be_bytes());
        fat[a + 8..a + 12].copy_from_slice(&offset.to_be_bytes());
        fat[a + 12..a + 16].copy_from_slice(&0x1000u32.to_be_bytes());
        fat[a + 16..a + 20].copy_from_slice(&12u32.to_be_bytes());
    }
    fat[0x1000..0x2000].copy_from_slice(&clean);
    fat[0x2000..0x3000].copy_from_slice(&encrypted);

    let mut fat_clean = fat.clone();
    fat_clean[0x2000..0x3000].copy_from_slice(&build_synthetic_macho_with_encryption(
        true,
        false,
        CPU_TYPE_X86_64,
        3,
        ENC64,
    ));
    assert_eq!(scan_slices(&fat_clean).unwrap().slices.len(), 2);

    let mut worker = NativeWorker::default();
    let resp = worker_slice_scan(&mut worker, &fat);
    assert_fairplay(&resp, 1, "SliceScan on fat Mach-O with one encrypted slice");
}

#[test]
fn malformed_encryption_and_load_commands_fail_closed_with_validation_failed() {
    let img = build_synthetic_macho_with_encryption(
        true,
        false,
        CPU_TYPE_ARM64,
        0,
        EncCmd {
            cmdsize: 16,
            cryptid: 1,
            ..ENC64
        },
    );
    let err = check_macho_not_fairplay_encrypted(&img).unwrap_err();
    assert_eq!(err.code, ErrorCode::ValidationFailed);
    assert_eq!(
        scan_slices(&img).unwrap_err().code,
        ErrorCode::ValidationFailed
    );
    assert_eq!(inspect_macho_encryption(&img), None);
    let mut worker = NativeWorker::default();
    match worker_slice_scan(&mut worker, &img) {
        WorkerResponse::Error(e) => assert_eq!(e.code, ErrorCode::ValidationFailed),
        other => panic!("expected E_VALIDATION_FAILED, got {other:?}"),
    }

    let img = build_synthetic_macho_with_encryption(
        true,
        false,
        CPU_TYPE_ARM64,
        0,
        EncCmd {
            cmdsize: 20,
            ..ENC64
        },
    );
    assert_eq!(
        check_macho_not_fairplay_encrypted(&img).unwrap_err().code,
        ErrorCode::ValidationFailed
    );

    let base = build_synthetic_macho_with_encryption(true, false, CPU_TYPE_ARM64, 0, ENC64);
    let enc_pos = 32 + 72;

    let mut bad = base.clone();
    bad[enc_pos + 4..enc_pos + 8].copy_from_slice(&4u32.to_le_bytes());
    assert_eq!(
        check_macho_not_fairplay_encrypted(&bad).unwrap_err().code,
        ErrorCode::ValidationFailed
    );

    let mut bad = base.clone();
    bad[enc_pos + 4..enc_pos + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        check_macho_not_fairplay_encrypted(&bad).unwrap_err().code,
        ErrorCode::ValidationFailed
    );

    let mut bad = base.clone();
    bad[16..20].copy_from_slice(&4097u32.to_le_bytes());
    assert_eq!(
        check_macho_not_fairplay_encrypted(&bad).unwrap_err().code,
        ErrorCode::ValidationFailed
    );

    let mut bad = base.clone();
    bad[16..20].copy_from_slice(&3u32.to_le_bytes());
    assert_eq!(
        check_macho_not_fairplay_encrypted(&bad).unwrap_err().code,
        ErrorCode::ValidationFailed
    );

    let mut bad = base;
    bad[enc_pos + 12..enc_pos + 16].copy_from_slice(&0x1_0000u32.to_le_bytes());
    assert_eq!(
        check_macho_not_fairplay_encrypted(&bad).unwrap_err().code,
        ErrorCode::ValidationFailed
    );

    check_macho_not_fairplay_encrypted(b"\x7fELF\x02\x01\x01\x00").unwrap();
    check_macho_not_fairplay_encrypted(b"").unwrap();
}

#[test]
fn slice_scan_on_zip_returns_zip_container_detected() {
    let mut zip = b"PK\x03\x04\x14\x00\x00\x00\x08\x00".to_vec();
    zip.resize(64, 0);
    let mut worker = NativeWorker::default();
    assert!(matches!(
        worker_slice_scan(&mut worker, &zip),
        WorkerResponse::ZipContainerDetected
    ));

    let mut empty_zip = vec![0u8; 22];
    empty_zip[..4].copy_from_slice(b"PK\x05\x06");
    assert!(matches!(
        worker_slice_scan(&mut worker, &empty_zip),
        WorkerResponse::ZipContainerDetected
    ));

    assert_eq!(scan_slices(&zip).unwrap_err().code, ErrorCode::Unsupported);
}

#[test]
fn stdio_serve_loop_handles_multiple_requests_and_errors_cleanly() {
    let x86_code: [u8; 4] = [0x8d, 0x04, 0x37, 0xc3];
    let rodata = format!("{CANARY}_serve_loop\0");
    let elf = build_synthetic_elf64(62, &x86_code, rodata.as_bytes(), false);

    let mut worker = NativeWorker::default();
    let bin_sha = worker.add_sample_bytes(elf.clone());
    let slice_sha = SliceSha256::from_bytes(*bin_sha.as_bytes());

    let mut stdin_bytes = Vec::new();
    stdin_bytes.extend_from_slice(
        &WorkerRequest::SliceScan {
            binary_sha256: bin_sha,
            file_size: elf.len() as u64,
        }
        .encode_frame()
        .unwrap(),
    );
    stdin_bytes.extend_from_slice(
        &WorkerRequest::AnalyzeT0T1 {
            slice_sha256: slice_sha,
            slice_id: SliceId::Thin,
            slice_offset: 0,
            slice_len: elf.len() as u64,
        }
        .encode_frame()
        .unwrap(),
    );
    stdin_bytes.extend_from_slice(
        &WorkerRequest::MechCheck {
            slice_sha256: slice_sha,
            entry_va: 0x40_1000,
            claim_kind: ClaimKind::Sig,
            value: ClaimValue::Sig("int add_xy(int x, int y)".into()),
        }
        .encode_frame()
        .unwrap(),
    );
    stdin_bytes.extend_from_slice(
        &WorkerRequest::DecompileT2 {
            slice_sha256: slice_sha,
            entry_va: 0x40_1000,
        }
        .encode_frame()
        .unwrap(),
    );

    let mut stdout_bytes = Vec::new();
    serve(&mut worker, Cursor::new(stdin_bytes), &mut stdout_bytes).unwrap();

    assert_no_canary_in_bytes(&stdout_bytes, CANARY, "stdio serve() full output stream");

    let mut cursor = Cursor::new(stdout_bytes);
    let r1: WorkerResponse = lyse_proto::wire::read_frame(&mut cursor, MAX_FRAME_LEN).unwrap();
    let r2: WorkerResponse = lyse_proto::wire::read_frame(&mut cursor, MAX_FRAME_LEN).unwrap();
    let r3: WorkerResponse = lyse_proto::wire::read_frame(&mut cursor, MAX_FRAME_LEN).unwrap();
    let r4: WorkerResponse = lyse_proto::wire::read_frame(&mut cursor, MAX_FRAME_LEN).unwrap();

    assert!(matches!(
        r1,
        WorkerResponse::SliceTable {
            format: TargetFormatIsa::ElfX86_64,
            ..
        }
    ));
    assert!(matches!(r2, WorkerResponse::T0T1Result(_)));
    assert!(matches!(
        r3,
        WorkerResponse::MechCheckResult(m) if m.passed
    ));
    assert!(matches!(
        r4,
        WorkerResponse::Error(e) if e.code == ErrorCode::Unsupported
    ));
}

#[test]
fn synthetic_elf_x86_64_fn_flags_end_to_end_through_wire() {
    let code: [u8; 22] = [
        0x48, 0x8d, 0x35, 0xf9, 0x0f, 0x00, 0x00, 0x31, 0xc0, 0xf2, 0x0f, 0x38, 0xf0, 0x06, 0x48,
        0xff, 0xc6, 0xff, 0xcf, 0x75, 0xf4, 0xc3,
    ];
    let rodata = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
        0x76,
    ];
    let elf = build_synthetic_elf64(62, &code, &rodata, false);
    let t0 = index_t0(&elf, 0).unwrap();
    assert!(t0.str_by_va.contains_key(&0x40_2000));
    let t1 = analyze_t1(t0, &elf, &FlirtBank::empty());
    let f = t1
        .facts
        .fns
        .iter()
        .find(|f| f.entry_va == 0x40_1000)
        .expect("entry function");
    assert_eq!(
        f.flags,
        FN_FLAG_LOOP | FN_FLAG_CRYPTO_ISA | FN_FLAG_CRYPTO_CONST | FN_FLAG_RODATA_REF,
        "flags = {:?}",
        lyse_proto::wire::fn_flags_labels(f.flags)
    );
    assert!(t1.facts.fns.iter().all(|f| f.flags & !FN_FLAGS_KNOWN == 0));

    let wire = WorkerResponse::T0T1Result(Box::new(t1.facts.clone()))
        .encode_frame()
        .unwrap();
    let WorkerResponse::T0T1Result(back) =
        WorkerResponse::decode_frame(&wire, MAX_FRAME_LEN).unwrap()
    else {
        panic!("expected T0T1Result");
    };
    assert_eq!(back.fns, t1.facts.fns);
}
