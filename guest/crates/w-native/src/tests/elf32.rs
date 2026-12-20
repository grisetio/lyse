use lyse_disasm::{Isa, MemRefKind};
use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::claim::{ClaimValue, ConstClaimValue};
use lyse_proto::id::{SliceId, SliceSha256};
use lyse_proto::token::{Token, lookup_mnemonic};
use lyse_proto::wire::{FN_FLAG_SWITCH, WireCodec, WorkerRequest, WorkerResponse, XrefKind};

use super::{CANARY, assert_no_canary_in_bytes, build_synthetic_elf64};
use crate::flirt::FlirtBank;
use crate::mech_check::MechReason;
use crate::slice::scan_slices;
use crate::t0::index_t0;
use crate::t1::analyze_t1;
use crate::worker::NativeWorker;

const EM_386: u16 = 3;
const EM_MIPS: u16 = 8;
const EM_ARM: u16 = 40;
const EM_RISCV: u16 = 243;

struct Sym32<'a> {
    name: &'a str,
    value: u32,
    size: u32,
}

struct Header32 {
    machine: u16,
    e_flags: u32,
    entry: u32,
}

fn build_synthetic_elf32(
    Header32 {
        machine,
        e_flags,
        entry,
    }: Header32,
    text_va: u32,
    code: &[u8],
    rodata_va: u32,
    rodata: &[u8],
    syms: &[Sym32<'_>],
) -> Vec<u8> {
    let mut buf = vec![0u8; 0x3c00];
    let put16 = |b: &mut [u8], at: usize, v: u16| b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let put32 = |b: &mut [u8], at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());

    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 1;
    buf[5] = 1;
    buf[6] = 1;
    put16(&mut buf, 16, 2);
    put16(&mut buf, 18, machine);
    put32(&mut buf, 20, 1);
    put32(&mut buf, 24, entry);
    put32(&mut buf, 28, 52);
    put32(&mut buf, 32, 0x3900);
    put32(&mut buf, 36, e_flags);
    put16(&mut buf, 40, 52);
    put16(&mut buf, 42, 32);
    put16(&mut buf, 44, 2);
    put16(&mut buf, 46, 40);
    put16(&mut buf, 48, 6);
    put16(&mut buf, 50, 5);

    for (i, (flags, off, va, len)) in [
        (5u32, 0x1000u32, text_va, code.len() as u32),
        (4, 0x2000, rodata_va, rodata.len() as u32),
    ]
    .into_iter()
    .enumerate()
    {
        let p = 52 + i * 32;
        put32(&mut buf, p, 1);
        put32(&mut buf, p + 4, off);
        put32(&mut buf, p + 8, va);
        put32(&mut buf, p + 12, va);
        put32(&mut buf, p + 16, len);
        put32(&mut buf, p + 20, len);
        put32(&mut buf, p + 24, flags);
        put32(&mut buf, p + 28, 0x1000);
    }

    buf[0x1000..0x1000 + code.len()].copy_from_slice(code);
    buf[0x2000..0x2000 + rodata.len()].copy_from_slice(rodata);

    let mut strtab = vec![0u8];
    for (i, sym) in syms.iter().enumerate() {
        let name_off = strtab.len() as u32;
        strtab.extend_from_slice(sym.name.as_bytes());
        strtab.push(0);
        let s = 0x3000 + (i + 1) * 16;
        put32(&mut buf, s, name_off);
        put32(&mut buf, s + 4, sym.value);
        put32(&mut buf, s + 8, sym.size);
        buf[s + 12] = (1 << 4) | 2;
        put16(&mut buf, s + 14, 1);
    }
    buf[0x3400..0x3400 + strtab.len()].copy_from_slice(&strtab);

    let mut shstrtab = vec![0u8];
    let mut name = |n: &str| {
        let off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(n.as_bytes());
        shstrtab.push(0);
        off
    };
    let names = [
        name(".text"),
        name(".rodata"),
        name(".symtab"),
        name(".strtab"),
        name(".shstrtab"),
    ];
    buf[0x3800..0x3800 + shstrtab.len()].copy_from_slice(&shstrtab);

    let shdrs = [
        (names[0], 1, 6, text_va, 0x1000, code.len() as u32, 0, 0, 0),
        (
            names[1],
            1,
            2,
            rodata_va,
            0x2000,
            rodata.len() as u32,
            0,
            0,
            0,
        ),
        (
            names[2],
            2,
            0,
            0,
            0x3000,
            (syms.len() as u32 + 1) * 16,
            4,
            1,
            16,
        ),
        (names[3], 3, 0, 0, 0x3400, strtab.len() as u32, 0, 0, 0),
        (names[4], 3, 0, 0, 0x3800, shstrtab.len() as u32, 0, 0, 0),
    ];
    for (i, (nm, ty, fl, addr, off, size, link, info, entsize)) in shdrs.into_iter().enumerate() {
        let s = 0x3900 + (i + 1) * 40;
        put32(&mut buf, s, nm);
        put32(&mut buf, s + 4, ty);
        put32(&mut buf, s + 8, fl);
        put32(&mut buf, s + 12, addr);
        put32(&mut buf, s + 16, off);
        put32(&mut buf, s + 20, size);
        put32(&mut buf, s + 24, link);
        put32(&mut buf, s + 28, info);
        put32(&mut buf, s + 32, 4);
        put32(&mut buf, s + 36, entsize);
    }
    buf
}

fn analyze_on_worker(bytes: &[u8]) -> (NativeWorker, SliceSha256, WorkerResponse) {
    let mut worker = NativeWorker::default();
    let sha = worker.add_sample_bytes(bytes.to_vec());
    let slice_sha = SliceSha256::from_bytes(*sha.as_bytes());
    let resp = worker.handle(&WorkerRequest::AnalyzeT0T1 {
        slice_sha256: slice_sha,
        slice_id: SliceId::Thin,
        slice_offset: 0,
        slice_len: bytes.len() as u64,
    });
    (worker, slice_sha, resp)
}

fn mech(
    worker: &mut NativeWorker,
    slice_sha256: SliceSha256,
    entry_va: u64,
    value: ClaimValue,
) -> (bool, u16) {
    let WorkerResponse::MechCheckResult(r) = worker.handle(&WorkerRequest::MechCheck {
        slice_sha256,
        entry_va,
        claim_kind: value.kind(),
        value,
    }) else {
        panic!("expected MechCheckResult");
    };
    (r.passed, r.reason_code)
}

const X86_TEXT: u32 = 0x0804_9000;
const X86_RODATA: u32 = 0x0804_a000;

fn i386_fixture() -> Vec<u8> {
    #[rustfmt::skip]
    let code: Vec<u8> = vec![
        0x8b, 0x44, 0x24, 0x04,
        0x8b, 0x48, 0x04,
        0x03, 0x08,
        0x03, 0x4c, 0x24, 0x08,
        0x89, 0xc8,
        0xc3,
        0x8b, 0x44, 0x24, 0x04,
        0x83, 0xf8, 0x03,
        0x77, 0x1f,
        0xff, 0x24, 0x85, 0x00, 0xa0, 0x04, 0x08,
        0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3,
        0xb8, 0x14, 0x00, 0x00, 0x00, 0xc3,
        0xb8, 0x1e, 0x00, 0x00, 0x00, 0xc3,
        0xb8, 0x28, 0x00, 0x00, 0x00, 0xc3,
        0x31, 0xc0, 0xc3,
    ];
    let mut rodata = Vec::new();
    for case in [0x20u32, 0x26, 0x2c, 0x32] {
        rodata.extend_from_slice(&(X86_TEXT + case).to_le_bytes());
    }
    rodata.extend_from_slice(format!("{CANARY}_elf32_x86\0").as_bytes());
    build_synthetic_elf32(
        Header32 {
            machine: EM_386,
            e_flags: 0,
            entry: X86_TEXT,
        },
        X86_TEXT,
        &code,
        X86_RODATA,
        &rodata,
        &[
            Sym32 {
                name: &format!("{CANARY}_sum_pair"),
                value: X86_TEXT,
                size: 0x10,
            },
            Sym32 {
                name: &format!("{CANARY}_dispatch"),
                value: X86_TEXT + 0x10,
                size: 0x2b,
            },
        ],
    )
}

#[test]
fn elf_x86_t0_t1_indexes_functions_jump_tables_and_mech_checks() {
    let elf = i386_fixture();
    assert_eq!(scan_slices(&elf).unwrap().format, TargetFormatIsa::ElfX86);

    let t0 = index_t0(&elf, 0).unwrap();
    assert_eq!(t0.format, TargetFormatIsa::ElfX86);
    assert_eq!(t0.isa, Some(Isa::X86));
    assert!(
        t0.segs
            .iter()
            .any(|s| s.va == u64::from(X86_TEXT) && s.perms == 0b101)
    );
    assert!(
        t0.data_regions
            .iter()
            .any(|r| r.va == u64::from(X86_RODATA))
    );
    assert_eq!(t0.syms.len(), 2);

    let t1 = analyze_t1(t0, &elf, &FlirtBank::empty());
    let analysis = t1.analysis.as_ref().expect("x86 has a disassembler");
    let dispatch_va = u64::from(X86_TEXT + 0x10);
    let dispatch = analysis.function(dispatch_va).expect("dispatch recovered");
    assert_eq!(dispatch.isa, Isa::X86);
    assert_eq!(dispatch.jump_tables.len(), 1, "jump table from .rodata");
    let table = &dispatch.jump_tables[0];
    assert_eq!(table.table_va, u64::from(X86_RODATA));
    assert!(table.bounded);
    let cases: Vec<u64> = [0x20u32, 0x26, 0x2c, 0x32]
        .iter()
        .map(|&c| u64::from(X86_TEXT + c))
        .collect();
    assert_eq!(table.targets, cases);
    for case in &cases {
        assert!(
            dispatch.blocks.iter().any(|b| b.start_va == *case),
            "case block 0x{case:x} missing"
        );
    }
    assert!(
        dispatch
            .xrefs
            .iter()
            .any(|x| x.kind == MemRefKind::JumpTable && x.to_va == u64::from(X86_RODATA))
    );

    let rec = t1
        .facts
        .fns
        .iter()
        .find(|f| f.entry_va == dispatch_va)
        .unwrap();
    assert_ne!(rec.flags & FN_FLAG_SWITCH, 0);
    assert!(rec.sym.is_some());
    assert!(t1.facts.xrefs.iter().any(|x| {
        x.from_va == table.jump_va && x.to_va == u64::from(X86_RODATA) && x.kind == XrefKind::Read
    }));
    let stream = t1
        .facts
        .asm_streams
        .iter()
        .find(|s| s.entry_va == u64::from(X86_TEXT))
        .unwrap();
    let mov = lookup_mnemonic("mov").unwrap();
    assert!(stream.tokens.contains(&Token::Mnemonic(mov)));
    assert!(
        !stream.tokens.iter().any(|t| matches!(t, Token::Diag(_))),
        "{:?}",
        stream.tokens
    );

    let (mut worker, sha, resp) = analyze_on_worker(&elf);
    let wire = resp.encode_frame().unwrap();
    assert_no_canary_in_bytes(&wire, CANARY, "ELF x86 AnalyzeT0T1");

    let entry = u64::from(X86_TEXT);
    let ok = ClaimValue::Sig("int sum_pair(const struct P *p, int bias)".into());
    assert_eq!(mech(&mut worker, sha, entry, ok), (true, 0));
    let low = ClaimValue::Sig("int sum_pair(const struct P *p)".into());
    assert_eq!(
        mech(&mut worker, sha, entry, low),
        (false, MechReason::SigArityTooLow.as_u16())
    );
    let high = ClaimValue::Sig("int sum_pair(const struct P *p, int bias, long long extra)".into());
    assert_eq!(
        mech(&mut worker, sha, entry, high),
        (false, MechReason::SigArityTooHigh.as_u16())
    );
    let ty = ClaimValue::Type("struct P { long a; long b; };".into());
    assert_eq!(mech(&mut worker, sha, entry, ty), (true, 0));
    let ty_i64 = ClaimValue::Type("struct P { void *a; long long b; };".into());
    assert_eq!(mech(&mut worker, sha, entry, ty_i64), (true, 0));
    let ty_wide = ClaimValue::Type("struct P { long long a; long long b; };".into());
    assert!(!mech(&mut worker, sha, entry, ty_wide).0);
}

const ARM_TEXT: u32 = 0x0001_0000;
const ARM_RODATA: u32 = 0x0002_0000;

#[test]
fn elf_arm32_t0_t1_handles_thumb_bit_interworking_and_aapcs32() {
    let words_a32 = |ws: &[u32]| ws.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
    let mut code = Vec::new();
    code.extend(words_a32(&[0xE080_0001, 0xE12F_FF1E]));
    code.extend([0x40, 0x18, 0x70, 0x47]);
    code.extend([0x00, 0xBF, 0x00, 0xBF]);
    code.extend(words_a32(&[
        0xE590_2004,
        0xE590_3000,
        0xE082_0003,
        0xE12F_FF1E,
    ]));

    let rodata = format!("{CANARY}_elf32_arm\0").into_bytes();
    let thumb_va = ARM_TEXT + 8;
    let elf = build_synthetic_elf32(
        Header32 {
            machine: EM_ARM,
            e_flags: 0x0500_0200,
            entry: thumb_va | 1,
        },
        ARM_TEXT,
        &code,
        ARM_RODATA,
        &rodata,
        &[
            Sym32 {
                name: &format!("{CANARY}_add2"),
                value: ARM_TEXT,
                size: 8,
            },
            Sym32 {
                name: &format!("{CANARY}_add2_thumb"),
                value: thumb_va | 1,
                size: 4,
            },
            Sym32 {
                name: &format!("{CANARY}_load_pair"),
                value: ARM_TEXT + 0x10,
                size: 16,
            },
        ],
    );
    assert_eq!(scan_slices(&elf).unwrap().format, TargetFormatIsa::ElfArm32);

    let t0 = index_t0(&elf, 0).unwrap();
    assert_eq!(t0.isa, Some(Isa::Arm32));
    assert!(t0.seeds.iter().any(|s| s.va == u64::from(thumb_va | 1)));
    assert!(t0.sym_by_va.contains_key(&u64::from(thumb_va)));
    assert!(!t0.sym_by_va.contains_key(&u64::from(thumb_va | 1)));
    assert!(t0.syms.iter().all(|s| s.va.unwrap() & 1 == 0));

    let t1 = analyze_t1(t0, &elf, &FlirtBank::empty());
    let analysis = t1.analysis.as_ref().unwrap();
    let a32 = analysis.function(u64::from(ARM_TEXT)).unwrap();
    assert_eq!(a32.isa, Isa::Arm32);
    let thumb = analysis.function(u64::from(thumb_va)).unwrap();
    assert_eq!(thumb.isa, Isa::Thumb);
    assert_eq!(thumb.insn_count(), 2);
    for entry in [ARM_TEXT, thumb_va, ARM_TEXT + 0x10] {
        let rec = t1
            .facts
            .fns
            .iter()
            .find(|f| f.entry_va == u64::from(entry))
            .unwrap_or_else(|| panic!("fn 0x{entry:x}"));
        assert!(rec.sym.is_some(), "fn 0x{entry:x} is named");
    }
    let add = lookup_mnemonic("add").unwrap();
    let a32_stream = t1
        .facts
        .asm_streams
        .iter()
        .find(|s| s.entry_va == u64::from(ARM_TEXT))
        .unwrap();
    assert!(a32_stream.tokens.contains(&Token::Mnemonic(add)));
    let adds = lookup_mnemonic("adds").unwrap();
    let thumb_stream = t1
        .facts
        .asm_streams
        .iter()
        .find(|s| s.entry_va == u64::from(thumb_va))
        .unwrap();
    assert!(
        thumb_stream.tokens.contains(&Token::Mnemonic(adds))
            || thumb_stream.tokens.contains(&Token::Mnemonic(add)),
        "{:?}",
        thumb_stream.tokens
    );
    assert!(thumb_stream.tokens.iter().all(|t| t.validate().is_ok()));

    let (mut worker, sha, resp) = analyze_on_worker(&elf);
    assert_no_canary_in_bytes(&resp.encode_frame().unwrap(), CANARY, "ELF arm32");

    for entry in [ARM_TEXT, thumb_va] {
        let entry = u64::from(entry);
        let ok = ClaimValue::Sig("int add2(int a, int b)".into());
        assert_eq!(mech(&mut worker, sha, entry, ok), (true, 0));
        let low = ClaimValue::Sig("int add2(int a)".into());
        assert_eq!(
            mech(&mut worker, sha, entry, low),
            (false, MechReason::SigArityTooLow.as_u16())
        );
    }
    let high = ClaimValue::Sig("int add2(int a, double b)".into());
    assert_eq!(
        mech(&mut worker, sha, u64::from(ARM_TEXT), high),
        (false, MechReason::SigArityTooHigh.as_u16())
    );
    let load_pair = u64::from(ARM_TEXT + 0x10);
    let sig = ClaimValue::Sig("int load_pair(const struct P *p)".into());
    assert_eq!(mech(&mut worker, sha, load_pair, sig), (true, 0));
    let ty = ClaimValue::Type("struct P { int a; int b; };".into());
    assert_eq!(mech(&mut worker, sha, load_pair, ty), (true, 0));
    let bad = ClaimValue::Type("struct P { short a; char b; };".into());
    assert!(!mech(&mut worker, sha, load_pair, bad).0);
}

#[test]
fn riscv_and_mips_index_without_native_disassembly() {
    let code = [0x13u8, 0x00, 0x00, 0x00, 0x67, 0x80, 0x00, 0x00];
    let rodata = format!("{CANARY}_index_only_rodata\0").into_bytes();
    let fixtures = [
        (
            build_synthetic_elf32(
                Header32 {
                    machine: EM_RISCV,
                    e_flags: 0,
                    entry: 0x1_0000,
                },
                0x1_0000,
                &code,
                0x2_0000,
                &rodata,
                &[Sym32 {
                    name: "rv32_fn",
                    value: 0x1_0000,
                    size: 8,
                }],
            ),
            TargetFormatIsa::ElfRiscv32,
            0x2_0000u64,
        ),
        (
            build_synthetic_elf64(EM_RISCV, &code, &rodata, false),
            TargetFormatIsa::ElfRiscv64,
            0x40_2000,
        ),
        (
            build_synthetic_elf32(
                Header32 {
                    machine: EM_MIPS,
                    e_flags: 0,
                    entry: 0x40_0000,
                },
                0x40_0000,
                &code,
                0x41_0000,
                &rodata,
                &[],
            ),
            TargetFormatIsa::ElfMips,
            0x41_0000,
        ),
    ];
    for (elf, format, rodata_va) in fixtures {
        assert_eq!(scan_slices(&elf).unwrap().format, format);
        let t0 = index_t0(&elf, 0).unwrap();
        assert_eq!(t0.format, format);
        assert_eq!(t0.isa, None);
        assert!(!t0.segs.is_empty(), "{format:?} segments");
        assert!(
            t0.strs.iter().any(|s| s.va == Some(rodata_va)),
            "{format:?} strings"
        );

        let t1 = analyze_t1(t0, &elf, &FlirtBank::empty());
        assert!(t1.analysis.is_none());
        assert!(t1.facts.fns.is_empty() && t1.facts.asm_streams.is_empty());
        assert_eq!(t1.facts.format, format);

        let (mut worker, sha, resp) = analyze_on_worker(&elf);
        let WorkerResponse::T0T1Result(facts) = &resp else {
            panic!("{format:?}: expected T0T1Result, got {resp:?}");
        };
        assert_eq!(facts.format, format);
        assert_no_canary_in_bytes(&resp.encode_frame().unwrap(), CANARY, "index-only ELF");

        let c = ClaimValue::Const(ConstClaimValue {
            va: rodata_va,
            len: 4,
            bytes: rodata[..4].to_vec(),
        });
        assert_eq!(mech(&mut worker, sha, rodata_va, c), (true, 0));
        let sig = ClaimValue::Sig("int f(int a)".into());
        assert_eq!(
            mech(&mut worker, sha, rodata_va, sig),
            (false, MechReason::UnsupportedClaimKind.as_u16())
        );
    }
}
