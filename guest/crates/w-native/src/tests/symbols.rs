//! Real-toolchain symbol-table facts: every `SymRecord` / `ImpRecord` name location
//! re-verifies against its handle (what `lyse view sym@...` checks), imports carry the
//! PLT / `__stubs` VA that calls target, and `FnRecord.sym` names functions.
//!
//! ELF and PE samples are cross-built with `clang` + `ld.lld` / `lld-link` from the dev
//! shell; each test skips when those tools are missing (for example in a build sandbox).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use lyse_proto::handle::{Handle, HandleLoc};
use lyse_proto::id::{SliceId, SliceSha256};
use lyse_proto::token::{lookup_safe_token, safe_token_name};
use lyse_proto::wire::{
    CallKind, MAX_FRAME_LEN, T0T1Facts, WireCodec, WorkerRequest, WorkerResponse,
};

use super::{CANARY, TempDir, assert_no_canary_in_bytes, compile_canary_macho};
use crate::flirt::FlirtBank;
use crate::t0::index_t0;
use crate::t1::analyze_t1;
use crate::worker::NativeWorker;

fn find_tool(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|p| p.is_file())
    })
}

/// `clang` for a cross target, without the Nix wrapper's host flags (`-fPIC`, macOS
/// version, hardening) that do not apply to ELF / COFF objects.
fn cross_clang(target: &str) -> Option<Command> {
    let clang = find_tool("clang").or_else(|| {
        let p = PathBuf::from("/usr/bin/clang");
        p.is_file().then_some(p)
    })?;
    let mut cmd = Command::new(clang);
    cmd.env_remove("NIX_CFLAGS_COMPILE")
        .env_remove("NIX_LDFLAGS")
        .env("NIX_HARDENING_ENABLE", "")
        .args([
            "-target",
            target,
            "-ffreestanding",
            "-fno-stack-protector",
            "-O1",
        ])
        .args(["-w", "-c"]);
    Some(cmd)
}

fn run(mut cmd: Command, what: &str) {
    let out = cmd.output().unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(
        out.status.success(),
        "{what} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The name bytes a record points at inside `slice`.
fn name_at(slice: &[u8], file_off: u64, byte_len: u32) -> &[u8] {
    &slice[file_off as usize..file_off as usize + byte_len as usize]
}

/// `lyse view` re-verification: the bytes at the record's location hash to its handle.
fn assert_backed(slice: &[u8], handle: Handle, file_off: u64, byte_len: u32, ctx: &str) {
    assert!(byte_len > 0, "{ctx}: {handle} has no name location");
    let raw = name_at(slice, file_off, byte_len);
    assert_eq!(
        Handle::from_raw_bytes(handle.kind, handle.loc, raw).hash6,
        handle.hash6,
        "{ctx}: {handle} does not re-verify at {file_off:#x}+{byte_len}"
    );
    assert!(!raw.contains(&0), "{ctx}: name bytes include a NUL");
}

/// Check the invariants every analyzed slice must hold, and return named lookups.
struct Checked<'a> {
    /// Defined symbol name -> (handle, va).
    syms: HashMap<&'a [u8], (Handle, u64)>,
    /// Import name -> record.
    imps: HashMap<&'a [u8], lyse_proto::wire::ImpRecord>,
}

fn check_facts<'a>(slice: &'a [u8], facts: &T0T1Facts, ctx: &str) -> Checked<'a> {
    let mut syms = HashMap::new();
    let mut handles = HashSet::new();
    for s in &facts.syms {
        assert_backed(slice, s.handle, s.file_off, s.byte_len, ctx);
        assert!(
            handles.insert(s.handle),
            "{ctx}: duplicate sym {}",
            s.handle
        );
        let va = s.va.expect("defined symbols carry a VA");
        assert_eq!(s.handle.loc, HandleLoc::Va(va));
        syms.insert(name_at(slice, s.file_off, s.byte_len), (s.handle, va));
    }
    let mut imps = HashMap::new();
    for i in &facts.imps {
        if i.byte_len == 0 {
            assert_eq!(i.file_off, 0, "{ctx}: unbacked import keeps file_off 0");
            continue;
        }
        assert_backed(slice, i.handle, i.file_off, i.byte_len, ctx);
        imps.insert(name_at(slice, i.file_off, i.byte_len), *i);
    }
    // `FnRecord.sym` always resolves to a `sym` or `imp` row.
    let resolvable: HashSet<Handle> = facts
        .syms
        .iter()
        .map(|s| s.handle)
        .chain(
            facts
                .imps
                .iter()
                .filter(|i| i.byte_len > 0)
                .map(|i| i.handle),
        )
        .collect();
    for f in &facts.fns {
        if let Some(h) = f.sym {
            assert!(
                resolvable.contains(&h),
                "{ctx}: fn {:#x} sym {h} dangles",
                f.entry_va
            );
        }
    }
    // The closed wire form round-trips and carries no raw names.
    let wire = WorkerResponse::T0T1Result(Box::new(facts.clone()))
        .encode_frame()
        .unwrap();
    assert_no_canary_in_bytes(&wire, CANARY, ctx);
    assert_eq!(
        WorkerResponse::decode_frame(&wire, MAX_FRAME_LEN).unwrap(),
        WorkerResponse::T0T1Result(Box::new(facts.clone()))
    );
    Checked { syms, imps }
}

/// Each import that has a stub: a function starts there, is named by the import, and
/// the calls that reach it target exactly `stub_va`.
fn check_stub(facts: &T0T1Facts, imp: &lyse_proto::wire::ImpRecord, ctx: &str) {
    let stub = imp
        .stub_va
        .unwrap_or_else(|| panic!("{ctx}: {} has no stub", imp.handle));
    let f = facts
        .fns
        .iter()
        .find(|f| f.entry_va == stub)
        .unwrap_or_else(|| panic!("{ctx}: no function at stub {stub:#x}"));
    assert_eq!(
        f.sym,
        Some(imp.handle),
        "{ctx}: stub fn named by its import"
    );
    assert_eq!(f.sym_safe_token, imp.safe_token, "{ctx}: stub safe token");
    assert!(
        facts
            .calls
            .iter()
            .any(|c| c.to_va == stub && c.kind == CallKind::Import),
        "{ctx}: no import call reaches stub {stub:#x}"
    );
}

const ELF_LIB: &str = r#"
int printf(const char *f, ...) { return 0; }
int __snprintf_chk(char *s, unsigned long n, int flag, unsigned long sl, const char *f, ...) { return 0; }
int __isoc99_sscanf(const char *s, const char *f, ...) { return 0; }
int __read_chk(int fd, void *buf, unsigned long n, unsigned long bl) { return 0; }
int LYSE_CANARY_9f4b2e7c1a8d_private_import(int x) { return x; }
void exit(int c) { for (;;) {} }
"#;

const ELF_MAIN: &str = r#"
int printf(const char *f, ...);
int __snprintf_chk(char *s, unsigned long n, int flag, unsigned long sl, const char *f, ...);
int __isoc99_sscanf(const char *s, const char *f, ...);
int __read_chk(int fd, void *buf, unsigned long n, unsigned long bl);
int LYSE_CANARY_9f4b2e7c1a8d_private_import(int x);
void exit(int c) __attribute__((noreturn));
char buf[64];
int counter_data = 5;
__attribute__((noinline)) int LYSE_CANARY_9f4b2e7c1a8d_helper(int x) { return printf("%d", x) + 1; }
int LYSE_CANARY_9f4b2e7c1a8d_exported(int x) { return x * 3 + __read_chk(0, buf, 4, 64); }
void _start(void) {
  int a = 0;
  __isoc99_sscanf("1", "%d", &a);
  __snprintf_chk(buf, 64, 1, 64, "%d", a);
  a += LYSE_CANARY_9f4b2e7c1a8d_private_import(a);
  exit(LYSE_CANARY_9f4b2e7c1a8d_helper(a) + LYSE_CANARY_9f4b2e7c1a8d_exported(counter_data));
}
"#;

/// Takes `printf`'s address, which makes its PLT entry canonical in a non-PIE link.
const ELF_TAKE: &str = r#"
int printf(const char *f, ...);
void *volatile taken;
void take(void) { taken = (void *)&printf; }
"#;

/// One ELF link layout under test.
struct ElfVariant {
    arch: &'static str,
    /// Extra compiler flag (branch protection).
    cflag: Option<&'static str>,
    /// `-z` linker option (`force-ibt` gives `.plt.sec`, `force-bti` gives `bti c`).
    zflag: Option<&'static str>,
    /// `false`: a non-PIE that takes `printf`'s address, so `printf` gets a canonical
    /// PLT entry (`bti c` first under BTI) and an undefined `.dynsym` entry whose value
    /// is that stub.
    pie: bool,
}

/// Link an executable against a stub shared object so it has `.dynsym`, `.rela.plt`,
/// and `.plt`.
fn build_elf(dir: &Path, v: &ElfVariant) -> Option<Vec<u8>> {
    let lld = find_tool("ld.lld")?;
    let target = format!("{}-unknown-linux-gnu", v.arch);
    std::fs::write(dir.join("lib.c"), ELF_LIB).unwrap();
    std::fs::write(dir.join("main.c"), ELF_MAIN).unwrap();
    std::fs::write(dir.join("take.c"), ELF_TAKE).unwrap();
    let exe_pic = if v.pie { "-fPIE" } else { "-fno-pic" };
    let mut srcs = vec![("lib", "-fPIC"), ("main", exe_pic)];
    if !v.pie {
        srcs.push(("take", exe_pic));
    }
    for (src, pic) in &srcs {
        let mut cc = cross_clang(&target)?;
        cc.arg(pic)
            .args(v.cflag)
            .arg(dir.join(format!("{src}.c")))
            .arg("-o")
            .arg(dir.join(format!("{src}.o")));
        run(cc, "clang (ELF)");
    }
    let z = || v.zflag.map(|z| ["-z", z]).into_iter().flatten();
    let so = dir.join("libstub.so");
    let mut ld = Command::new(&lld);
    ld.args(["-shared", "-soname", "libstub.so"])
        .args(z())
        .arg(dir.join("lib.o"))
        .arg("-o")
        .arg(&so);
    run(ld, "ld.lld -shared");
    let exe = dir.join("main");
    let mut ld = Command::new(&lld);
    ld.args(v.pie.then_some("-pie"))
        .arg("--export-dynamic-symbol=LYSE_CANARY_9f4b2e7c1a8d_exported")
        .args(z())
        .args(
            srcs[1..]
                .iter()
                .map(|(src, _)| dir.join(format!("{src}.o"))),
        )
        .arg(&so)
        .arg("-o")
        .arg(&exe);
    run(ld, "ld.lld");
    Some(std::fs::read(exe).unwrap())
}

#[test]
fn elf_symbols_and_imports_are_backed_and_stubs_resolve() {
    let variants = [
        ElfVariant {
            arch: "x86_64",
            cflag: None,
            zflag: None,
            pie: true,
        },
        ElfVariant {
            arch: "aarch64",
            cflag: None,
            zflag: None,
            pie: true,
        },
        ElfVariant {
            arch: "x86_64",
            cflag: Some("-fcf-protection=branch"),
            zflag: Some("force-ibt"),
            pie: true,
        },
        ElfVariant {
            arch: "aarch64",
            cflag: Some("-mbranch-protection=bti"),
            zflag: Some("force-bti"),
            pie: false,
        },
        ElfVariant {
            arch: "x86_64",
            cflag: None,
            zflag: None,
            pie: false,
        },
    ];
    for v in &variants {
        let tmp = TempDir::new(&format!("elf-sym-{}", v.arch));
        let Some(bytes) = build_elf(&tmp.path, v) else {
            eprintln!("skipping: clang or ld.lld not on PATH");
            return;
        };
        let ctx = format!("ELF {} {:?} pie={}", v.arch, v.zflag, v.pie);
        if v.zflag == Some("force-ibt") {
            use object::Object;
            let file = object::File::parse(&*bytes).unwrap();
            assert!(
                file.section_by_name(".plt.sec").is_some(),
                "{ctx}: .plt.sec"
            );
        }
        let facts = analyze_t1(index_t0(&bytes, 0).unwrap(), &bytes, &FlirtBank::empty()).facts;
        let c = check_facts(&bytes, &facts, &ctx);

        // Defined functions and data, from `.symtab` and `.dynsym` (deduplicated).
        let helper = format!("{CANARY}_helper");
        let exported = format!("{CANARY}_exported");
        for name in [
            helper.as_bytes(),
            exported.as_bytes(),
            b"counter_data",
            b"_start",
        ] {
            assert!(
                c.syms.contains_key(name),
                "{ctx}: missing sym {}",
                String::from_utf8_lossy(name)
            );
        }
        let (helper_h, helper_va) = c.syms[helper.as_bytes()];
        let helper_fn = facts.fns.iter().find(|f| f.entry_va == helper_va).unwrap();
        assert_eq!(
            helper_fn.sym,
            Some(helper_h),
            "{ctx}: fn named by its symbol"
        );
        assert_eq!(
            helper_fn.sym_safe_token, None,
            "{ctx}: private name is not allowlisted"
        );

        // Imports: GOT slot VA, exact `.dynstr` bytes, PLT stub, and allowlist matching
        // through glibc wrappers.
        let private = format!("{CANARY}_private_import");
        let expect: [(&[u8], Option<&str>); 6] = [
            (b"printf", Some("printf")),
            (b"exit", Some("exit")),
            (b"__isoc99_sscanf", Some("sscanf")),
            (b"__snprintf_chk", Some("__snprintf_chk")),
            (b"__read_chk", Some("read")),
            (private.as_bytes(), None),
        ];
        assert_eq!(c.imps.len(), expect.len(), "{ctx}: imports");
        for (name, token) in expect {
            let imp = c.imps[name];
            assert_eq!(
                imp.safe_token,
                token.and_then(lookup_safe_token),
                "{ctx}: token"
            );
            assert_eq!(
                imp.handle.loc,
                HandleLoc::Va(imp.va),
                "{ctx}: named by GOT slot"
            );
            check_stub(&facts, &imp, &ctx);
        }
        // The canonical `printf` stub starts with `bti c` under BTI, and its undefined
        // `.dynsym` entry (value = stub) does not displace the import's name.
        let printf_stub = c.imps[b"printf".as_slice()].stub_va.unwrap();
        if v.zflag == Some("force-bti") {
            let head = crate::t0::read_virtual_bytes(&facts.segs, &bytes, printf_stub, 4);
            assert_eq!(
                head,
                Some(0xD503_245Fu32.to_le_bytes().to_vec()),
                "{ctx}: bti c"
            );
        }
        if !v.pie {
            use object::{Object, ObjectSymbol};
            let file = object::File::parse(&*bytes).unwrap();
            assert!(
                file.dynamic_symbols()
                    .any(|s| s.is_undefined() && s.address() == printf_stub),
                "{ctx}: canonical PLT symbol"
            );
        }

        // `exit` is a known no-return import.
        let exit_stub = c.imps[b"exit".as_slice()].stub_va.unwrap();
        assert!(facts.calls.iter().any(|call| call.to_va == exit_stub));
        assert_eq!(
            safe_token_name(
                facts
                    .fns
                    .iter()
                    .find(|f| f.entry_va == exit_stub)
                    .unwrap()
                    .sym_safe_token
                    .unwrap()
            ),
            Some("exit")
        );
    }
}

const PE_DLL: &str = r#"
__declspec(dllexport) void ExitProcess(unsigned c) { for (;;) {} }
__declspec(dllexport) void *CreateFileW(const unsigned short *n, unsigned a, unsigned s, void *sa, unsigned d, unsigned f, void *t) { return 0; }
__declspec(dllexport) int LYSE_CANARY_9f4b2e7c1a8d_private_import(int x) { return x; }
"#;

const PE_EXE: &str = r#"
__declspec(dllimport) void ExitProcess(unsigned c) __attribute__((noreturn));
__declspec(dllimport) void *CreateFileW(const unsigned short *n, unsigned a, unsigned s, void *sa, unsigned d, unsigned f, void *t);
__declspec(dllimport) int LYSE_CANARY_9f4b2e7c1a8d_private_import(int x);
__declspec(dllexport) int LYSE_CANARY_9f4b2e7c1a8d_pe_export(int x) {
  return x * 5 + (CreateFileW(0, 0, 0, 0, 0, 0, 0) != 0);
}
void start(void) { ExitProcess(LYSE_CANARY_9f4b2e7c1a8d_pe_export(LYSE_CANARY_9f4b2e7c1a8d_private_import(3))); }
"#;

fn build_pe(dir: &Path) -> Option<Vec<u8>> {
    let lld_link = find_tool("lld-link")?;
    std::fs::write(dir.join("dll.c"), PE_DLL).unwrap();
    std::fs::write(dir.join("exe.c"), PE_EXE).unwrap();
    for src in ["dll", "exe"] {
        let mut cc = cross_clang("x86_64-pc-windows-msvc")?;
        cc.arg(dir.join(format!("{src}.c")))
            .arg("-o")
            .arg(dir.join(format!("{src}.obj")));
        run(cc, "clang (COFF)");
    }
    let arg = |flag: &str, p: PathBuf| format!("{flag}{}", p.display());
    let mut link = Command::new(&lld_link);
    link.args(["/dll", "/noentry", "/nodefaultlib"])
        .arg(arg("/out:", dir.join("stub.dll")))
        .arg(arg("/implib:", dir.join("stub.lib")))
        .arg(dir.join("dll.obj"));
    run(link, "lld-link /dll");
    let mut link = Command::new(&lld_link);
    link.args(["/entry:start", "/subsystem:console", "/nodefaultlib"])
        .arg(arg("/out:", dir.join("main.exe")))
        .arg(dir.join("exe.obj"))
        .arg(dir.join("stub.lib"));
    run(link, "lld-link");
    Some(std::fs::read(dir.join("main.exe")).unwrap())
}

#[test]
fn pe_exports_and_iat_imports_are_backed() {
    let tmp = TempDir::new("pe-sym");
    let Some(bytes) = build_pe(&tmp.path) else {
        eprintln!("skipping: clang or lld-link not on PATH");
        return;
    };
    let ctx = "PE x86_64";
    let facts = analyze_t1(index_t0(&bytes, 0).unwrap(), &bytes, &FlirtBank::empty()).facts;
    let c = check_facts(&bytes, &facts, ctx);

    // The export name in `.edata` / `.rdata` names its function.
    let export = format!("{CANARY}_pe_export");
    let (export_h, export_va) = c.syms[export.as_bytes()];
    let export_fn = facts.fns.iter().find(|f| f.entry_va == export_va).unwrap();
    assert_eq!(export_fn.sym, Some(export_h));

    // Imports are keyed by their IAT slot, with hint/name bytes as their location.
    let private = format!("{CANARY}_private_import");
    let expect: [(&[u8], Option<&str>); 3] = [
        (b"ExitProcess", Some("ExitProcess")),
        (b"CreateFileW", Some("CreateFileW")),
        (private.as_bytes(), None),
    ];
    assert_eq!(facts.imps.len(), expect.len());
    let mut slots: Vec<u64> = Vec::new();
    for (name, token) in expect {
        let imp = c.imps[name];
        assert_eq!(imp.safe_token, token.and_then(lookup_safe_token));
        assert_ne!(imp.va, 0, "{ctx}: IAT slot VA");
        assert_eq!(imp.handle.loc, HandleLoc::Va(imp.va));
        assert_eq!(
            imp.stub_va, None,
            "{ctx}: PE calls go through the IAT, not a stub"
        );
        slots.push(imp.va);
    }
    slots.sort_unstable();
    assert!(
        slots.windows(2).all(|w| w[1] - w[0] == 8),
        "{ctx}: one 8-byte IAT"
    );
}

#[test]
#[cfg(target_os = "macos")]
fn macho_fat_slices_have_slice_relative_backed_names_and_resident_worker_is_stable() {
    if !Path::new("/usr/bin/clang").exists() || find_tool("lipo").is_none() {
        eprintln!("skipping: clang or lipo not available");
        return;
    }
    let tmp = TempDir::new("macho-sym");
    compile_canary_macho(&tmp.path, "arm64", "a");
    compile_canary_macho(&tmp.path, "x86_64", "x");
    let fat = tmp.path.join("fat");
    let mut lipo = Command::new(find_tool("lipo").unwrap());
    lipo.arg("-create")
        .arg(tmp.path.join("a"))
        .arg(tmp.path.join("x"))
        .arg("-output")
        .arg(&fat);
    run(lipo, "lipo");
    let fat = std::fs::read(fat).unwrap();

    // One worker serves every request, as the resident `w-native` does.
    let mut worker = NativeWorker::default();
    let bin = worker.add_sample_bytes(fat.clone());
    let WorkerResponse::SliceTable { slices, .. } = worker.handle(&WorkerRequest::SliceScan {
        binary_sha256: bin,
        file_size: fat.len() as u64,
    }) else {
        panic!("expected a slice table");
    };
    assert_eq!(slices.len(), 2);
    assert!(slices.iter().all(|s| s.offset > 0));

    let analyze = |worker: &mut NativeWorker, s: &lyse_proto::wire::SliceRecord| {
        let bytes = &fat[s.offset as usize..(s.offset + s.length) as usize];
        let resp = worker.handle(&WorkerRequest::AnalyzeT0T1 {
            slice_sha256: SliceSha256::digest(bytes),
            slice_id: s.slice_id,
            slice_offset: s.offset,
            slice_len: s.length,
        });
        let WorkerResponse::T0T1Result(facts) = resp else {
            panic!("expected T0T1Result, got {resp:?}");
        };
        *facts
    };

    let mut first = Vec::new();
    for s in &slices {
        assert!(matches!(s.slice_id, SliceId::MachO { .. }));
        let bytes = &fat[s.offset as usize..(s.offset + s.length) as usize];
        let facts = analyze(&mut worker, s);
        let ctx = format!("Mach-O {:?}", facts.format);
        // Locations index the slice file (`samples/<slice_sha256>`), not the fat file.
        let c = check_facts(bytes, &facts, &ctx);

        let add_two = format!("_{CANARY}_add_two");
        let (h, va) = c.syms[add_two.as_bytes()];
        let f = facts.fns.iter().find(|f| f.entry_va == va).unwrap();
        assert_eq!(f.sym, Some(h), "{ctx}: fn named by LC_SYMTAB symbol");

        // Chained-fixup binds: `__got` slot VA, symbol-pool name bytes, `__stubs` entry.
        for (name, token) in [
            (b"_malloc".as_slice(), "malloc"),
            (b"_free", "free"),
            (b"_printf", "printf"),
        ] {
            let imp = c.imps.get(name).unwrap_or_else(|| {
                panic!("{ctx}: missing import {}", String::from_utf8_lossy(name))
            });
            assert_eq!(imp.safe_token, lookup_safe_token(token));
            check_stub(&facts, imp, &ctx);
        }
        first.push(facts);
    }

    // Repeated requests on the same process give identical answers, whatever ran in
    // between (no state leaks across requests).
    let mech = |worker: &mut NativeWorker, s: &lyse_proto::wire::SliceRecord, va: u64| {
        let bytes = &fat[s.offset as usize..(s.offset + s.length) as usize];
        worker.handle(&WorkerRequest::MechCheck {
            slice_sha256: SliceSha256::digest(bytes),
            entry_va: va,
            claim_kind: lyse_proto::claim::ClaimKind::Sig,
            value: lyse_proto::claim::ClaimValue::Sig("int add_two(int a, int b)".into()),
        })
    };
    let add_two_va = |facts: &T0T1Facts, s: &lyse_proto::wire::SliceRecord| {
        let bytes = &fat[s.offset as usize..(s.offset + s.length) as usize];
        let name = format!("_{CANARY}_add_two");
        facts
            .syms
            .iter()
            .find(|r| name_at(bytes, r.file_off, r.byte_len) == name.as_bytes())
            .and_then(|r| r.va)
            .unwrap()
    };
    let va0 = add_two_va(&first[0], &slices[0]);
    let m0 = mech(&mut worker, &slices[0], va0);
    assert!(
        matches!(&m0, WorkerResponse::MechCheckResult(r) if r.passed),
        "{m0:?}"
    );
    for _ in 0..2 {
        assert_eq!(analyze(&mut worker, &slices[1]), first[1]);
        assert_eq!(mech(&mut worker, &slices[0], va0), m0);
        assert_eq!(analyze(&mut worker, &slices[0]), first[0]);
    }
    let again = worker.handle(&WorkerRequest::SliceScan {
        binary_sha256: bin,
        file_size: fat.len() as u64,
    });
    assert!(matches!(again, WorkerResponse::SliceTable { slices: s, .. } if s == slices));
}
