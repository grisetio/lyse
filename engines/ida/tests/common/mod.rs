//! Shared fixtures: a scripted backend that feeds hostile IDA-shaped output,
//! and leak scanning helpers (INV-RED-7).

#![allow(dead_code)]

use lyse_engine_ida::backend::{
    Backend, BackendError, RawFacts, RawFunction, RawName, RawPseudocode, RawSegment, RawString,
    RawXref,
};
use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::wire::{SegKind, XrefKind};

/// A unique marker planted in every target-controlled channel.
pub const CANARY: &str = "LYSECANARY7f3a9c";

pub fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Panics if the canary appears in `bytes` as UTF-8 or UTF-16LE.
pub fn assert_no_canary(channel: &str, bytes: &[u8]) {
    let needles = [CANARY.as_bytes().to_vec(), utf16le(CANARY)];
    for n in &needles {
        assert!(
            !bytes.windows(n.len()).any(|w| w == n.as_slice()),
            "canary leaked into {channel}"
        );
    }
    // Also catch partial leaks of a distinctive fragment.
    assert!(
        !bytes.windows(10).any(|w| w == b"LYSECANARY"),
        "canary fragment leaked into {channel}"
    );
}

pub const ENTRY: u64 = 0x401000;
pub const HELPER: u64 = 0x401200;
pub const STR_VA: u64 = 0x402000;
pub const IMPORT_VA: u64 = 0x405000;

/// Database facts where every name and string carries the canary.
pub fn hostile_facts() -> RawFacts {
    let c = CANARY;
    let mut f = RawFacts::empty(TargetFormatIsa::ElfX86_64);
    f.segments.push(RawSegment {
        start: 0x400000,
        end: 0x406000,
        perms: 0b101,
        kind: SegKind::Code,
        file_off: Some(0),
        file_size: 0x6000,
        is_import: false,
    });
    f.functions.push(RawFunction {
        start: ENTRY,
        end: ENTRY + 0x40,
        blocks: vec![(ENTRY, ENTRY + 0x40)],
        is_lib: false,
        name: Some(format!("{c}_main")),
        bytes: c.as_bytes().to_vec(),
    });
    f.functions.push(RawFunction {
        start: HELPER,
        end: HELPER + 0x10,
        blocks: vec![(HELPER, HELPER + 0x10)],
        is_lib: true,
        name: Some(format!("{c}_libfn")),
        bytes: vec![0xc3],
    });
    f.names.push(RawName {
        va: ENTRY,
        name: format!("{c}_main"),
    });
    f.names.push(RawName {
        va: HELPER,
        name: format!("{c}_libfn"),
    });
    f.names.push(RawName {
        va: 0x404000,
        name: format!("g_{c}"),
    });
    f.names.push(RawName {
        va: STR_VA,
        name: format!("a{c}"),
    });
    f.strings.push(RawString {
        va: STR_VA,
        bytes: format!("secret {c}\n").into_bytes(),
        file_off: Some(0x2000),
    });
    f.strings.push(RawString {
        va: STR_VA + 0x40,
        bytes: utf16le(&format!("wide {c}")),
        file_off: None,
    });
    f.imports.push(RawName {
        va: IMPORT_VA,
        name: format!("{c}_import"),
    });
    f.imports.push(RawName {
        va: IMPORT_VA + 8,
        name: "printf".into(),
    });
    f.xrefs.push(RawXref {
        from: ENTRY + 4,
        to: HELPER,
        kind: XrefKind::Call,
    });
    f.xrefs.push(RawXref {
        from: ENTRY + 8,
        to: IMPORT_VA,
        kind: XrefKind::Call,
    });
    f.type_names.push(format!("{c}_struct"));
    f
}

/// Hex-Rays-shaped pseudocode with the canary in every channel the
/// decompiler can print: names, literals, comments, types, fields, labels,
/// unknown helpers, preprocessor lines, and garbage bytes.
pub fn hostile_pseudocode() -> String {
    let c = CANARY;
    format!(
        "// {c} header comment\n\
         __int64 __fastcall {c}_main({c}_struct *a1, int a2)\n\
         {{\n\
         \x20 struct {c}_tag *v3; // [rsp+8h] [rbp-10h] {c}\n\
         \x20 __int64 {c}_local; /* {c} */\n\
         \n\
         \x20 v3 = (struct {c}_tag *)a1->{c}_field;\n\
         \x20 {c}_local = {c}_libfn(\"secret {c}\\n\", a{c}, L\"wide {c}\");\n\
         \x20 {c}_import(g_{c}, \"unmatched {c}\", '{c}');\n\
         \x20 {c}_helper_intrinsic(v3->field_8);\n\
         {c}_label:\n\
         \x20 if ( a2 > 0x10 )\n\
         \x20   goto {c}_label;\n\
         #error \"{c}\"\n\
         \x20 return {c}_local + printf(\"%s\", a{c}) + \u{1}\u{7f}{c}\u{202e};\n\
         }}\n"
    )
}

/// Backend that replays [`hostile_facts`] and [`hostile_pseudocode`].
pub struct HostileBackend {
    pub fail_decompile: Option<BackendError>,
    pub wrong_entry: bool,
}

impl HostileBackend {
    pub fn new() -> Self {
        Self {
            fail_decompile: None,
            wrong_entry: false,
        }
    }
}

impl Backend for HostileBackend {
    fn facts(&mut self) -> Result<RawFacts, BackendError> {
        Ok(hostile_facts())
    }

    fn decompile(&mut self, entry_va: u64) -> Result<RawPseudocode, BackendError> {
        if let Some(e) = self.fail_decompile {
            return Err(e);
        }
        if entry_va != ENTRY {
            return Err(BackendError::NotFound);
        }
        Ok(RawPseudocode {
            entry_va: if self.wrong_entry { HELPER } else { entry_va },
            text: hostile_pseudocode(),
        })
    }
}
