//! Shared fixtures: a scripted backend that feeds hostile Binary Ninja-shaped
//! output, and leak scanning helpers (INV-RED-7).

#![allow(dead_code)]

use lyse_engine_binja::backend::{
    Backend, BackendError, RawFacts, RawFunction, RawName, RawPseudocode, RawSegment, RawString,
    RawToken, RawTokenKind as K, RawXref,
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
    assert!(
        !bytes.windows(10).any(|w| w == b"LYSECANARY"),
        "canary fragment leaked into {channel}"
    );
}

pub const ENTRY: u64 = 0x401000;
pub const HELPER: u64 = 0x401200;
pub const STR_VA: u64 = 0x402000;
pub const WIDE_VA: u64 = 0x402040;
pub const IMPORT_VA: u64 = 0x405000;
pub const HELPER_GUID: [u8; 16] = [0x42; 16];

/// View facts where every name and string carries the canary.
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
    });
    f.functions.push(RawFunction {
        start: ENTRY,
        end: ENTRY + 0x40,
        blocks: vec![(ENTRY, ENTRY + 0x40)],
        is_lib: false,
        name: Some(format!("{c}_main")),
        bytes: c.as_bytes().to_vec(),
        warp_guid: Some([0x11; 16]),
    });
    f.functions.push(RawFunction {
        start: HELPER,
        end: HELPER + 0x10,
        blocks: vec![(HELPER, HELPER + 0x10)],
        is_lib: true,
        name: Some(format!("{c}_libfn")),
        bytes: vec![0xc3],
        warp_guid: Some(HELPER_GUID),
    });
    f.names.push(RawName {
        va: 0x404000,
        name: format!("g_{c}"),
    });
    f.strings.push(RawString {
        va: STR_VA,
        bytes: format!("secret {c}\n").into_bytes(),
        file_off: Some(0x2000),
    });
    f.strings.push(RawString {
        va: WIDE_VA,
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
    f
}

fn t(kind: K, text: &str) -> RawToken {
    RawToken::new(kind, text)
}

/// "Pseudo C"-shaped lines with the canary in every channel Binary Ninja can
/// print: symbols, literals, comments, annotations, types, fields, labels,
/// arguments, namespaces, syntax text, and garbage bytes.
pub fn hostile_pseudocode() -> Vec<Vec<RawToken>> {
    let c = CANARY;
    vec![
        vec![t(K::Dropped, &format!("// {c} header comment"))],
        vec![
            t(K::TypeName, &format!("{c}_struct")),
            t(K::Operation, "*"),
            t(K::Text, " "),
            t(K::CodeSymbol { value: ENTRY }, &format!("{c}_main")),
            t(K::Brace, "("),
            t(K::TypeName, "int32_t"),
            t(K::Text, " "),
            t(K::ArgumentName, &format!("{c}_arg")),
            t(K::Brace, ")"),
        ],
        vec![t(K::Brace, "{")],
        vec![
            t(K::Indentation, "    "),
            t(K::LocalVariable { variable_id: 1 }, &format!("{c}_local")),
            t(K::Operation, " = "),
            t(K::CodeSymbol { value: HELPER }, &format!("{c}_libfn")),
            t(K::Brace, "("),
            t(K::String { value: STR_VA }, &format!("\"secret {c}\\n\"")),
            t(K::Text, ", "),
            t(K::String { value: WIDE_VA }, &format!("L\"wide {c}\"")),
            t(K::Text, ", "),
            t(K::String { value: 0x999 }, &format!("\"unmatched {c}\"")),
            t(K::Text, ", "),
            t(K::DataSymbol { value: 0x404000 }, &format!("g_{c}")),
            t(K::Brace, ")"),
            t(K::Text, ";"),
            t(K::Dropped, &format!("/* {c} annotation */")),
        ],
        vec![
            t(K::Indentation, "    "),
            t(K::Import { target: IMPORT_VA }, &format!("{c}_import")),
            t(K::Brace, "("),
            t(K::StackVariable { variable_id: 2 }, &format!("var_{c}")),
            t(K::Operation, "->"),
            t(
                K::FieldName {
                    offset: 8,
                    type_names: vec![format!("{c}_struct")],
                },
                &format!("{c}_field"),
            ),
            t(K::Text, &format!(", {c}_free_text \"{c}\" /* {c} */")),
            t(K::Brace, ")"),
            t(K::Text, &format!("; // {c}")),
        ],
        vec![
            t(K::Indentation, "    "),
            t(K::Keyword, "goto"),
            t(K::Text, " "),
            t(
                K::GotoLabel {
                    target: ENTRY + 0x30,
                },
                &format!("{c}_label"),
            ),
            t(K::Text, ";"),
        ],
        vec![
            t(K::Indentation, "    "),
            t(K::Keyword, "return"),
            t(K::Text, " "),
            t(
                K::Import {
                    target: IMPORT_VA + 8,
                },
                "printf",
            ),
            t(K::Brace, "("),
            t(K::ExternalSymbol { value: 0x406000 }, &format!("{c}_ext")),
            t(K::Text, ", "),
            t(K::EnumerationMember { value: 3 }, &format!("{c}_ENUM")),
            t(K::Text, ", "),
            t(K::Register, &format!("{c}_reg")),
            t(K::Instruction, &format!("{c}_insn")),
            t(K::FloatingPoint, &format!("1.{c}")),
            t(K::CharacterConstant, &format!("'{c}'")),
            t(K::Brace, ")"),
            t(K::Text, &format!(";\u{1}\u{7f}{c}\u{202e}")),
        ],
        vec![t(K::Brace, "}")],
    ]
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
            lines: hostile_pseudocode(),
        })
    }
}
