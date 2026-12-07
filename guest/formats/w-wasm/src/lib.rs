#![forbid(unsafe_code)]

//! `w-wasm`: the lyse Wave 2 WebAssembly format worker (§9.4).
//!
//! [`parser`] reads and validates modules with `wasmparser` and reduces them
//! to closed facts: counts, limits, numeric opcode histograms, SHA-256
//! digests, and canonical `ro:` handles for every name and data string.
//! Reports go through [`out::JsonOut`] (INV-RED-2..5). No module is executed.

#[doc(hidden)]
pub mod fixture;
pub mod out;
pub mod parser;

use lyse_proto::wire::{ErrorCode, TypedError};

use out::JsonOut;

pub const MAX_INPUT: u64 = 1 << 30;
pub const WASM_MAGIC: &[u8; 4] = b"\0asm";

/// Analyze one target file and render the closed report.
pub fn analyze_to_json(file: &[u8]) -> String {
    let mut j = JsonOut::new();
    j.begin_obj();
    j.field_name("worker", "w-wasm");
    j.field_u64("size", file.len() as u64);
    j.field_digest("sha256", &lyse_proto::hash::sha256(file));
    let is_wasm = file.starts_with(WASM_MAGIC);
    j.field_name("kind", if is_wasm { "wasm" } else { "unknown" });
    if is_wasm {
        j.key("module");
        parser::analyze(file).write_json(&mut j);
    }
    j.end_obj();
    j.into_string()
}

/// Read a target file with the [`MAX_INPUT`] cap.
pub fn read_target(path: &std::path::Path) -> Result<Vec<u8>, TypedError> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|_| TypedError::new(ErrorCode::NotFound, 1))?;
    let mut buf = Vec::new();
    f.take(MAX_INPUT + 1)
        .read_to_end(&mut buf)
        .map_err(|_| TypedError::new(ErrorCode::NotFound, 2))?;
    if buf.len() as u64 > MAX_INPUT {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, MAX_INPUT));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lyse_proto::handle::{Handle, HandleKind, HandleLoc};

    fn names() -> fixture::Names<'static> {
        fixture::Names {
            import_module: b"env",
            import_field: b"log_secret",
            export_func: b"add_secret",
            export_memory: b"memory",
            data_active: b"hello secret world\x00\x01tail_secret",
            data_passive: b"pasv_secret",
            module_name: b"mod_secret",
            func_name: b"fn_secret",
            local_name: b"local_secret",
            custom_name: b"custom_secret",
            custom_data: b"payload",
        }
    }

    #[test]
    fn parses_and_validates_a_full_module() {
        let w = fixture::module(&names());
        let m = parser::analyze(&w);
        assert!(
            m.valid,
            "validation error at {:?}",
            m.validation_error_offset
        );
        assert_eq!(m.parse_error_offset, None);
        assert_eq!(m.version, 1);
        assert_eq!(m.func_types, 3);
        assert_eq!(m.valtypes, [3, 0, 0, 1, 1, 0]);
        assert_eq!(m.imports.len(), 2);
        assert_eq!(m.imports[0].kind, parser::Kind::Func);
        assert_eq!(m.imports[1].kind, parser::Kind::Global);
        let off = w.windows(10).position(|x| x == b"log_secret").unwrap() as u64;
        assert_eq!(
            m.imports[0].name,
            Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::RoData(off), b"log_secret")
        );
        assert_eq!(m.func_type_indices, vec![0, 1, 2]);
        assert_eq!(m.tables[0].maximum, Some(2));
        assert_eq!(m.memories[0].initial, 1);
        assert_eq!(m.globals[0].init_const, Some(42));
        assert_eq!(m.exports.len(), 2);
        assert_eq!(m.start, Some(2));
        assert_eq!(m.elements, [1, 0, 0]);
        assert_eq!(m.data_count, Some(2));
        assert_eq!(m.data.len(), 2);
        assert_eq!(m.data[0].offset_const, Some(16));
        assert_eq!(m.data[0].strings.len(), 2);
        assert!(!m.data[1].active);
        assert_eq!(m.bodies.len(), 3);
        assert_eq!(m.bodies[0].calls, 1);
        assert_eq!(m.bodies[1].locals, 1);
        assert!(m.opcodes.contains(&(0xfc, 9, 1)));
        assert!(m.opcodes.contains(&(0xfd, 0x21, 1)));
        assert_eq!(
            m.categories[parser::CATEGORIES
                .iter()
                .position(|c| *c == "simd")
                .unwrap()],
            1
        );
        let n = m.names.as_ref().unwrap();
        assert!(n.module.is_some());
        assert_eq!(n.functions.len(), 1);
        assert_eq!(n.locals, 1);
        assert_eq!(m.customs.len(), 2);
        assert_eq!(m.customs[0].class, "name");
        assert_eq!(m.customs[1].class, "other");
        let out = analyze_to_json(&w);
        assert!(!out.contains("secret") && !out.contains("payload"));
        assert!(out.contains("\"valid\":true"));
    }

    #[test]
    fn invalid_and_truncated_modules_report_offsets() {
        let mut w = fixture::module(&names());
        // Make `add` return the wrong type: replace i32.add with i64.add.
        let p = w.windows(3).position(|x| x == [0x20, 1, 0x6a]).unwrap();
        w[p + 2] = 0x7c;
        let m = parser::analyze(&w);
        assert!(!m.valid);
        assert!(m.validation_error_offset.is_some());
        assert_eq!(m.parse_error_offset, None);
        let full = fixture::module(&names());
        let m = parser::analyze(&full[..full.len() / 2]);
        assert!(!m.valid);
        assert!(m.parse_error_offset.is_some());
        assert!(analyze_to_json(b"not wasm").contains("\"kind\":\"unknown\""));
    }

    #[test]
    fn printable_runs_and_categories() {
        assert_eq!(
            parser::printable_runs(b"ab\0abcd\x01efghij"),
            vec![(3, 4), (8, 6)]
        );
        assert_eq!(parser::CATEGORIES[parser::category(0x10)], "call");
        assert_eq!(parser::CATEGORIES[parser::category(0x08)], "exception");
        assert_eq!(parser::CATEGORIES[parser::category(0x6a)], "numeric");
        assert_eq!(parser::CATEGORIES[parser::category(0xfd)], "simd");
    }
}
