#![forbid(unsafe_code)]

//! `w-dex`: Wave 2 Android APK / ZIP / AXML / ARSC / DEX format worker.
//!
//! All target-derived text (entry names, class/method/field/string descriptors,
//! XML tags and values, resource strings, and decompiler identifiers/literals)
//! is converted strictly into canonical [`lyse_proto::handle::Handle`] values or
//! closed [`lyse_proto::token::Token`] streams (INV-RED-1..7).

pub mod apk;
pub mod axml;
pub mod decompile;
pub mod dex;

use lyse_proto::hash::sha256;
use lyse_proto::wire::{ErrorCode, TypedError};

/// Closed summary of an analyzed Android APK or standalone DEX sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DexWorkerReport {
    Apk(apk::ApkReport),
    Dex(dex::DexReport),
    Axml(axml::AxmlReport),
    Arsc(axml::ArscReport),
}

/// Resource limits applied to APK/DEX parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DexLimits {
    pub max_entries: usize,
    pub max_uncompressed_entry: usize,
    pub max_total_uncompressed: usize,
    pub max_dex_strings: usize,
    pub max_dex_classes: usize,
    pub max_xml_chunks: usize,
}

impl Default for DexLimits {
    fn default() -> Self {
        Self {
            max_entries: 16_384,
            max_uncompressed_entry: 64 * 1024 * 1024,
            max_total_uncompressed: 256 * 1024 * 1024,
            max_dex_strings: 262_144,
            max_dex_classes: 65_536,
            max_xml_chunks: 131_072,
        }
    }
}

/// Detect format from magic bytes and parse into a strictly redacted report.
pub fn analyze_bytes(data: &[u8], limits: &DexLimits) -> Result<DexWorkerReport, TypedError> {
    if data.len() < 4 {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 1));
    }
    if dex::is_dex_magic(data) {
        return Ok(DexWorkerReport::Dex(dex::parse_dex(data, limits)?));
    }
    if apk::looks_like_zip(data) {
        return Ok(DexWorkerReport::Apk(apk::parse_apk(data, limits)?));
    }
    let chunk_type = u16::from_le_bytes([data[0], data[1]]);
    if chunk_type == axml::RES_XML_TYPE {
        return Ok(DexWorkerReport::Axml(axml::parse_axml(data, limits)?));
    }
    if chunk_type == axml::RES_TABLE_TYPE {
        return Ok(DexWorkerReport::Arsc(axml::parse_arsc(data, limits)?));
    }
    Err(TypedError::new(ErrorCode::Unsupported, 100))
}

/// Format a report as closed tab-separated lines containing strictly enums,
/// numbers, hex hashes, and canonical handles (zero raw target text).
pub fn format_closed_report(report: &DexWorkerReport, sample_bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut out = String::new();
    let sample_hash = lyse_proto::hash::hex_encode(&sha256(sample_bytes));
    match report {
        DexWorkerReport::Apk(r) => {
            let _ = writeln!(
                out,
                "format=apk\tsample_sha256={sample_hash}\tentries={}\tbadpack_flags=0x{:x}\tsig_blocks={}\tdex_count={}",
                r.entries.len(),
                r.badpack_flags,
                r.signing_block.as_ref().map_or(0, |s| s.entries.len()),
                r.dex_files.len(),
            );
            if let Some(sb) = &r.signing_block {
                for entry in &sb.entries {
                    let _ = writeln!(
                        out,
                        "apksig\tid=0x{:08x}\tscheme={}\toff=0x{:x}\tlen={}\tsha256={}",
                        entry.id,
                        entry.scheme.as_str(),
                        entry.file_off,
                        entry.length,
                        lyse_proto::hash::hex_encode(&entry.sha256),
                    );
                }
            }
            for e in &r.entries {
                let _ = writeln!(
                    out,
                    "entry\tname={}\tmethod={}\tcomp={}\tuncomp={}\tlfh=0x{:x}\tanomaly=0x{:x}\tsha256={}",
                    e.name_handle,
                    e.compression_method,
                    e.compressed_size,
                    e.uncompressed_size,
                    e.local_header_off,
                    e.anomaly_flags,
                    lyse_proto::hash::hex_encode(&e.payload_sha256),
                );
            }
            if let Some(manifest) = &r.manifest_axml {
                let _ = writeln!(
                    out,
                    "axml\tstrings={}\telements={}\tattrs={}\tres_ids={}",
                    manifest.string_handles.len(),
                    manifest.elements.len(),
                    manifest.attribute_count,
                    manifest.resource_ids.len(),
                );
                for h in &manifest.string_handles {
                    let _ = writeln!(out, "axml_str\t{h}");
                }
            }
            if let Some(arsc) = &r.resources_arsc {
                let _ = writeln!(
                    out,
                    "arsc\tpackages={}\tglobal_strings={}",
                    arsc.packages.len(),
                    arsc.global_string_handles.len(),
                );
                for p in &arsc.packages {
                    let _ = writeln!(
                        out,
                        "arsc_pkg\tid=0x{:x}\tname={}\ttype_strs={}\tkey_strs={}",
                        p.package_id,
                        p.name_handle,
                        p.type_string_handles.len(),
                        p.key_string_handles.len(),
                    );
                }
            }
            for (idx, d) in r.dex_files.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "dex\tindex={idx}\tver={}\tstrings={}\ttypes={}\tmethods={}\tclasses={}",
                    d.version,
                    d.strings.len(),
                    d.types.len(),
                    d.methods.len(),
                    d.classes.len(),
                );
                for c in &d.classes {
                    let _ = writeln!(
                        out,
                        "dex_class\tidx={idx}\ttype={}\tflags=0x{:x}\tdirect={}\tvirtual={}",
                        c.class_handle, c.access_flags, c.direct_methods, c.virtual_methods,
                    );
                }
            }
        }
        DexWorkerReport::Dex(d) => {
            let _ = writeln!(
                out,
                "format=dex\tsample_sha256={sample_hash}\tver={}\tstrings={}\ttypes={}\tmethods={}\tclasses={}",
                d.version,
                d.strings.len(),
                d.types.len(),
                d.methods.len(),
                d.classes.len(),
            );
            for s in &d.strings {
                let _ = writeln!(out, "dex_str\t{}\tlen={}", s.handle, s.byte_len);
            }
            for m in &d.methods {
                let _ = writeln!(
                    out,
                    "dex_method\tclass={}\tname={}\tproto={}",
                    m.class_handle, m.name_handle, m.proto_idx,
                );
            }
            for c in &d.classes {
                let _ = writeln!(
                    out,
                    "dex_class\ttype={}\tflags=0x{:x}\tdirect={}\tvirtual={}",
                    c.class_handle, c.access_flags, c.direct_methods, c.virtual_methods,
                );
            }
        }
        DexWorkerReport::Axml(a) => {
            let _ = writeln!(
                out,
                "format=axml\tsample_sha256={sample_hash}\tstrings={}\telements={}\tattrs={}",
                a.string_handles.len(),
                a.elements.len(),
                a.attribute_count,
            );
            for h in &a.string_handles {
                let _ = writeln!(out, "axml_str\t{h}");
            }
        }
        DexWorkerReport::Arsc(a) => {
            let _ = writeln!(
                out,
                "format=arsc\tsample_sha256={sample_hash}\tpackages={}\tglobal_strings={}",
                a.packages.len(),
                a.global_string_handles.len(),
            );
            for h in &a.global_string_handles {
                let _ = writeln!(out, "arsc_str\t{h}");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
