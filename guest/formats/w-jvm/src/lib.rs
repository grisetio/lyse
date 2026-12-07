#![forbid(unsafe_code)]

//! `w-jvm`: Wave 2 JVM classfile (`0xCAFEBABE`, major versions 45–69), JAR
//! archive parser, and headless `Vineflower` (`1.12.0`) decompiler adapter.
//!
//! Every constant-pool string, class name, field name, method name, descriptor,
//! JAR entry path, and manifest value is emitted strictly as a canonical
//! [`lyse_proto::handle::Handle`] (`str@cp:<idx>#...`, `sym@cp:<idx>#...`,
//! `str@fo:0x<off>#...`) or closed [`lyse_proto::token::Token`] stream
//! (INV-RED-1..7).

pub mod classfile;
pub mod decompile;
pub mod jar;

use lyse_proto::hash::sha256;
use lyse_proto::wire::{ErrorCode, TypedError};

/// Resource caps for JVM classfile and JAR parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JvmLimits {
    pub max_jar_entries: usize,
    pub max_uncompressed_entry: usize,
    pub max_total_uncompressed: usize,
    pub max_const_pool: usize,
    pub max_members: usize,
    pub max_attributes: usize,
}

impl Default for JvmLimits {
    fn default() -> Self {
        Self {
            max_jar_entries: 16_384,
            max_uncompressed_entry: 32 * 1024 * 1024,
            max_total_uncompressed: 256 * 1024 * 1024,
            max_const_pool: 65_535,
            max_members: 65_535,
            max_attributes: 65_535,
        }
    }
}

/// Closed report for either a standalone `.class` file or a `.jar` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JvmWorkerReport {
    Class(classfile::ClassReport),
    Jar(jar::JarReport),
}

/// Detect `.class` (`0xCAFEBABE`) or `.jar` (ZIP) and parse into a redacted report.
pub fn analyze_bytes(data: &[u8], limits: &JvmLimits) -> Result<JvmWorkerReport, TypedError> {
    if data.len() < 4 {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 1));
    }
    if classfile::is_classfile_magic(data) {
        return Ok(JvmWorkerReport::Class(classfile::parse_classfile(
            data, limits,
        )?));
    }
    if jar::looks_like_jar(data) {
        return Ok(JvmWorkerReport::Jar(jar::parse_jar(data, limits)?));
    }
    Err(TypedError::new(ErrorCode::Unsupported, 100))
}

/// Format a closed tab-separated report containing strictly enums, numbers,
/// hex hashes, and canonical handles (zero raw target text).
pub fn format_closed_report(report: &JvmWorkerReport, sample_bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut out = String::new();
    let sample_hash = lyse_proto::hash::hex_encode(&sha256(sample_bytes));
    match report {
        JvmWorkerReport::Class(c) => {
            format_class(&mut out, &sample_hash, c);
        }
        JvmWorkerReport::Jar(j) => {
            let _ = writeln!(
                out,
                "format=jar\tsample_sha256={sample_hash}\tentries={}\tclasses={}\tmanifest_lines={}",
                j.entries.len(),
                j.classes.len(),
                j.manifest_handles.len(),
            );
            for e in &j.entries {
                let _ = writeln!(
                    out,
                    "jar_entry\tname={}\tmethod={}\tuncomp={}\tsha256={}",
                    e.name_handle,
                    e.compression_method,
                    e.uncompressed_size,
                    lyse_proto::hash::hex_encode(&e.payload_sha256),
                );
            }
            for mh in &j.manifest_handles {
                let _ = writeln!(out, "manifest_entry\t{mh}");
            }
            for (idx, c) in j.classes.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "jar_class\tidx={idx}\tver={}.{}\tthis={}\tcp={}\tfields={}\tmethods={}",
                    c.major_version,
                    c.minor_version,
                    c.this_class_handle,
                    c.const_pool_count,
                    c.fields.len(),
                    c.methods.len(),
                );
                for m in &c.methods {
                    let _ = writeln!(
                        out,
                        "method\tclass={}\tname={}\tdesc={}\tflags=0x{:x}\tattrs={}\tcode_len={}",
                        c.this_class_handle,
                        m.name_handle,
                        m.descriptor_handle,
                        m.access_flags,
                        m.attribute_count,
                        m.code.map_or(0, |cd| cd.code_length),
                    );
                }
            }
        }
    }
    out
}

fn format_class(out: &mut String, sample_hash: &str, c: &classfile::ClassReport) {
    use core::fmt::Write as _;
    let _ = writeln!(
        out,
        "format=class\tsample_sha256={sample_hash}\tver={}.{}\tflags=0x{:x}\tthis={}\tcp={}\tutf8={}\tfields={}\tmethods={}\tattrs={}",
        c.major_version,
        c.minor_version,
        c.access_flags,
        c.this_class_handle,
        c.const_pool_count,
        c.utf8_handles.len(),
        c.fields.len(),
        c.methods.len(),
        c.attribute_count,
    );
    for h in &c.utf8_handles {
        let _ = writeln!(out, "cp_utf8\t{h}");
    }
    for f in &c.fields {
        let _ = writeln!(
            out,
            "field\tflags=0x{:x}\tname={}\tdesc={}\tattrs={}",
            f.access_flags, f.name_handle, f.descriptor_handle, f.attribute_count,
        );
    }
    for m in &c.methods {
        let _ = writeln!(
            out,
            "method\tflags=0x{:x}\tname={}\tdesc={}\tattrs={}\tcode_len={}",
            m.access_flags,
            m.name_handle,
            m.descriptor_handle,
            m.attribute_count,
            m.code.map_or(0, |cd| cd.code_length),
        );
    }
}

#[cfg(test)]
mod tests;
