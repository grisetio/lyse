#![forbid(unsafe_code)]

//! `w-dotnet`: Wave 2 ECMA-335 .NET PE/CLI metadata parser and `ilspycmd`
//! decompiler adapter.
//!
//! All target-derived strings, namespaces, types, methods, member refs, and
//! `#US` user strings are emitted strictly as canonical
//! [`lyse_proto::handle::Handle`] values (`sym@fo:0x...#...`,
//! `str@us:0x...#...`) or closed [`lyse_proto::token::Token`] streams
//! (INV-RED-1..7).

pub mod decompile;
pub mod metadata;

use lyse_proto::hash::sha256;

pub use metadata::{DotNetLimits, DotNetReport, parse_dotnet_pe};

/// Format a closed tab-separated report containing strictly enums, numbers,
/// hex hashes, and canonical handles (zero raw target text).
pub fn format_closed_report(report: &DotNetReport, sample_bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut out = String::new();
    let sample_hash = lyse_proto::hash::hex_encode(&sha256(sample_bytes));
    let _ = writeln!(
        out,
        "format=dotnet\tsample_sha256={sample_hash}\tis_pe64={}\truntime={}.{}\tcli_flags=0x{:x}\tentry_token=0x{:08x}\tmeta_ver={}\ttypedefs={}\tmethoddefs={}\tmemberrefs={}\tuser_strings={}\tguids={}\tblobs={}",
        report.is_pe64,
        report.cor20.major_runtime_version,
        report.cor20.minor_runtime_version,
        report.cor20.flags,
        report.cor20.entry_point_token,
        report.metadata_version_handle,
        report.type_defs.len(),
        report.method_defs.len(),
        report.member_refs.len(),
        report.user_strings.len(),
        report.guids.len(),
        report.blob_count,
    );
    for td in &report.type_defs {
        let _ = writeln!(
            out,
            "typedef\trid={}\tflags=0x{:x}\tname={}\tns={}\textends=0x{:x}",
            td.rid, td.flags, td.name_handle, td.namespace_handle, td.extends_coded,
        );
    }
    for md in &report.method_defs {
        let _ = writeln!(
            out,
            "methoddef\trid={}\trva=0x{:x}\tflags=0x{:x}\tname={}\tsig={}",
            md.rid, md.rva, md.flags, md.name_handle, md.sig_handle,
        );
    }
    for mr in &report.member_refs {
        let _ = writeln!(
            out,
            "memberref\trid={}\tclass=0x{:x}\tname={}\tsig={}",
            mr.rid, mr.class_coded, mr.name_handle, mr.sig_handle,
        );
    }
    for us in &report.user_strings {
        let _ = writeln!(
            out,
            "user_str\t{}\toff=0x{:x}\tlen={}",
            us.handle, us.heap_offset, us.byte_len,
        );
    }
    out
}

#[cfg(test)]
mod tests;
