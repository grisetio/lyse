#![forbid(unsafe_code)]

//! `w-yara`: Wave 2 isolated YARA rule matcher worker.
//!
//! Architecture note (`INV-LIC-2`, `INV-LIC-3`): rather than pulling `yara-x`
//! and its embedded `wasmtime`/protobuf transitive dependency graph into
//! `guest/Cargo.lock` (which would require un-audited transitive crates and
//! risk license/lockfile drift), `w-yara` implements a clean `#![forbid(unsafe_code)]`
//! pure-Rust YARA rule parser and bounded byte-pattern/hex/regex engine on top
//! of the already-audited `regex` (`1.13`) and `lyse-proto` crates.
//!
//! Every matched target span is redacted strictly into a canonical
//! `str@fo:0x<off>#<hash12>` [`lyse_proto::handle::Handle`]; zero raw target
//! bytes or raw rule text appear in worker output (INV-RED-1..7).

pub mod engine;
pub mod parser;

use lyse_proto::hash::sha256;

pub use engine::{CompiledRuleSet, RuleMatchFact, StringMatchFact, YaraLimits, YaraScanReport};
pub use parser::parse_ruleset;

/// Format a closed tab-separated scan report containing strictly numeric
/// indices, offsets, lengths, hex hashes, and canonical handles.
pub fn format_closed_report(report: &YaraScanReport, sample_bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut out = String::new();
    let sample_hash = lyse_proto::hash::hex_encode(&sha256(sample_bytes));
    let _ = writeln!(
        out,
        "format=yara\tsample_sha256={sample_hash}\trules_evaluated={}\trules_matched={}\ttotal_matches={}\ttruncated={}",
        report.rules_evaluated,
        report.matched_rules.len(),
        report.total_matches,
        report.truncated,
    );
    for rm in &report.matched_rules {
        let _ = writeln!(
            out,
            "rule_hit\trule_idx={}\trule_handle={}\thits={}",
            rm.rule_index,
            rm.rule_name_handle,
            rm.matches.len(),
        );
        for m in &rm.matches {
            let _ = writeln!(
                out,
                "match\trule_idx={}\tpat_idx={}\toff=0x{:x}\tlen={}\thandle={}",
                rm.rule_index, m.pattern_index, m.offset, m.length, m.match_handle,
            );
        }
    }
    out
}

#[cfg(test)]
mod tests;
