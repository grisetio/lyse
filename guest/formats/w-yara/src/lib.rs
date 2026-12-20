#![forbid(unsafe_code)]

pub mod engine;
pub mod parser;

use lyse_proto::hash::sha256;

pub use engine::{CompiledRuleSet, RuleMatchFact, StringMatchFact, YaraLimits, YaraScanReport};
pub use parser::parse_ruleset;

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
