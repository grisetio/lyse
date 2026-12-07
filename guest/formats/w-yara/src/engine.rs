#![forbid(unsafe_code)]

//! Bounded YARA rule compiler and scanner with strict timeouts, match-count
//! caps, and canonical `str@fo:0x<off>#<hash12>` handle-only match output.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::wire::{ErrorCode, TypedError};
use regex::bytes::{Regex, RegexBuilder};

use crate::parser::{
    CmpOp, CondExpr, ParsedRule, PatternDef, PatternKind, PatternSet, StringModifiers,
    parse_ruleset,
};

/// Strict safety caps for YARA compilation and scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YaraLimits {
    pub max_rules: usize,
    pub max_strings_per_rule: usize,
    pub max_matches_per_string: usize,
    pub max_total_matches: usize,
    pub max_input_bytes: usize,
    pub regex_size_limit: usize,
    pub dfa_size_limit: usize,
    pub timeout: Duration,
}

impl Default for YaraLimits {
    fn default() -> Self {
        Self {
            max_rules: 4_096,
            max_strings_per_rule: 256,
            max_matches_per_string: 256,
            max_total_matches: 16_384,
            max_input_bytes: 64 * 1024 * 1024,
            regex_size_limit: 2 * 1024 * 1024,
            dfa_size_limit: 2 * 1024 * 1024,
            timeout: Duration::from_secs(10),
        }
    }
}

/// One redacted YARA match hit: zero raw target bytes!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringMatchFact {
    pub pattern_index: u16,
    pub offset: u64,
    pub length: u32,
    pub match_handle: Handle,
}

/// Redacted rule hit containing only rule index, rule-name handle, and handle-only matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatchFact {
    pub rule_index: u32,
    pub rule_name_handle: Handle,
    pub matches: Vec<StringMatchFact>,
}

/// Closed scan report from `w-yara`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraScanReport {
    pub rules_evaluated: u32,
    pub total_matches: u32,
    pub truncated: bool,
    pub matched_rules: Vec<RuleMatchFact>,
}

struct CompiledPattern {
    id: String,
    index: u16,
    variants: Vec<Regex>,
    fullword: bool,
}

struct CompiledRule {
    index: u32,
    name_handle: Handle,
    patterns: Vec<CompiledPattern>,
    condition: CondExpr,
}

/// Compiled YARA ruleset ready for bounded scanning.
pub struct CompiledRuleSet {
    rules: Vec<CompiledRule>,
}

impl CompiledRuleSet {
    /// Compile YARA rule text under `limits`.
    pub fn compile(source: &str, limits: &YaraLimits) -> Result<Self, TypedError> {
        let parsed = parse_ruleset(source, limits.max_rules, limits.max_strings_per_rule)?;
        let mut rules = Vec::with_capacity(parsed.len());
        for pr in parsed {
            rules.push(compile_rule(pr, limits)?);
        }
        Ok(Self { rules })
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Scan `target` bytes under `limits`, redacting every matched span strictly
    /// into a `str@fo:0x<off>#<hash12>` [`Handle`].
    pub fn scan(&self, target: &[u8], limits: &YaraLimits) -> Result<YaraScanReport, TypedError> {
        if target.len() > limits.max_input_bytes {
            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 820));
        }

        let deadline = Instant::now() + limits.timeout;
        let mut matched_rules = Vec::new();
        let mut total_matches = 0usize;
        let mut truncated = false;

        for rule in &self.rules {
            if Instant::now() > deadline {
                return Err(TypedError::new(ErrorCode::Timeout, 821));
            }
            let mut per_id_matches: BTreeMap<&str, Vec<StringMatchFact>> = BTreeMap::new();
            for pat in &rule.patterns {
                if Instant::now() > deadline {
                    return Err(TypedError::new(ErrorCode::Timeout, 821));
                }
                let mut hits = Vec::new();
                for re in &pat.variants {
                    for m in re.find_iter(target) {
                        if pat.fullword && !is_fullword(target, m.start(), m.end()) {
                            continue;
                        }
                        if hits.len() >= limits.max_matches_per_string {
                            truncated = true;
                            break;
                        }
                        let matched_slice = &target[m.start()..m.end()];
                        let handle = Handle::from_raw_bytes(
                            HandleKind::Str,
                            HandleLoc::FileOff(m.start() as u64),
                            matched_slice,
                        );
                        hits.push(StringMatchFact {
                            pattern_index: pat.index,
                            offset: m.start() as u64,
                            length: matched_slice.len() as u32,
                            match_handle: handle,
                        });
                    }
                    if hits.len() >= limits.max_matches_per_string {
                        break;
                    }
                }
                hits.sort_by_key(|h| (h.offset, h.length));
                hits.dedup_by_key(|h| (h.offset, h.length));
                per_id_matches.insert(&pat.id, hits);
            }

            let eval = EvalCtx {
                filesize: target.len() as u64,
                patterns: &rule.patterns,
                hits: &per_id_matches,
            };
            if eval.eval_bool(&rule.condition) {
                let mut all_hits = Vec::new();
                for pat in &rule.patterns {
                    if let Some(h) = per_id_matches.get(pat.id.as_str()) {
                        for &item in h {
                            if total_matches >= limits.max_total_matches {
                                truncated = true;
                                break;
                            }
                            all_hits.push(item);
                            total_matches += 1;
                        }
                    }
                }
                matched_rules.push(RuleMatchFact {
                    rule_index: rule.index,
                    rule_name_handle: rule.name_handle,
                    matches: all_hits,
                });
            }
        }

        Ok(YaraScanReport {
            rules_evaluated: self.rules.len() as u32,
            total_matches: total_matches as u32,
            truncated,
            matched_rules,
        })
    }
}

fn is_fullword(target: &[u8], start: usize, end: usize) -> bool {
    let left_ok = start == 0 || !target[start - 1].is_ascii_alphanumeric();
    let right_ok = end >= target.len() || !target[end].is_ascii_alphanumeric();
    left_ok && right_ok
}

fn build_byte_regex(pattern: &str, limits: &YaraLimits) -> Result<Regex, TypedError> {
    RegexBuilder::new(pattern)
        .unicode(false)
        .size_limit(limits.regex_size_limit)
        .dfa_size_limit(limits.dfa_size_limit)
        .build()
        .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 822))
}

fn literal_to_byte_regex(bytes: &[u8], nocase: bool, wide: bool) -> String {
    let mut out = String::from("(?s-u)");
    for &b in bytes {
        if nocase && b.is_ascii_alphabetic() {
            let lo = b.to_ascii_lowercase();
            let hi = b.to_ascii_uppercase();
            out.push_str(&format!("[\\x{lo:02x}\\x{hi:02x}]"));
        } else {
            out.push_str(&format!("\\x{b:02x}"));
        }
        if wide {
            out.push_str("\\x00");
        }
    }
    out
}

fn compile_text_variants(
    bytes: &[u8],
    mods: StringModifiers,
    limits: &YaraLimits,
) -> Result<Vec<Regex>, TypedError> {
    let mut variants = Vec::new();
    let mut emit_for = |raw: &[u8], nocase: bool| -> Result<(), TypedError> {
        if mods.ascii {
            variants.push(build_byte_regex(
                &literal_to_byte_regex(raw, nocase, false),
                limits,
            )?);
        }
        if mods.wide {
            variants.push(build_byte_regex(
                &literal_to_byte_regex(raw, nocase, true),
                limits,
            )?);
        }
        Ok(())
    };

    if let Some((lo, hi)) = mods.xor_range {
        if hi < lo {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 823));
        }
        // Combine XOR variants into a single bounded alternation regex so scanning stays fast.
        let mut alt = String::from("(?s-u)(?:");
        let mut first = true;
        for key in lo..=hi {
            let xored: Vec<u8> = bytes.iter().map(|&b| b ^ key).collect();
            for wide in [false, true] {
                if (wide && !mods.wide) || (!wide && !mods.ascii) {
                    continue;
                }
                if !first {
                    alt.push('|');
                }
                first = false;
                for &b in &xored {
                    alt.push_str(&format!("\\x{b:02x}"));
                    if wide {
                        alt.push_str("\\x00");
                    }
                }
            }
        }
        alt.push(')');
        variants.push(build_byte_regex(&alt, limits)?);
    } else {
        emit_for(bytes, mods.nocase)?;
    }

    Ok(variants)
}

fn compile_pattern(def: PatternDef, limits: &YaraLimits) -> Result<CompiledPattern, TypedError> {
    match def.kind {
        PatternKind::Text { bytes, mods } => {
            let variants = compile_text_variants(&bytes, mods, limits)?;
            Ok(CompiledPattern {
                id: def.id,
                index: def.index,
                variants,
                fullword: mods.fullword,
            })
        }
        PatternKind::Hex { byte_regex } => {
            let re = build_byte_regex(&byte_regex, limits)?;
            Ok(CompiledPattern {
                id: def.id,
                index: def.index,
                variants: vec![re],
                fullword: false,
            })
        }
        PatternKind::Regex {
            pattern,
            case_insensitive,
            dot_all,
            mods,
        } => {
            let mut flags = String::from("(?");
            if case_insensitive {
                flags.push('i');
            }
            if dot_all {
                flags.push('s');
            }
            flags.push_str("-u)");
            let full = format!("{flags}{pattern}");
            let re = build_byte_regex(&full, limits)?;
            Ok(CompiledPattern {
                id: def.id,
                index: def.index,
                variants: vec![re],
                fullword: mods.fullword,
            })
        }
    }
}

fn compile_rule(pr: ParsedRule, limits: &YaraLimits) -> Result<CompiledRule, TypedError> {
    let mut patterns = Vec::with_capacity(pr.patterns.len());
    for p in pr.patterns {
        patterns.push(compile_pattern(p, limits)?);
    }
    Ok(CompiledRule {
        index: pr.index,
        name_handle: pr.name_handle,
        patterns,
        condition: pr.condition,
    })
}

struct EvalCtx<'a> {
    filesize: u64,
    patterns: &'a [CompiledPattern],
    hits: &'a BTreeMap<&'a str, Vec<StringMatchFact>>,
}

impl<'a> EvalCtx<'a> {
    fn eval_int(&self, expr: &CondExpr) -> u64 {
        match expr {
            CondExpr::Bool(b) => u64::from(*b),
            CondExpr::Int(n) => *n,
            CondExpr::Filesize => self.filesize,
            CondExpr::PatternMatch(id) => {
                u64::from(self.hits.get(id.as_str()).is_some_and(|v| !v.is_empty()))
            }
            CondExpr::PatternCount(id) => {
                self.hits.get(id.as_str()).map_or(0, |v| v.len() as u64)
            }
            CondExpr::PatternOffset(id) => self
                .hits
                .get(id.as_str())
                .and_then(|v| v.first())
                .map_or(u64::MAX, |h| h.offset),
            CondExpr::Add(a, b) => self.eval_int(a).saturating_add(self.eval_int(b)),
            CondExpr::Sub(a, b) => self.eval_int(a).saturating_sub(self.eval_int(b)),
            other => u64::from(self.eval_bool(other)),
        }
    }

    fn eval_bool(&self, expr: &CondExpr) -> bool {
        match expr {
            CondExpr::Bool(b) => *b,
            CondExpr::Int(n) => *n != 0,
            CondExpr::Filesize => self.filesize != 0,
            CondExpr::PatternMatch(id) => {
                self.hits.get(id.as_str()).is_some_and(|v| !v.is_empty())
            }
            CondExpr::PatternCount(id) => {
                self.hits.get(id.as_str()).is_some_and(|v| !v.is_empty())
            }
            CondExpr::PatternOffset(id) => {
                self.hits.get(id.as_str()).is_some_and(|v| !v.is_empty())
            }
            CondExpr::Not(inner) => !self.eval_bool(inner),
            CondExpr::And(a, b) => self.eval_bool(a) && self.eval_bool(b),
            CondExpr::Or(a, b) => self.eval_bool(a) || self.eval_bool(b),
            CondExpr::Cmp(op, a, b) => {
                let va = self.eval_int(a);
                let vb = self.eval_int(b);
                match op {
                    CmpOp::Eq => va == vb,
                    CmpOp::Ne => va != vb,
                    CmpOp::Lt => va < vb,
                    CmpOp::Le => va <= vb,
                    CmpOp::Gt => va > vb,
                    CmpOp::Ge => va >= vb,
                }
            }
            CondExpr::Add(_, _) | CondExpr::Sub(_, _) => self.eval_int(expr) != 0,
            CondExpr::Quantifier { min_required, set } => {
                let selected: Vec<&str> = match set {
                    PatternSet::Them => self.patterns.iter().map(|p| p.id.as_str()).collect(),
                    PatternSet::List(ids) => ids.iter().map(String::as_str).collect(),
                    PatternSet::Prefix(pref) => self
                        .patterns
                        .iter()
                        .filter(|p| p.id.starts_with(pref.as_str()))
                        .map(|p| p.id.as_str())
                        .collect(),
                };
                let matched = selected
                    .iter()
                    .filter(|&&id| self.hits.get(id).is_some_and(|v| !v.is_empty()))
                    .count();
                match *min_required {
                    None => !selected.is_empty() && matched == selected.len(),
                    Some(n) => matched >= n,
                }
            }
        }
    }
}
