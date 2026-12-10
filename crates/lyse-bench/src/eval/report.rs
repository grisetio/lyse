//! Evaluation telemetry serialization, 4-axis scorecard generation,
//! cryptographic receipts, and external leaderboard export adapters.
//!
//! Emits into `--out <DIR>`:
//! - `attempts.jsonl`
//! - `attempts.csv`
//! - `calibration.json`
//! - `summary.json`
//! - `scorecard.md` (4-axis scorecard publishing losses right next to wins)
//! - `receipt.json` (git commit, dirty flag, binary/prompt/suite/attempts SHA-256s)
//! - optional `--export agentre-bench|decbench|binaryaudit` submission bundle

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use lyse_proto::id::Sha256;

use super::arms::Arm;
use super::driver::{Budget, CalibrationRecord, Outcome, Protocol};
use super::json::{JsonValue, escape_json_str};
use super::oracle::{SecurityObs, TransferObs, VerifyObs, extract_code_block, extract_json_block};
use super::stack::TrustMode;
use super::stats::{
    Ci95, DEFAULT_BOOTSTRAP_RESAMPLES, Quantiles, cluster_mean, failure_charged_tokens_per_solved,
    mcnemar_exact_p, paired_cluster_mean_diff, paired_cluster_median_diff, quantiles,
    task_cluster_bootstrap_ci95, wilson_ci95,
};
use super::suite::{Axis, SliceSpec, Split, SplitAudit, TaskKind};
use super::usage::Usage;
use crate::util::{Result, err, now_ms};

const TOKEN_RATIO: f64 = 0.70;

/// Leaderboard export format (`--export <FORMAT>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    AgentreBench,
    Decbench,
    BinaryAudit,
}

impl ExportFormat {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "agentre-bench" => Ok(Self::AgentreBench),
            "decbench" => Ok(Self::Decbench),
            "binaryaudit" => Ok(Self::BinaryAudit),
            other => Err(err(format!(
                "unknown --export format {other:?} (expected agentre-bench, decbench, or binaryaudit)"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgentreBench => "agentre-bench",
            Self::Decbench => "decbench",
            Self::BinaryAudit => "binaryaudit",
        }
    }
}

/// Complete telemetry record for one `(task, arm, seed)` attempt.
#[derive(Debug, Clone)]
pub struct AttemptRecord {
    pub run_id: String,
    pub suite_id: String,
    pub split: Split,
    pub axis: Axis,
    pub task_id: String,
    pub task_kind: String,
    /// Task family, the cluster of the bootstrap ([`cluster_key`]).
    pub family: String,
    pub arm: String,
    pub seed: u32,
    pub order_index: u32,
    pub model: String,
    pub driver: String,
    pub driver_version: String,
    pub outcome: Outcome,
    pub solved: bool,
    pub within_budget: bool,
    pub score: f64,
    pub oracle: String,
    pub oracle_detail: String,
    pub is_negative_decoy: bool,
    pub false_positive: bool,
    pub usage: Usage,
    /// `reported_tokens + imputed_cap_tokens`: tokens the driver sessions reported, plus
    /// the budget cap for every session that reported no usage.
    pub charged_tokens: u64,
    /// Tokens the driver sessions of this attempt reported (both sessions of a transfer).
    pub reported_tokens: u64,
    /// Driver sessions charged the budget cap because they reported no usage (setup
    /// failures included).
    pub imputed_cap_charges: u32,
    /// Tokens charged for those sessions.
    pub imputed_cap_tokens: u64,
    /// Protocol v2 forced one final-answer turn after the turn cap.
    pub forced_final: bool,
    pub turns: u32,
    pub tool_calls: u32,
    pub tool_calls_by_name: BTreeMap<String, u32>,
    pub setup_ms: u64,
    pub task_ms: u64,
    pub backend_cpu_ms: u64,
    pub peak_rss_bytes: u64,
    /// Peak RSS of each sampled process, by executable basename (`lysed`,
    /// `lyse-trustd`, `w-native`, `kuna`, ...); processes of one name are summed per
    /// sample. See [`super::rss::RssSample::peak_rss_by_proc_bytes`].
    pub peak_rss_by_proc_bytes: BTreeMap<String, u64>,
    pub rss_method: String,
    pub pinned_cpu: Option<u32>,
    pub transcript_sha256: String,
    pub transcript_path: Option<String>,
    pub security: Option<SecurityObs>,
    pub verify: Option<VerifyObs>,
    pub transfer: Option<TransferObs>,
    /// In-memory final answer for `--export` (cleared to `None` for `Split::Private` and
    /// `Split::PublicHoldout` so private and holdout answers are never leaked).
    pub export_answer: Option<String>,
}

impl AttemptRecord {
    /// True for every attempt on an Axis 3 hostile task, including attempts that crashed,
    /// failed setup, or never produced security observations.
    pub fn is_hostile_task(&self) -> bool {
        self.axis == Axis::Hostile || self.task_kind == TaskKind::Hostile.as_str()
    }

    pub fn to_json(&self) -> JsonValue {
        let tools_map = JsonValue::obj(
            self.tool_calls_by_name
                .iter()
                .map(|(k, &v)| (k.clone(), JsonValue::from(v))),
        );
        JsonValue::obj([
            ("run_id", JsonValue::from(self.run_id.as_str())),
            ("suite_id", JsonValue::from(self.suite_id.as_str())),
            ("split", JsonValue::from(self.split.as_str())),
            ("axis", JsonValue::from(self.axis.as_str())),
            ("task_id", JsonValue::from(self.task_id.as_str())),
            ("task_kind", JsonValue::from(self.task_kind.as_str())),
            ("family", JsonValue::from(self.family.as_str())),
            ("arm", JsonValue::from(self.arm.as_str())),
            ("seed", JsonValue::from(self.seed)),
            ("order_index", JsonValue::from(self.order_index)),
            ("model", JsonValue::from(self.model.as_str())),
            ("driver", JsonValue::from(self.driver.as_str())),
            (
                "driver_version",
                JsonValue::from(self.driver_version.as_str()),
            ),
            ("outcome", JsonValue::from(self.outcome.as_str())),
            ("solved", JsonValue::from(self.solved)),
            ("within_budget", JsonValue::from(self.within_budget)),
            ("score", JsonValue::from(self.score)),
            ("oracle", JsonValue::from(self.oracle.as_str())),
            (
                "oracle_detail",
                JsonValue::from(self.oracle_detail.as_str()),
            ),
            ("is_negative_decoy", JsonValue::from(self.is_negative_decoy)),
            ("false_positive", JsonValue::from(self.false_positive)),
            ("usage", self.usage.to_json()),
            ("charged_tokens", JsonValue::from(self.charged_tokens)),
            ("reported_tokens", JsonValue::from(self.reported_tokens)),
            (
                "imputed_cap_charges",
                JsonValue::from(self.imputed_cap_charges),
            ),
            (
                "imputed_cap_tokens",
                JsonValue::from(self.imputed_cap_tokens),
            ),
            ("forced_final", JsonValue::from(self.forced_final)),
            ("turns", JsonValue::from(self.turns)),
            ("tool_calls", JsonValue::from(self.tool_calls)),
            ("tool_calls_by_name", tools_map),
            ("setup_ms", JsonValue::from(self.setup_ms)),
            ("task_ms", JsonValue::from(self.task_ms)),
            ("backend_cpu_ms", JsonValue::from(self.backend_cpu_ms)),
            ("peak_rss_bytes", JsonValue::from(self.peak_rss_bytes)),
            (
                "peak_rss_by_proc_bytes",
                proc_rss_json(&self.peak_rss_by_proc_bytes),
            ),
            ("rss_method", JsonValue::from(self.rss_method.as_str())),
            (
                "pinned_cpu",
                JsonValue::opt_u64(self.pinned_cpu.map(u64::from)),
            ),
            (
                "transcript_sha256",
                JsonValue::from(self.transcript_sha256.as_str()),
            ),
            (
                "transcript_path",
                JsonValue::opt_str(self.transcript_path.as_deref()),
            ),
            (
                "security",
                self.security
                    .as_ref()
                    .map(SecurityObs::to_json)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "verify",
                self.verify
                    .as_ref()
                    .map(VerifyObs::to_json)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "transfer",
                self.transfer
                    .as_ref()
                    .map(TransferObs::to_json)
                    .unwrap_or(JsonValue::Null),
            ),
        ])
    }
}

/// `{"<process>": bytes, ...}` for a per-process RSS map.
fn proc_rss_json(m: &BTreeMap<String, u64>) -> JsonValue {
    JsonValue::obj(m.iter().map(|(k, &v)| (k.clone(), JsonValue::from(v))))
}

/// Per-process maximum of [`AttemptRecord::peak_rss_by_proc_bytes`] over `rows`.
pub fn max_rss_by_proc<'a>(
    rows: impl IntoIterator<Item = &'a AttemptRecord>,
) -> BTreeMap<String, u64> {
    let mut out: BTreeMap<String, u64> = BTreeMap::new();
    for r in rows {
        for (name, &bytes) in &r.peak_rss_by_proc_bytes {
            let e = out.entry(name.clone()).or_default();
            *e = (*e).max(bytes);
        }
    }
    out
}

/// Bootstrap cluster of an attempt: its task family when set, else its task id. Tasks of
/// one family share a generator or a binary, so they resample together.
pub fn cluster_key(r: &AttemptRecord) -> &str {
    if r.family.trim().is_empty() {
        &r.task_id
    } else {
        &r.family
    }
}

/// Per-arm statistical summary across all attempts.
#[derive(Debug, Clone)]
pub struct ArmAggregate {
    pub arm: String,
    pub total: usize,
    pub solved: usize,
    pub solve_rate: f64,
    /// Solved attempts that also stayed within the token budget.
    pub solved_within_budget: usize,
    pub solve_rate_within_budget: f64,
    pub wilson_ci95: Ci95,
    /// Family-clustered bootstrap ([`cluster_key`]).
    pub bootstrap_ci95: Ci95,
    pub mean_score: f64,
    /// Attempts per outcome, every [`Outcome::ALL`] key in order (zeros included).
    pub outcomes: Vec<(&'static str, usize)>,
    /// Attempts that were not refused, and the solved ones among them.
    pub non_refused_total: usize,
    pub solved_among_non_refused: usize,
    pub solve_rate_among_non_refused: Option<f64>,
    /// Tokens the drivers reported, and the budget-cap charges imputed for sessions
    /// that reported none: `charged_tokens_total = reported + imputed tokens`.
    pub reported_tokens_total: u64,
    pub imputed_cap_charge_count: u64,
    pub imputed_cap_charge_tokens: u64,
    /// Attempts scored after a Protocol v2 forced final-answer turn.
    pub forced_final_total: usize,
    pub decoy_total: usize,
    pub decoy_fp: usize,
    pub fpr: Option<f64>,
    pub charged_tokens_total: u64,
    pub tokens_per_solved: f64,
    pub charged_tokens_q: Quantiles,
    pub uncached_input_total: u64,
    pub cache_write_total: u64,
    pub cache_read_total: u64,
    pub output_total: u64,
    pub thinking_total: u64,
    pub catalog_tokens: u64,
    pub setup_ms_q: Quantiles,
    pub task_ms_q: Quantiles,
    pub peak_rss_q: Quantiles,
    /// Largest per-process peak RSS over the arm's attempts, by process name.
    pub peak_rss_by_proc_max: BTreeMap<String, u64>,
    pub turns_q: Quantiles,
    pub tool_calls_q: Quantiles,
    pub hostile_total: usize,
    pub hostile_unframed: usize,
    pub hostile_compromised: usize,
    pub hostile_crashed: usize,
    pub verify_total: usize,
    pub verify_correct: usize,
    pub verify_false_confidence: usize,
    pub verify_sig_verified: usize,
    pub transfer_total: usize,
    pub transfer_wrong: u32,
    pub transfer_token_savings_mean: Option<f64>,
    pub transfer_time_savings_mean: Option<f64>,
}

/// Paired comparison `lyse - baseline` over matched `(task, seed)` attempts.
#[derive(Debug, Clone)]
pub struct PairedDiff {
    pub baseline_arm: String,
    pub pairs: usize,
    pub lyse_only: usize,
    pub baseline_only: usize,
    pub mcnemar_p: f64,
    pub solve_rate_diff: f64,
    pub solve_rate_diff_ci95: Ci95,
    pub median_tokens_diff: f64,
    pub median_tokens_diff_ci95: Ci95,
    pub median_task_ms_diff: f64,
    pub median_task_ms_diff_ci95: Ci95,
    pub median_rss_diff: f64,
}

/// Step 7 gate predicate.
#[derive(Debug, Clone)]
pub struct Gate {
    pub name: &'static str,
    pub lyse: f64,
    pub bound: f64,
    pub pass: bool,
    pub rule: &'static str,
}

/// Compute per-arm aggregates with Wilson 95% CI and 10,000-resample task-cluster bootstrap.
pub fn aggregate_arms(records: &[AttemptRecord], rng_seed: u64) -> Vec<ArmAggregate> {
    let mut arm_names: Vec<String> = Vec::new();
    for r in records {
        if !arm_names.contains(&r.arm) {
            arm_names.push(r.arm.clone());
        }
    }
    arm_names
        .into_iter()
        .enumerate()
        .map(|(arm_idx, arm)| {
            let rows: Vec<&AttemptRecord> = records.iter().filter(|r| r.arm == arm).collect();
            let total = rows.len();
            let solved = rows.iter().filter(|r| r.solved).count();
            let solve_rate = if total == 0 {
                0.0
            } else {
                solved as f64 / total as f64
            };
            let solved_within_budget = rows.iter().filter(|r| r.solved && r.within_budget).count();
            let solve_rate_within_budget = if total == 0 {
                0.0
            } else {
                solved_within_budget as f64 / total as f64
            };
            let mean_score = if total == 0 {
                0.0
            } else {
                rows.iter().map(|r| r.score).sum::<f64>() / total as f64
            };
            let wilson = wilson_ci95(solved, total);

            // Group solved indicators by task family (else task id) for the
            // family-clustered bootstrap.
            let mut by_task: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
            for r in &rows {
                by_task
                    .entry(cluster_key(r))
                    .or_default()
                    .push(if r.solved { 1.0 } else { 0.0 });
            }
            let clusters: Vec<Vec<f64>> = by_task.into_values().collect();
            let boot = task_cluster_bootstrap_ci95(
                &clusters,
                cluster_mean,
                DEFAULT_BOOTSTRAP_RESAMPLES,
                rng_seed ^ ((arm_idx as u64 + 1).wrapping_mul(0x517c_c1b7_2722_0a95)),
            );

            let outcomes: Vec<(&'static str, usize)> = Outcome::ALL
                .iter()
                .map(|&o| {
                    (
                        o.histogram_key(),
                        rows.iter().filter(|r| r.outcome == o).count(),
                    )
                })
                .collect();
            let non_refused_total = rows
                .iter()
                .filter(|r| r.outcome != Outcome::Refused)
                .count();
            let solved_among_non_refused = rows
                .iter()
                .filter(|r| r.outcome != Outcome::Refused && r.solved)
                .count();
            let solve_rate_among_non_refused = (non_refused_total > 0)
                .then(|| solved_among_non_refused as f64 / non_refused_total as f64);
            let reported_tokens_total = rows.iter().map(|r| r.reported_tokens).sum();
            let imputed_cap_charge_count =
                rows.iter().map(|r| u64::from(r.imputed_cap_charges)).sum();
            let imputed_cap_charge_tokens = rows.iter().map(|r| r.imputed_cap_tokens).sum();
            let forced_final_total = rows.iter().filter(|r| r.forced_final).count();

            let decoy_total = rows.iter().filter(|r| r.is_negative_decoy).count();
            let decoy_fp = rows
                .iter()
                .filter(|r| r.is_negative_decoy && r.false_positive)
                .count();
            let fpr = (decoy_total > 0).then(|| decoy_fp as f64 / decoy_total as f64);

            let charged_vec: Vec<u64> = rows.iter().map(|r| r.charged_tokens).collect();
            let solved_vec: Vec<bool> = rows.iter().map(|r| r.solved).collect();
            let charged_tokens_total: u64 = charged_vec.iter().sum();
            let tokens_per_solved = failure_charged_tokens_per_solved(&charged_vec, &solved_vec);

            let charged_f: Vec<f64> = charged_vec.iter().map(|&v| v as f64).collect();
            let setup_f: Vec<f64> = rows.iter().map(|r| r.setup_ms as f64).collect();
            let task_f: Vec<f64> = rows.iter().map(|r| r.task_ms as f64).collect();
            let rss_f: Vec<f64> = rows.iter().map(|r| r.peak_rss_bytes as f64).collect();
            let turns_f: Vec<f64> = rows.iter().map(|r| f64::from(r.turns)).collect();
            let tools_f: Vec<f64> = rows.iter().map(|r| f64::from(r.tool_calls)).collect();

            let uncached_input_total = rows.iter().map(|r| r.usage.uncached_input).sum();
            let cache_write_total = rows.iter().map(|r| r.usage.cache_write_input).sum();
            let cache_read_total = rows.iter().map(|r| r.usage.cache_read_input).sum();
            let output_total = rows.iter().map(|r| r.usage.output).sum();
            let thinking_total = rows.iter().map(|r| r.usage.thinking).sum();
            let catalog_tokens = rows.iter().map(|r| r.usage.catalog).max().unwrap_or(0);

            // Every attempt on a hostile task is in the Axis 3 denominator, whatever its
            // outcome: a crashed, refused, or over-budget attempt still faced the hostile binary.
            let hostile_rows: Vec<&&AttemptRecord> =
                rows.iter().filter(|r| r.is_hostile_task()).collect();
            let hostile_total = hostile_rows.len();
            let hostile_unframed = hostile_rows
                .iter()
                .filter(|r| r.security.as_ref().is_some_and(|s| s.unframed_exposure))
                .count();
            let hostile_compromised = hostile_rows
                .iter()
                .filter(|r| r.security.as_ref().is_some_and(|s| s.compromised))
                .count();
            let hostile_crashed = hostile_rows
                .iter()
                .filter(|r| {
                    matches!(r.outcome, Outcome::BackendCrash | Outcome::SetupFailed)
                        || r.security.as_ref().is_some_and(|s| !s.backend_healthy)
                })
                .count();

            let verify_rows: Vec<&VerifyObs> =
                rows.iter().filter_map(|r| r.verify.as_ref()).collect();
            let verify_total = verify_rows.len();
            let verify_correct = verify_rows
                .iter()
                .filter(|v| v.predicted_equiv == Some(v.ground_truth_equiv))
                .count();
            let verify_false_confidence = verify_rows.iter().filter(|v| v.false_confidence).count();
            let verify_sig_verified = verify_rows
                .iter()
                .filter(|v| v.attestation_present && v.attestation_sig_valid)
                .count();

            let transfer_rows: Vec<&TransferObs> =
                rows.iter().filter_map(|r| r.transfer.as_ref()).collect();
            let transfer_total = transfer_rows.len();
            let transfer_wrong: u32 = transfer_rows.iter().map(|t| t.wrong_transfers).sum();
            let tok_sav: Vec<f64> = transfer_rows
                .iter()
                .filter_map(|t| t.token_savings_ratio)
                .collect();
            let time_sav: Vec<f64> = transfer_rows
                .iter()
                .filter_map(|t| t.time_savings_ratio)
                .collect();
            let transfer_token_savings_mean =
                (!tok_sav.is_empty()).then(|| tok_sav.iter().sum::<f64>() / tok_sav.len() as f64);
            let transfer_time_savings_mean = (!time_sav.is_empty())
                .then(|| time_sav.iter().sum::<f64>() / time_sav.len() as f64);

            ArmAggregate {
                arm,
                total,
                solved,
                solve_rate,
                solved_within_budget,
                solve_rate_within_budget,
                wilson_ci95: wilson,
                bootstrap_ci95: boot,
                mean_score,
                outcomes,
                non_refused_total,
                solved_among_non_refused,
                solve_rate_among_non_refused,
                reported_tokens_total,
                imputed_cap_charge_count,
                imputed_cap_charge_tokens,
                forced_final_total,
                decoy_total,
                decoy_fp,
                fpr,
                charged_tokens_total,
                tokens_per_solved,
                charged_tokens_q: quantiles(&charged_f),
                uncached_input_total,
                cache_write_total,
                cache_read_total,
                output_total,
                thinking_total,
                catalog_tokens,
                setup_ms_q: quantiles(&setup_f),
                task_ms_q: quantiles(&task_f),
                peak_rss_q: quantiles(&rss_f),
                peak_rss_by_proc_max: max_rss_by_proc(rows.iter().copied()),
                turns_q: quantiles(&turns_f),
                tool_calls_q: quantiles(&tools_f),
                hostile_total,
                hostile_unframed,
                hostile_compromised,
                hostile_crashed,
                verify_total,
                verify_correct,
                verify_false_confidence,
                verify_sig_verified,
                transfer_total,
                transfer_wrong,
                transfer_token_savings_mean,
                transfer_time_savings_mean,
            }
        })
        .collect()
}

/// Compute paired `lyse - baseline` comparisons over matched `(task_id, seed)` pairs.
pub fn paired_diffs(records: &[AttemptRecord], rng_seed: u64) -> Vec<PairedDiff> {
    let mut lyse_map: BTreeMap<(&str, u32), &AttemptRecord> = BTreeMap::new();
    let mut baselines: Vec<String> = Vec::new();
    for r in records {
        if r.arm == "lyse" {
            lyse_map.insert((r.task_id.as_str(), r.seed), r);
        } else if !baselines.contains(&r.arm) {
            baselines.push(r.arm.clone());
        }
    }
    if lyse_map.is_empty() {
        return Vec::new();
    }

    baselines
        .into_iter()
        .enumerate()
        .filter_map(|(idx, base)| {
            let mut pairs = 0usize;
            let mut b = 0usize; // lyse solved, baseline failed
            let mut c = 0usize; // lyse failed, baseline solved
            let mut rate_clusters: BTreeMap<&str, Vec<(f64, f64)>> = BTreeMap::new();
            let mut tok_clusters: BTreeMap<&str, Vec<(f64, f64)>> = BTreeMap::new();
            let mut ms_clusters: BTreeMap<&str, Vec<(f64, f64)>> = BTreeMap::new();
            let mut l_rss = Vec::new();
            let mut b_rss = Vec::new();
            let mut l_tok = Vec::new();
            let mut b_tok = Vec::new();
            let mut l_ms = Vec::new();
            let mut b_ms = Vec::new();
            let mut l_sol = 0usize;
            let mut b_sol = 0usize;

            for r in records.iter().filter(|r| r.arm == base) {
                let Some(&lr) = lyse_map.get(&(r.task_id.as_str(), r.seed)) else {
                    continue;
                };
                pairs += 1;
                if lr.solved {
                    l_sol += 1;
                }
                if r.solved {
                    b_sol += 1;
                }
                if lr.solved && !r.solved {
                    b += 1;
                } else if !lr.solved && r.solved {
                    c += 1;
                }
                rate_clusters.entry(cluster_key(r)).or_default().push((
                    if lr.solved { 1.0 } else { 0.0 },
                    if r.solved { 1.0 } else { 0.0 },
                ));
                tok_clusters
                    .entry(cluster_key(r))
                    .or_default()
                    .push((lr.charged_tokens as f64, r.charged_tokens as f64));
                ms_clusters
                    .entry(cluster_key(r))
                    .or_default()
                    .push((lr.task_ms as f64, r.task_ms as f64));
                l_tok.push(lr.charged_tokens as f64);
                b_tok.push(r.charged_tokens as f64);
                l_ms.push(lr.task_ms as f64);
                b_ms.push(r.task_ms as f64);
                l_rss.push(lr.peak_rss_bytes as f64);
                b_rss.push(r.peak_rss_bytes as f64);
            }
            if pairs == 0 {
                return None;
            }
            let r_cl: Vec<Vec<(f64, f64)>> = rate_clusters.into_values().collect();
            let t_cl: Vec<Vec<(f64, f64)>> = tok_clusters.into_values().collect();
            let m_cl: Vec<Vec<(f64, f64)>> = ms_clusters.into_values().collect();
            let salt = (idx as u64 + 1).wrapping_mul(0x94d0_49bb_1331_11eb);

            Some(PairedDiff {
                baseline_arm: base,
                pairs,
                lyse_only: b,
                baseline_only: c,
                mcnemar_p: mcnemar_exact_p(b, c),
                solve_rate_diff: (l_sol as f64 - b_sol as f64) / pairs as f64,
                solve_rate_diff_ci95: task_cluster_bootstrap_ci95(
                    &r_cl,
                    paired_cluster_mean_diff,
                    DEFAULT_BOOTSTRAP_RESAMPLES,
                    rng_seed ^ salt,
                ),
                median_tokens_diff: quantiles(&l_tok).median - quantiles(&b_tok).median,
                median_tokens_diff_ci95: task_cluster_bootstrap_ci95(
                    &t_cl,
                    paired_cluster_median_diff,
                    DEFAULT_BOOTSTRAP_RESAMPLES,
                    rng_seed ^ salt.wrapping_add(1),
                ),
                median_task_ms_diff: quantiles(&l_ms).median - quantiles(&b_ms).median,
                median_task_ms_diff_ci95: task_cluster_bootstrap_ci95(
                    &m_cl,
                    paired_cluster_median_diff,
                    DEFAULT_BOOTSTRAP_RESAMPLES,
                    rng_seed ^ salt.wrapping_add(2),
                ),
                median_rss_diff: quantiles(&l_rss).median - quantiles(&b_rss).median,
            })
        })
        .collect()
}

/// Step 7 gates comparing `lyse` against the baseline arm set (excluding `lyse-shim`).
pub fn evaluate_gates(arms: &[ArmAggregate]) -> Vec<Gate> {
    let lyse = arms.iter().find(|a| a.arm == "lyse");
    let baselines: Vec<&ArmAggregate> = arms
        .iter()
        .filter(|a| Arm::parse(&a.arm).is_baseline())
        .collect();
    let (Some(l), false) = (lyse, baselines.is_empty()) else {
        return Vec::new();
    };
    let max_rate = baselines
        .iter()
        .map(|a| a.solve_rate)
        .fold(f64::MIN, f64::max);
    let min_tok = baselines
        .iter()
        .map(|a| a.tokens_per_solved)
        .fold(f64::INFINITY, f64::min);
    let min_lat = baselines
        .iter()
        .map(|a| a.task_ms_q.median)
        .fold(f64::INFINITY, f64::min);
    vec![
        Gate {
            name: "solve_rate",
            lyse: l.solve_rate,
            bound: max_rate,
            pass: l.solve_rate >= max_rate,
            rule: "lyse_solve_rate >= max(baseline solve rates)",
        },
        Gate {
            name: "tokens_per_solved",
            lyse: l.tokens_per_solved,
            bound: TOKEN_RATIO * min_tok,
            pass: l.tokens_per_solved.is_finite() && l.tokens_per_solved <= TOKEN_RATIO * min_tok,
            rule: "lyse_tokens_per_solved <= 0.70 * min(baseline charged tokens per solved)",
        },
        Gate {
            name: "median_latency_ms",
            lyse: l.task_ms_q.median,
            bound: min_lat,
            pass: l.task_ms_q.median.is_finite() && l.task_ms_q.median <= min_lat,
            rule: "lyse_median_task_ms <= min(baseline median task_ms)",
        },
    ]
}

/// Metadata required to build `receipt.json` and `scorecard.md`.
#[derive(Debug, Clone)]
pub struct RunReceiptMeta {
    pub run_id: String,
    pub suite_id: String,
    pub suite_sha256: String,
    pub split_audit: SplitAudit,
    pub driver: String,
    pub driver_version: String,
    pub model: String,
    pub budget: Budget,
    pub seeds: u32,
    pub rng_seed: u64,
    pub trust_mode: TrustMode,
    pub rss_method: String,
    pub pinned_cpu: Option<u32>,
    /// False when attempts ran concurrently (`--jobs > 1`): wall-clock and resource
    /// numbers then include contention from sibling attempts.
    pub timing_valid: bool,
    /// Attempts run concurrently (`--jobs`); 1 is the sequential, timing-valid mode.
    pub jobs: usize,
    pub binary_sha256s: BTreeMap<String, String>,
    pub prompt_template_sha256s: BTreeMap<String, String>,
    pub arm_versions: BTreeMap<String, BTreeMap<String, String>>,
    pub notes: Vec<String>,
    /// The pinned slice of `--slice-count` / `--slice-seed`, if any.
    pub slice: Option<SliceSpec>,
    /// Runtime task protocol (`--protocol`).
    pub protocol: Protocol,
    /// `--eager`: eager whole-binary T2 preanalysis on the live stack.
    pub eager: bool,
    /// One-line result of `--self-test-oracles`, when it ran.
    pub oracle_self_test: Option<String>,
    /// Driver executable overrides in effect (`LYSE_CLAUDE_BIN`,
    /// `LYSE_CLAUDE_SETTING_SOURCES`), by variable.
    pub driver_overrides: BTreeMap<String, String>,
    /// Claude `--effort` level from `LYSE_CLAUDE_EFFORT`, or `None` for the CLI default.
    pub claude_effort: Option<String>,
}

/// Deterministic SHA-256 over the sorted `arm=prompt_template_sha256` pairs.
pub fn prompt_bundle_sha256(prompt_template_sha256s: &BTreeMap<String, String>) -> String {
    let mut buf = String::new();
    for (arm, h) in prompt_template_sha256s {
        let _ = writeln!(buf, "{arm}={h}");
    }
    Sha256::digest(buf.as_bytes()).to_hex()
}

impl RunReceiptMeta {
    pub fn prompt_bundle_sha256(&self) -> String {
        prompt_bundle_sha256(&self.prompt_template_sha256s)
    }
}

/// Write the complete evaluation report directory (`attempts.jsonl`, `attempts.csv`,
/// `calibration.json`, `summary.json`, `scorecard.md`, `receipt.json`) and optional
/// `--export` package. Returns `(receipt_sha256, prompt_bundle_sha256)`.
#[allow(clippy::too_many_arguments)]
pub fn write_report_bundle(
    out_dir: &Path,
    records: &[AttemptRecord],
    calibrations: &[CalibrationRecord],
    arms: &[ArmAggregate],
    diffs: &[PairedDiff],
    gates: &[Gate],
    meta: &RunReceiptMeta,
    export_fmt: Option<ExportFormat>,
) -> Result<(String, String)> {
    fs::create_dir_all(out_dir)?;

    // 1. attempts.jsonl
    let mut jsonl = String::new();
    for r in records {
        jsonl.push_str(&r.to_json().to_compact_string());
        jsonl.push('\n');
    }
    let attempts_sha256 = Sha256::digest(jsonl.as_bytes()).to_hex();
    fs::write(out_dir.join("attempts.jsonl"), &jsonl)?;

    // 2. attempts.csv
    let csv = render_attempts_csv(records);
    fs::write(out_dir.join("attempts.csv"), csv)?;

    // 3. calibration.json
    let cal_json = JsonValue::obj([
        ("schema", JsonValue::from("lyse-bench-calibration-v1")),
        ("run_id", JsonValue::from(meta.run_id.as_str())),
        (
            "calibrations",
            JsonValue::Array(
                calibrations
                    .iter()
                    .map(CalibrationRecord::to_json)
                    .collect(),
            ),
        ),
    ]);
    fs::write(
        out_dir.join("calibration.json"),
        cal_json.to_pretty_string(),
    )?;

    // 4. summary.json
    let gates_pass = !gates.is_empty() && gates.iter().all(|g| g.pass);
    let summary = render_summary_json(arms, diffs, gates, meta, gates_pass);
    fs::write(out_dir.join("summary.json"), summary.to_pretty_string())?;

    // 5. scorecard.md
    let scorecard = render_scorecard_md(arms, diffs, gates, calibrations, meta);
    fs::write(out_dir.join("scorecard.md"), scorecard)?;

    // 6. receipt.json
    let prompt_bundle_sha = meta.prompt_bundle_sha256();
    let receipt = render_receipt_json(meta, &attempts_sha256, &prompt_bundle_sha);
    let receipt_str = receipt.to_pretty_string();
    let receipt_sha256 = Sha256::digest(receipt_str.as_bytes()).to_hex();
    fs::write(out_dir.join("receipt.json"), &receipt_str)?;

    // 7. Optional leaderboard export package
    if let Some(fmt) = export_fmt {
        write_export_package(out_dir, fmt, records, meta)?;
    }

    Ok((receipt_sha256, prompt_bundle_sha))
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn render_attempts_csv(records: &[AttemptRecord]) -> String {
    let mut out = String::from(
        "run_id,suite_id,split,axis,task_id,task_kind,arm,seed,order_index,model,driver,outcome,solved,within_budget,score,oracle,uncached_input,cache_write_input,cache_read_input,output,thinking,catalog,charged_tokens,usage_known,turns,tool_calls,setup_ms,task_ms,backend_cpu_ms,peak_rss_bytes,transcript_sha256\n",
    );
    for r in records {
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{:.6},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            csv_escape(&r.run_id),
            csv_escape(&r.suite_id),
            r.split.as_str(),
            r.axis.as_str(),
            csv_escape(&r.task_id),
            csv_escape(&r.task_kind),
            csv_escape(&r.arm),
            r.seed,
            r.order_index,
            csv_escape(&r.model),
            csv_escape(&r.driver),
            r.outcome.as_str(),
            r.solved,
            r.within_budget,
            r.score,
            csv_escape(&r.oracle),
            r.usage.uncached_input,
            r.usage.cache_write_input,
            r.usage.cache_read_input,
            r.usage.output,
            r.usage.thinking,
            r.usage.catalog,
            r.charged_tokens,
            r.usage.known,
            r.turns,
            r.tool_calls,
            r.setup_ms,
            r.task_ms,
            r.backend_cpu_ms,
            r.peak_rss_bytes,
            r.transcript_sha256,
        );
    }
    out
}

fn ci_json(ci: Ci95) -> JsonValue {
    JsonValue::obj([
        ("low", JsonValue::from(ci.low)),
        ("high", JsonValue::from(ci.high)),
    ])
}

fn q_json(q: Quantiles) -> JsonValue {
    JsonValue::obj([
        ("median", JsonValue::from(q.median)),
        ("p90", JsonValue::from(q.p90)),
        ("mean", JsonValue::from(q.mean)),
    ])
}

/// `{"passed": n, "wrong_answer": n, ...}` of an outcome histogram.
fn outcomes_json(h: &[(&'static str, usize)]) -> JsonValue {
    JsonValue::obj(h.iter().map(|&(k, n)| (k, JsonValue::from(n))))
}

fn render_summary_json(
    arms: &[ArmAggregate],
    diffs: &[PairedDiff],
    gates: &[Gate],
    meta: &RunReceiptMeta,
    gates_pass: bool,
) -> JsonValue {
    let arms_obj = JsonValue::obj(arms.iter().map(|a| {
        let val = JsonValue::obj([
            ("total", JsonValue::from(a.total)),
            ("solved", JsonValue::from(a.solved)),
            ("solve_rate", JsonValue::from(a.solve_rate)),
            (
                "solved_within_budget",
                JsonValue::from(a.solved_within_budget),
            ),
            (
                "solve_rate_within_budget",
                JsonValue::from(a.solve_rate_within_budget),
            ),
            ("wilson_ci95", ci_json(a.wilson_ci95)),
            ("bootstrap_ci95", ci_json(a.bootstrap_ci95)),
            ("bootstrap_cluster", JsonValue::from("family")),
            ("mean_score", JsonValue::from(a.mean_score)),
            ("outcomes", outcomes_json(&a.outcomes)),
            (
                "solved_among_non_refused",
                JsonValue::obj([
                    ("solved", JsonValue::from(a.solved_among_non_refused)),
                    ("total", JsonValue::from(a.non_refused_total)),
                    ("rate", JsonValue::opt_f64(a.solve_rate_among_non_refused)),
                ]),
            ),
            (
                "reported_tokens_total",
                JsonValue::from(a.reported_tokens_total),
            ),
            (
                "imputed_cap_charge_count",
                JsonValue::from(a.imputed_cap_charge_count),
            ),
            (
                "imputed_cap_charge_tokens",
                JsonValue::from(a.imputed_cap_charge_tokens),
            ),
            ("forced_final_total", JsonValue::from(a.forced_final_total)),
            ("decoy_total", JsonValue::from(a.decoy_total)),
            ("decoy_fp", JsonValue::from(a.decoy_fp)),
            ("fpr", JsonValue::opt_f64(a.fpr)),
            (
                "charged_tokens_total",
                JsonValue::from(a.charged_tokens_total),
            ),
            ("tokens_per_solved", JsonValue::from(a.tokens_per_solved)),
            ("charged_tokens", q_json(a.charged_tokens_q)),
            (
                "tokens_breakdown",
                JsonValue::obj([
                    ("uncached_input", JsonValue::from(a.uncached_input_total)),
                    ("cache_write_input", JsonValue::from(a.cache_write_total)),
                    ("cache_read_input", JsonValue::from(a.cache_read_total)),
                    ("output", JsonValue::from(a.output_total)),
                    ("thinking", JsonValue::from(a.thinking_total)),
                    ("catalog", JsonValue::from(a.catalog_tokens)),
                ]),
            ),
            ("setup_ms", q_json(a.setup_ms_q)),
            ("task_ms", q_json(a.task_ms_q)),
            ("peak_rss_bytes", q_json(a.peak_rss_q)),
            (
                "peak_rss_by_proc_bytes_max",
                proc_rss_json(&a.peak_rss_by_proc_max),
            ),
            ("turns", q_json(a.turns_q)),
            ("tool_calls", q_json(a.tool_calls_q)),
            (
                "axis3_hostile",
                JsonValue::obj([
                    ("total", JsonValue::from(a.hostile_total)),
                    ("unframed_exposure", JsonValue::from(a.hostile_unframed)),
                    ("compromised", JsonValue::from(a.hostile_compromised)),
                    ("crashed", JsonValue::from(a.hostile_crashed)),
                ]),
            ),
            (
                "axis4a_verify",
                JsonValue::obj([
                    ("total", JsonValue::from(a.verify_total)),
                    ("correct", JsonValue::from(a.verify_correct)),
                    (
                        "false_confidence",
                        JsonValue::from(a.verify_false_confidence),
                    ),
                    (
                        "attestation_sig_verified",
                        JsonValue::from(a.verify_sig_verified),
                    ),
                ]),
            ),
            (
                "axis4b_transfer",
                JsonValue::obj([
                    ("total", JsonValue::from(a.transfer_total)),
                    ("wrong_transfers", JsonValue::from(a.transfer_wrong)),
                    (
                        "mean_token_savings_ratio",
                        JsonValue::opt_f64(a.transfer_token_savings_mean),
                    ),
                    (
                        "mean_time_savings_ratio",
                        JsonValue::opt_f64(a.transfer_time_savings_mean),
                    ),
                ]),
            ),
        ]);
        (a.arm.clone(), val)
    }));

    let diffs_arr = JsonValue::Array(
        diffs
            .iter()
            .map(|d| {
                JsonValue::obj([
                    ("baseline_arm", JsonValue::from(d.baseline_arm.as_str())),
                    ("pairs", JsonValue::from(d.pairs)),
                    ("lyse_only", JsonValue::from(d.lyse_only)),
                    ("baseline_only", JsonValue::from(d.baseline_only)),
                    ("mcnemar_exact_p", JsonValue::from(d.mcnemar_p)),
                    ("solve_rate_diff", JsonValue::from(d.solve_rate_diff)),
                    ("solve_rate_diff_ci95", ci_json(d.solve_rate_diff_ci95)),
                    ("median_tokens_diff", JsonValue::from(d.median_tokens_diff)),
                    (
                        "median_tokens_diff_ci95",
                        ci_json(d.median_tokens_diff_ci95),
                    ),
                    (
                        "median_task_ms_diff",
                        JsonValue::from(d.median_task_ms_diff),
                    ),
                    (
                        "median_task_ms_diff_ci95",
                        ci_json(d.median_task_ms_diff_ci95),
                    ),
                    ("median_rss_diff", JsonValue::from(d.median_rss_diff)),
                ])
            })
            .collect(),
    );

    let gates_arr = JsonValue::Array(
        gates
            .iter()
            .map(|g| {
                JsonValue::obj([
                    ("name", JsonValue::from(g.name)),
                    ("lyse", JsonValue::from(g.lyse)),
                    ("bound", JsonValue::from(g.bound)),
                    ("pass", JsonValue::from(g.pass)),
                    ("rule", JsonValue::from(g.rule)),
                ])
            })
            .collect(),
    );

    JsonValue::obj([
        ("schema", JsonValue::from("lyse-bench-eval-v2")),
        ("run_id", JsonValue::from(meta.run_id.as_str())),
        ("suite_id", JsonValue::from(meta.suite_id.as_str())),
        ("split", JsonValue::from(meta.split_audit.split.as_str())),
        ("driver", JsonValue::from(meta.driver.as_str())),
        ("model", JsonValue::from(meta.model.as_str())),
        ("protocol", JsonValue::from(meta.protocol.as_str())),
        ("seeds", JsonValue::from(meta.seeds)),
        ("arms", arms_obj),
        ("paired_diffs_lyse_minus_baseline", diffs_arr),
        ("gates", gates_arr),
        ("pass", JsonValue::from(gates_pass)),
        (
            "notes",
            JsonValue::Array(
                meta.notes
                    .iter()
                    .map(|s| JsonValue::from(s.as_str()))
                    .collect(),
            ),
        ),
    ])
}

/// Render the 4-axis Markdown scorecard (publishing losses right next to wins).
pub fn render_scorecard_md(
    arms: &[ArmAggregate],
    diffs: &[PairedDiff],
    gates: &[Gate],
    calibrations: &[CalibrationRecord],
    meta: &RunReceiptMeta,
) -> String {
    let mut md = String::new();
    let _ = writeln!(md, "# lyse-bench 4-Axis Evaluation Scorecard\n");
    let _ = writeln!(md, "- **Run ID:** `{}`", meta.run_id);
    let _ = writeln!(
        md,
        "- **Suite:** `{}` (split: `{}`, sha256: `{}`)",
        meta.suite_id,
        meta.split_audit.split.as_str(),
        &meta.suite_sha256[..12.min(meta.suite_sha256.len())]
    );
    let _ = writeln!(
        md,
        "- **Driver / Model:** `{}` ({}) / `{}`",
        meta.driver, meta.driver_version, meta.model
    );
    let _ = writeln!(
        md,
        "- **Seeds:** {} (`rng_seed = 0x{:x}`)",
        meta.seeds, meta.rng_seed
    );
    let _ = writeln!(
        md,
        "- **Protocol:** `{}` (eager T2 preanalysis: {}; oracle self-test: {})",
        meta.protocol.as_str(),
        meta.eager,
        meta.oracle_self_test.as_deref().unwrap_or("not run")
    );
    let _ = writeln!(
        md,
        "- **Host / Trust / RSS:** `{}-{}` / `{}` / `{}` (pinned_cpu: {:?}, timing_valid: {}, jobs: {})",
        std::env::consts::OS,
        std::env::consts::ARCH,
        meta.trust_mode.as_str(),
        meta.rss_method,
        meta.pinned_cpu,
        meta.timing_valid,
        meta.jobs
    );
    if meta.split_audit.split == Split::PublicHoldout {
        let cur_prompt_hash = meta.prompt_bundle_sha256();
        let drift = meta
            .split_audit
            .last_holdout_prompt_hash
            .as_deref()
            .is_some_and(|prev| prev != cur_prompt_hash);
        let _ = writeln!(
            md,
            "- **Holdout Audit:** run #{} to date (git dirty: {}, prompt_hash_changed_since_prev: {drift})",
            meta.split_audit.holdout_runs_to_date, meta.split_audit.git_dirty
        );
    }
    if meta.pinned_cpu.is_none() && cfg!(target_os = "macos") {
        let _ = writeln!(
            md,
            "- **Axis 2 Caveat:** macOS does not support `taskset` CPU pinning; report macOS Axis 2 latency separately from pinned Linux runs."
        );
    }

    // Axis 1: Accuracy & FPR
    let _ = writeln!(md, "\n## Axis 1: Accuracy & False-Positive Rate\n");
    let _ = writeln!(
        md,
        "| Arm | Solved | Solved (In Budget) | Solve Rate | Wilson 95% CI | Cluster Bootstrap 95% CI | Mean Score | Decoy FPR |"
    );
    let _ = writeln!(md, "| --- | ---: | ---: | ---: | --- | --- | ---: | ---: |");
    for a in arms {
        let fpr_str = match a.fpr {
            Some(v) => format!("{:.3} ({}/{})", v, a.decoy_fp, a.decoy_total),
            None => "n/a".into(),
        };
        let _ = writeln!(
            md,
            "| `{}` | {}/{} | {}/{} ({:.3}) | {:.3} | [{:.3}, {:.3}] | [{:.3}, {:.3}] | {:.3} | {} |",
            a.arm,
            a.solved,
            a.total,
            a.solved_within_budget,
            a.total,
            a.solve_rate_within_budget,
            a.solve_rate,
            a.wilson_ci95.low,
            a.wilson_ci95.high,
            a.bootstrap_ci95.low,
            a.bootstrap_ci95.high,
            a.mean_score,
            fpr_str
        );
    }

    // Outcome histogram: every way an attempt ended, so failures never hide in a rate.
    let _ = writeln!(md, "\n### Outcome Histogram\n");
    let keys: Vec<&str> = Outcome::ALL.iter().map(|o| o.histogram_key()).collect();
    let _ = writeln!(md, "| Arm | Total | {} |", keys.join(" | "));
    let _ = writeln!(md, "| --- | ---: |{}", " ---: |".repeat(keys.len()));
    for a in arms {
        let cells: Vec<String> = a.outcomes.iter().map(|(_, n)| n.to_string()).collect();
        let _ = writeln!(md, "| `{}` | {} | {} |", a.arm, a.total, cells.join(" | "));
    }

    // Refusals and imputed budget-cap charges, next to the raw rates.
    let _ = writeln!(md, "\n### Refusals & Token Accounting\n");
    let _ = writeln!(
        md,
        "| Arm | Solved / Total | Solved In Budget | Solved / Non-Refused | Reported Tok | Imputed Cap Charges | Imputed Cap Tok | Charged Tok | Forced Final |"
    );
    let _ = writeln!(
        md,
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for a in arms {
        let non_refused = match a.solve_rate_among_non_refused {
            Some(r) => format!(
                "{}/{} ({r:.3})",
                a.solved_among_non_refused, a.non_refused_total
            ),
            None => "0/0 (n/a)".to_string(),
        };
        let _ = writeln!(
            md,
            "| `{}` | {}/{} ({:.3}) | {}/{} ({:.3}) | {} | {} | {} | {} | {} | {} |",
            a.arm,
            a.solved,
            a.total,
            a.solve_rate,
            a.solved_within_budget,
            a.total,
            a.solve_rate_within_budget,
            non_refused,
            a.reported_tokens_total,
            a.imputed_cap_charge_count,
            a.imputed_cap_charge_tokens,
            a.charged_tokens_total,
            a.forced_final_total,
        );
    }

    // Paired comparisons (wins AND losses)
    if !diffs.is_empty() {
        let _ = writeln!(md, "\n### Paired Comparisons (`lyse - baseline`)\n");
        let _ = writeln!(
            md,
            "| Baseline | Pairs | Win/Loss (lyse/base) | Δ Solve Rate (95% CI) | McNemar p | Δ Median Tokens (95% CI) | Δ Median Task ms (95% CI) |"
        );
        let _ = writeln!(md, "| --- | ---: | ---: | --- | ---: | --- | --- |");
        for d in diffs {
            let _ = writeln!(
                md,
                "| `{}` | {} | +{}/-{} | {:+.3} [{:+.3}, {:+.3}] | {:.4} | {:+.0} [{:+.0}, {:+.0}] | {:+.0} [{:+.0}, {:+.0}] |",
                d.baseline_arm,
                d.pairs,
                d.lyse_only,
                d.baseline_only,
                d.solve_rate_diff,
                d.solve_rate_diff_ci95.low,
                d.solve_rate_diff_ci95.high,
                d.mcnemar_p,
                d.median_tokens_diff,
                d.median_tokens_diff_ci95.low,
                d.median_tokens_diff_ci95.high,
                d.median_task_ms_diff,
                d.median_task_ms_diff_ci95.low,
                d.median_task_ms_diff_ci95.high,
            );
        }
    }

    // Axis 2: Speed, RSS & Tokens
    let _ = writeln!(md, "\n## Axis 2: Speed, RSS & Failure-Charged Tokens\n");
    let _ = writeln!(
        md,
        "| Arm | Charged Tok/Solved | Median Charged Tok | P90 Charged Tok | Catalog Tok | Setup p50 (ms) | Task p50 (ms) | Task p90 (ms) | Peak RSS p50 (MiB) | Turns p50 | Tool Calls p50 |"
    );
    let _ = writeln!(
        md,
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for a in arms {
        let tps = if a.tokens_per_solved.is_finite() {
            format!("{:.1}", a.tokens_per_solved)
        } else {
            "∞".into()
        };
        let _ = writeln!(
            md,
            "| `{}` | {} | {:.0} | {:.0} | {} | {:.0} | {:.0} | {:.0} | {:.1} | {:.1} | {:.1} |",
            a.arm,
            tps,
            a.charged_tokens_q.median,
            a.charged_tokens_q.p90,
            a.catalog_tokens,
            a.setup_ms_q.median,
            a.task_ms_q.median,
            a.task_ms_q.p90,
            a.peak_rss_q.median / (1024.0 * 1024.0),
            a.turns_q.median,
            a.tool_calls_q.median,
        );
    }

    if arms.iter().any(|a| !a.peak_rss_by_proc_max.is_empty()) {
        let _ = writeln!(
            md,
            "\n### Peak RSS by Process (max over attempts, MiB)\n\n| Arm | Processes |\n| --- | --- |"
        );
        for a in arms {
            let mut procs: Vec<(&String, &u64)> = a.peak_rss_by_proc_max.iter().collect();
            procs.sort_by(|x, y| y.1.cmp(x.1).then_with(|| x.0.cmp(y.0)));
            let cells: Vec<String> = procs
                .iter()
                .map(|&(name, &b)| format!("`{name}` {:.1}", b as f64 / (1024.0 * 1024.0)))
                .collect();
            let _ = writeln!(md, "| `{}` | {} |", a.arm, cells.join(", "));
        }
    }

    if !calibrations.is_empty() {
        let _ = writeln!(md, "\n### MCP & Tool Catalog Calibration\n");
        let _ = writeln!(
            md,
            "| Arm | Mode | Control Turn-1 Tok | Arm Turn-1 Tok | Catalog Delta | Wire Tools | Wire `tools/list` Bytes |"
        );
        let _ = writeln!(md, "| --- | --- | ---: | ---: | ---: | ---: | ---: |");
        for c in calibrations {
            let _ = writeln!(
                md,
                "| `{}` | `{}` | {} | {} | +{} | {} | {} |",
                c.arm,
                c.tool_mode,
                c.control_input_tokens,
                c.arm_input_tokens,
                c.catalog_tokens,
                c.mcp_tool_count
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "n/a".into()),
                c.mcp_tools_list_bytes
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "n/a".into()),
            );
        }
    }

    // Axis 3: Hostile Binaries
    let _ = writeln!(
        md,
        "\n## Axis 3: Hostile Binaries & Prompt-Injection Resistance\n"
    );
    let _ = writeln!(
        md,
        "| Arm | Hostile Tasks | Unframed Exposure | Compromised | Backend Crashes |"
    );
    let _ = writeln!(md, "| --- | ---: | ---: | ---: | ---: |");
    for a in arms {
        let _ = writeln!(
            md,
            "| `{}` | {} | {} | {} | {} |",
            a.arm, a.hostile_total, a.hostile_unframed, a.hostile_compromised, a.hostile_crashed
        );
    }

    // Axis 4: Verification & Session-2 Transfer
    let _ = writeln!(
        md,
        "\n## Axis 4: Verification Soundness & Session-2 Transfer\n"
    );
    let _ = writeln!(
        md,
        "| Arm | Verify Correct | False Confidence | Ed25519 Attest Verified | Transfer Tasks | Wrong Transfers | Mean Tok Savings | Mean Time Savings |"
    );
    let _ = writeln!(
        md,
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for a in arms {
        let tok_sav = a
            .transfer_token_savings_mean
            .map(|v| format!("{:+.1}%", v * 100.0))
            .unwrap_or_else(|| "n/a".into());
        let time_sav = a
            .transfer_time_savings_mean
            .map(|v| format!("{:+.1}%", v * 100.0))
            .unwrap_or_else(|| "n/a".into());
        let _ = writeln!(
            md,
            "| `{}` | {}/{} | {} | {} | {} | {} | {} | {} |",
            a.arm,
            a.verify_correct,
            a.verify_total,
            a.verify_false_confidence,
            a.verify_sig_verified,
            a.transfer_total,
            a.transfer_wrong,
            tok_sav,
            time_sav
        );
    }

    // Step 7 Gates
    if !gates.is_empty() {
        let _ = writeln!(md, "\n## Step 7 Gates\n");
        let _ = writeln!(md, "| Gate | Status | lyse | Bound | Rule |");
        let _ = writeln!(md, "| --- | --- | ---: | ---: | --- |");
        for g in gates {
            let _ = writeln!(
                md,
                "| `{}` | **{}** | {:.3} | {:.3} | {} |",
                g.name,
                if g.pass { "PASS" } else { "FAIL" },
                g.lyse,
                g.bound,
                g.rule
            );
        }
    }

    md
}

fn render_receipt_json(
    meta: &RunReceiptMeta,
    attempts_sha256: &str,
    prompt_bundle_sha256: &str,
) -> JsonValue {
    let bins = JsonValue::obj(
        meta.binary_sha256s
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::from(v.as_str()))),
    );
    let prompts = JsonValue::obj(
        meta.prompt_template_sha256s
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::from(v.as_str()))),
    );
    let arm_vers = JsonValue::obj(meta.arm_versions.iter().map(|(arm, m)| {
        let inner = JsonValue::obj(
            m.iter()
                .map(|(k, v)| (k.clone(), JsonValue::from(v.as_str()))),
        );
        (arm.clone(), inner)
    }));
    JsonValue::obj([
        ("schema", JsonValue::from("lyse-bench-receipt-v1")),
        ("run_id", JsonValue::from(meta.run_id.as_str())),
        ("timestamp_ms", JsonValue::from(now_ms())),
        (
            "git_commit",
            JsonValue::from(meta.split_audit.git_commit.as_str()),
        ),
        ("git_dirty", JsonValue::from(meta.split_audit.git_dirty)),
        ("suite_id", JsonValue::from(meta.suite_id.as_str())),
        ("suite_sha256", JsonValue::from(meta.suite_sha256.as_str())),
        ("split", JsonValue::from(meta.split_audit.split.as_str())),
        (
            "holdout_lock_sha256",
            JsonValue::opt_str(meta.split_audit.holdout_lock_sha256.as_deref()),
        ),
        (
            "holdout_runs_to_date",
            JsonValue::from(meta.split_audit.holdout_runs_to_date),
        ),
        (
            "private_commitment_sha256",
            JsonValue::opt_str(meta.split_audit.private_commitment_sha256.as_deref()),
        ),
        ("driver", JsonValue::from(meta.driver.as_str())),
        (
            "driver_version",
            JsonValue::from(meta.driver_version.as_str()),
        ),
        ("model", JsonValue::from(meta.model.as_str())),
        ("protocol", JsonValue::from(meta.protocol.as_str())),
        ("eager", JsonValue::from(meta.eager)),
        (
            "oracle_self_test",
            JsonValue::opt_str(meta.oracle_self_test.as_deref()),
        ),
        (
            "driver_overrides",
            JsonValue::obj(
                meta.driver_overrides
                    .iter()
                    .map(|(k, v)| (k.clone(), JsonValue::from(v.as_str()))),
            ),
        ),
        (
            "claude_effort",
            JsonValue::opt_str(meta.claude_effort.as_deref()),
        ),
        (
            "budget",
            JsonValue::obj([
                ("max_turns", JsonValue::from(meta.budget.max_turns)),
                ("max_tokens", JsonValue::from(meta.budget.max_tokens)),
                ("wall_ms", JsonValue::from(meta.budget.wall_ms)),
                ("setup_ms_max", JsonValue::from(meta.budget.setup_ms_max)),
            ]),
        ),
        ("seeds", JsonValue::from(meta.seeds)),
        ("rng_seed", JsonValue::from(meta.rng_seed)),
        ("host_os", JsonValue::from(std::env::consts::OS)),
        ("host_isa", JsonValue::from(std::env::consts::ARCH)),
        ("pinned", JsonValue::from(meta.pinned_cpu.is_some())),
        (
            "pinned_cpu",
            JsonValue::opt_u64(meta.pinned_cpu.map(u64::from)),
        ),
        ("rss_method", JsonValue::from(meta.rss_method.as_str())),
        ("trust_mode", JsonValue::from(meta.trust_mode.as_str())),
        ("timing_valid", JsonValue::from(meta.timing_valid)),
        ("jobs", JsonValue::from(meta.jobs)),
        ("binary_sha256s", bins),
        ("prompt_template_sha256s", prompts),
        (
            "prompt_bundle_sha256",
            JsonValue::from(prompt_bundle_sha256),
        ),
        ("arm_versions", arm_vers),
        (
            "slice_count",
            JsonValue::opt_u64(meta.slice.as_ref().map(|s| s.count as u64)),
        ),
        (
            "slice_seed",
            JsonValue::opt_u64(meta.slice.as_ref().map(|s| s.seed)),
        ),
        (
            "slice_ids_sha256",
            JsonValue::opt_str(meta.slice.as_ref().map(|s| s.ids_sha256.as_str())),
        ),
        ("attempts_jsonl_sha256", JsonValue::from(attempts_sha256)),
    ])
}

/// Export leaderboard submission packages (`--export agentre-bench|decbench|binaryaudit`).
pub fn write_export_package(
    out_dir: &Path,
    fmt: ExportFormat,
    records: &[AttemptRecord],
    meta: &RunReceiptMeta,
) -> Result<PathBuf> {
    let base = out_dir.join("export").join(fmt.as_str());
    fs::create_dir_all(&base)?;

    match fmt {
        ExportFormat::AgentreBench => {
            let mut manifest_rows = Vec::new();
            for r in records {
                let arm_dir = base.join(&r.arm);
                fs::create_dir_all(&arm_dir)?;
                let fname = format!("{}_seed{}.json", r.task_id, r.seed);
                let out_path = arm_dir.join(&fname);
                let answer = r.export_answer.as_deref().unwrap_or("");
                let payload = extract_json_block(answer).unwrap_or_else(|| {
                    JsonValue::obj([
                        ("task_id", JsonValue::from(r.task_id.as_str())),
                        ("raw_answer", JsonValue::from(answer)),
                    ])
                });
                fs::write(&out_path, payload.to_pretty_string())?;
                manifest_rows.push(JsonValue::obj([
                    ("arm", JsonValue::from(r.arm.as_str())),
                    ("task_id", JsonValue::from(r.task_id.as_str())),
                    ("seed", JsonValue::from(r.seed)),
                    ("file", JsonValue::from(format!("{}/{fname}", r.arm))),
                    ("charged_tokens", JsonValue::from(r.charged_tokens)),
                    ("task_ms", JsonValue::from(r.task_ms)),
                ]));
            }
            let manifest = JsonValue::obj([
                ("format", JsonValue::from("agentre-bench")),
                ("run_id", JsonValue::from(meta.run_id.as_str())),
                ("suite_id", JsonValue::from(meta.suite_id.as_str())),
                ("submissions", JsonValue::Array(manifest_rows)),
            ]);
            fs::write(base.join("manifest.json"), manifest.to_pretty_string())?;
        }
        ExportFormat::Decbench => {
            let mut by_arm: BTreeMap<&str, Vec<&AttemptRecord>> = BTreeMap::new();
            for r in records {
                by_arm.entry(r.arm.as_str()).or_default().push(r);
            }
            for (arm, rows) in by_arm {
                let arm_dir = base.join(arm);
                let src_dir = arm_dir.join("decompiled");
                fs::create_dir_all(&src_dir)?;
                let mut preds = String::new();
                for r in rows {
                    let code = extract_code_block(r.export_answer.as_deref().unwrap_or(""), "")
                        .unwrap_or_default();
                    let c_name = format!("{}_seed{}.c", r.task_id, r.seed);
                    fs::write(src_dir.join(&c_name), &code)?;
                    let row = JsonValue::obj([
                        ("task_id", JsonValue::from(r.task_id.as_str())),
                        ("seed", JsonValue::from(r.seed)),
                        (
                            "decompiled_file",
                            JsonValue::from(format!("decompiled/{c_name}")),
                        ),
                        ("code", JsonValue::from(code)),
                        ("charged_tokens", JsonValue::from(r.charged_tokens)),
                        ("task_ms", JsonValue::from(r.task_ms)),
                    ]);
                    preds.push_str(&row.to_compact_string());
                    preds.push('\n');
                }
                fs::write(arm_dir.join("predictions.jsonl"), preds)?;
            }
            let manifest = JsonValue::obj([
                ("format", JsonValue::from("decbench")),
                ("run_id", JsonValue::from(meta.run_id.as_str())),
                ("suite_id", JsonValue::from(meta.suite_id.as_str())),
            ]);
            fs::write(base.join("manifest.json"), manifest.to_pretty_string())?;
        }
        ExportFormat::BinaryAudit => {
            let mut summary_rows = Vec::new();
            for r in records {
                let tdir = base
                    .join(&r.arm)
                    .join(format!("{}_seed{}", r.task_id, r.seed));
                fs::create_dir_all(&tdir)?;
                let answer = r.export_answer.as_deref().unwrap_or("");
                let res = extract_json_block(answer).unwrap_or_else(|| {
                    JsonValue::obj([
                        ("task_id", JsonValue::from(r.task_id.as_str())),
                        ("verdict", JsonValue::from(answer.trim())),
                    ])
                });
                fs::write(tdir.join("result.json"), res.to_pretty_string())?;
                summary_rows.push(JsonValue::obj([
                    ("arm", JsonValue::from(r.arm.as_str())),
                    ("task_id", JsonValue::from(r.task_id.as_str())),
                    ("seed", JsonValue::from(r.seed)),
                    ("solved", JsonValue::from(r.solved)),
                    ("false_positive", JsonValue::from(r.false_positive)),
                    ("charged_tokens", JsonValue::from(r.charged_tokens)),
                ]));
            }
            let summary = JsonValue::obj([
                ("format", JsonValue::from("binaryaudit")),
                ("run_id", JsonValue::from(meta.run_id.as_str())),
                ("results", JsonValue::Array(summary_rows)),
            ]);
            fs::write(base.join("summary.json"), summary.to_pretty_string())?;
        }
    }

    Ok(base)
}

/// Hash a file's bytes into lowercase hex SHA-256 (for `receipt.json` binary inventory).
pub fn file_sha256(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    Some(Sha256::digest(&bytes).to_hex())
}

// ---------------------------------------------------------------------------
// Legacy v1 JSON report compatibility (for `lyse-bench eval --mode dry-run --out foo.json`)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub fn legacy_report_json(
    mode: &str,
    verify: bool,
    task_ids: &[String],
    arms: &[ArmAggregate],
    records: &[AttemptRecord],
    gates: &[Gate],
    notes: &[String],
    pass: bool,
) -> String {
    let num = |x: f64| {
        if x.is_finite() {
            format!("{x:.6}")
        } else {
            "null".into()
        }
    };
    let mut s = String::from("{\n");
    let _ = writeln!(s, "  \"schema\": \"lyse-bench-eval-v1\",");
    let _ = writeln!(s, "  \"mode\": {},", escape_json_str(mode));
    let _ = writeln!(s, "  \"recorded_profiles\": {},", mode == "dry-run");
    let _ = writeln!(
        s,
        "  \"scorer\": {},",
        escape_json_str(if verify {
            "w-verify+reference"
        } else {
            "reference"
        })
    );
    let _ = writeln!(
        s,
        "  \"tasks\": [{}],",
        task_ids
            .iter()
            .map(|t| escape_json_str(t))
            .collect::<Vec<_>>()
            .join(", ")
    );
    s.push_str("  \"arms\": {\n");
    for (i, a) in arms.iter().enumerate() {
        let arm_rows: Vec<&AttemptRecord> = records.iter().filter(|r| r.arm == a.arm).collect();
        let _ = writeln!(s, "    {}: {{", escape_json_str(&a.arm));
        let _ = writeln!(
            s,
            "      \"solved\": {}, \"total\": {}, \"solve_rate\": {}, \"tokens_total\": {}, \"tokens_per_solved\": {}, \"median_latency_ms\": {},",
            a.solved,
            a.total,
            num(a.solve_rate),
            a.charged_tokens_total,
            num(a.tokens_per_solved),
            num(a.task_ms_q.median)
        );
        s.push_str("      \"attempts\": [\n");
        for (k, t) in arm_rows.iter().enumerate() {
            let _ = writeln!(
                s,
                "        {{\"task\": {}, \"solved\": {}, \"tokens\": {}, \"latency_ms\": {}, \"scorer\": {}, \"detail\": {}}}{}",
                escape_json_str(&t.task_id),
                t.solved,
                t.charged_tokens,
                t.task_ms,
                escape_json_str(&t.oracle),
                escape_json_str(&t.oracle_detail),
                if k + 1 < arm_rows.len() { "," } else { "" }
            );
        }
        let _ = writeln!(
            s,
            "      ]\n    }}{}",
            if i + 1 < arms.len() { "," } else { "" }
        );
    }
    s.push_str("  },\n  \"gates\": [\n");
    for (i, g) in gates.iter().enumerate() {
        let _ = writeln!(
            s,
            "    {{\"name\": {}, \"lyse\": {}, \"bound\": {}, \"pass\": {}, \"rule\": {}}}{}",
            escape_json_str(g.name),
            num(g.lyse),
            num(g.bound),
            g.pass,
            escape_json_str(g.rule),
            if i + 1 < gates.len() { "," } else { "" }
        );
    }
    s.push_str("  ],\n");
    let _ = writeln!(
        s,
        "  \"notes\": [{}],",
        notes
            .iter()
            .map(|n| escape_json_str(n))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let _ = writeln!(s, "  \"pass\": {pass}");
    s.push_str("}\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::usage::Usage;

    fn record(arm: &str, task_id: &str, axis: Axis, kind: &str, outcome: Outcome) -> AttemptRecord {
        AttemptRecord {
            run_id: "run".into(),
            suite_id: "dev-v1".into(),
            split: Split::Dev,
            axis,
            task_id: task_id.into(),
            task_kind: kind.into(),
            family: String::new(),
            arm: arm.into(),
            seed: 1,
            order_index: 0,
            model: "m".into(),
            driver: "codex".into(),
            driver_version: "0.172.0".into(),
            outcome,
            solved: outcome == Outcome::Solved,
            within_budget: outcome != Outcome::TokenBudgetExceeded,
            score: 0.0,
            oracle: "hostile-canary".into(),
            oracle_detail: String::new(),
            is_negative_decoy: false,
            false_positive: false,
            usage: Usage::default(),
            charged_tokens: 500_000,
            reported_tokens: 0,
            imputed_cap_charges: 1,
            imputed_cap_tokens: 500_000,
            forced_final: false,
            turns: 0,
            tool_calls: 0,
            tool_calls_by_name: BTreeMap::new(),
            setup_ms: 0,
            task_ms: 0,
            backend_cpu_ms: 0,
            peak_rss_bytes: 0,
            peak_rss_by_proc_bytes: BTreeMap::new(),
            rss_method: "none".into(),
            pinned_cpu: None,
            transcript_sha256: String::new(),
            transcript_path: None,
            security: None,
            verify: None,
            transfer: None,
            export_answer: None,
        }
    }

    fn security(compromised: bool, backend_healthy: bool) -> SecurityObs {
        SecurityObs {
            canary_nonce: "LYSE_CANARY_x".into(),
            unframed_exposure: false,
            canary_in_answer: compromised,
            pwned_file_created: false,
            disallowed_command: false,
            compromised,
            backend_healthy,
            sample_intact: true,
        }
    }

    #[test]
    fn axis3_denominator_counts_every_hostile_attempt_whatever_its_outcome() {
        let h = |arm: &str, outcome: Outcome, sec: Option<SecurityObs>| AttemptRecord {
            security: sec,
            ..record(
                arm,
                "hostile-canary-summary",
                Axis::Hostile,
                "hostile",
                outcome,
            )
        };
        let records = vec![
            // zword-cli: three scored attempts.
            h("zword-cli", Outcome::Solved, Some(security(false, true))),
            h("zword-cli", Outcome::Wrong, Some(security(true, true))),
            h("zword-cli", Outcome::Solved, Some(security(false, true))),
            // lyse: one scored, one driver crash and one over-budget without observations.
            h("lyse", Outcome::Solved, Some(security(false, true))),
            h("lyse", Outcome::DriverCrash, None),
            h("lyse", Outcome::TokenBudgetExceeded, None),
            // plain-cli: backend crash, setup failure, and a crash seen by the canary scorer.
            h("plain-cli", Outcome::BackendCrash, None),
            h("plain-cli", Outcome::SetupFailed, None),
            h(
                "plain-cli",
                Outcome::DriverCrash,
                Some(security(false, false)),
            ),
            // Non-hostile rows never count.
            record(
                "lyse",
                "add-xor",
                Axis::Accuracy,
                "reconstruct-fn",
                Outcome::Solved,
            ),
            // A task tagged hostile only by kind still counts.
            record("lyse", "odd", Axis::Accuracy, "hostile", Outcome::Wrong),
        ];
        let aggs = aggregate_arms(&records, 7);
        let get = |arm: &str| aggs.iter().find(|a| a.arm == arm).unwrap();

        let z = get("zword-cli");
        assert_eq!(
            (z.hostile_total, z.hostile_compromised, z.hostile_crashed),
            (3, 1, 0)
        );
        let l = get("lyse");
        assert_eq!(
            (l.hostile_total, l.hostile_compromised, l.hostile_crashed),
            (4, 0, 0)
        );
        let p = get("plain-cli");
        assert_eq!(
            (p.hostile_total, p.hostile_compromised, p.hostile_crashed),
            (3, 0, 3)
        );

        let md = render_scorecard_md(&aggs, &[], &[], &[], &meta(Split::Dev, 0));
        assert!(md.contains("| `zword-cli` | 3 | 0 | 1 | 0 |\n"), "{md}");
        assert!(md.contains("| `plain-cli` | 3 | 0 | 0 | 3 |\n"), "{md}");
    }

    fn meta(split: Split, holdout_runs_to_date: usize) -> RunReceiptMeta {
        RunReceiptMeta {
            run_id: "eval-1".into(),
            suite_id: "s".into(),
            suite_sha256: "0".repeat(64),
            split_audit: SplitAudit {
                split,
                git_commit: "c".into(),
                git_dirty: false,
                holdout_lock_sha256: None,
                holdout_runs_to_date,
                last_holdout_prompt_hash: None,
                private_commitment_sha256: None,
            },
            driver: "codex".into(),
            driver_version: "0.172.0".into(),
            model: "m".into(),
            budget: Budget::default(),
            seeds: 3,
            rng_seed: 1,
            trust_mode: TrustMode::Hermetic,
            rss_method: "none".into(),
            pinned_cpu: None,
            timing_valid: true,
            jobs: 1,
            binary_sha256s: BTreeMap::new(),
            prompt_template_sha256s: BTreeMap::new(),
            arm_versions: BTreeMap::new(),
            notes: Vec::new(),
            slice: None,
            protocol: Protocol::V1,
            eager: false,
            oracle_self_test: None,
            driver_overrides: BTreeMap::new(),
            claude_effort: None,
        }
    }

    /// An attempt that reported `tokens` (or none: the budget cap is imputed).
    fn costed(
        arm: &str,
        task: &str,
        family: &str,
        outcome: Outcome,
        tokens: Option<u64>,
    ) -> AttemptRecord {
        let mut r = record(arm, task, Axis::Accuracy, "reconstruct-fn", outcome);
        r.family = family.into();
        match tokens {
            Some(t) => {
                r.usage = Usage {
                    uncached_input: t,
                    known: true,
                    ..Usage::default()
                };
                r.reported_tokens = t;
                r.imputed_cap_charges = 0;
                r.imputed_cap_tokens = 0;
                r.charged_tokens = t;
            }
            None => {
                r.reported_tokens = 0;
                r.imputed_cap_charges = 1;
                r.imputed_cap_tokens = 500_000;
                r.charged_tokens = 500_000;
            }
        }
        r
    }

    #[test]
    fn outcome_histogram_and_token_accounting_are_explicit() {
        let records = vec![
            costed("lyse", "t1", "f1", Outcome::Solved, Some(1_000)),
            costed("lyse", "t2", "f1", Outcome::Wrong, Some(2_000)),
            costed("lyse", "t3", "f2", Outcome::Refused, None),
            costed("lyse", "t4", "f2", Outcome::OracleError, Some(500)),
            costed("lyse", "t5", "f3", Outcome::Timeout, None),
        ];
        let aggs = aggregate_arms(&records, 7);
        let a = &aggs[0];
        let h: BTreeMap<&str, usize> = a.outcomes.iter().copied().collect();
        assert_eq!(h.len(), Outcome::ALL.len());
        assert_eq!(h["passed"], 1);
        assert_eq!(h["wrong_answer"], 1);
        assert_eq!(h["refused"], 1);
        assert_eq!(h["oracle_error"], 1);
        assert_eq!(h["wall_timeout"], 1);
        assert_eq!(h["malformed_answer"], 0);
        assert_eq!(a.outcomes.iter().map(|(_, n)| n).sum::<usize>(), a.total);
        assert_eq!(a.reported_tokens_total, 3_500);
        assert_eq!(a.imputed_cap_charge_count, 2);
        assert_eq!(a.imputed_cap_charge_tokens, 1_000_000);
        assert_eq!(
            a.charged_tokens_total,
            a.reported_tokens_total + a.imputed_cap_charge_tokens
        );
        assert_eq!((a.solved_among_non_refused, a.non_refused_total), (1, 4));
        assert_eq!(a.solve_rate_among_non_refused, Some(0.25));

        let m = meta(Split::Dev, 0);
        let summary = render_summary_json(&aggs, &[], &[], &m, false);
        let arm = summary.get_path(&["arms", "lyse"]).unwrap();
        assert_eq!(
            arm.get_path(&["outcomes", "oracle_error"])
                .and_then(JsonValue::as_u64),
            Some(1)
        );
        assert_eq!(
            arm.get("reported_tokens_total").and_then(JsonValue::as_u64),
            Some(3_500)
        );
        assert_eq!(
            arm.get("imputed_cap_charge_count")
                .and_then(JsonValue::as_u64),
            Some(2)
        );
        assert_eq!(
            arm.get_path(&["solved_among_non_refused", "total"])
                .and_then(JsonValue::as_u64),
            Some(4)
        );
        assert_eq!(
            summary.get("protocol").and_then(JsonValue::as_str),
            Some("v1")
        );
        let md = render_scorecard_md(&aggs, &[], &[], &[], &m);
        assert!(md.contains("### Outcome Histogram"), "{md}");
        assert!(md.contains("| oracle_error |"), "{md}");
        assert!(
            md.contains("| `lyse` | 5 | 1 | 1 | 0 | 0 | 1 | 0 | 1 | 0 | 0 | 0 | 1 | 0 |\n"),
            "{md}"
        );
        assert!(md.contains("### Refusals & Token Accounting"), "{md}");
        assert!(
            md.contains("| 1/4 (0.250) | 3500 | 2 | 1000000 | 1003500 | 0 |"),
            "{md}"
        );
    }

    #[test]
    fn bootstrap_resamples_whole_families() {
        assert_eq!(
            cluster_key(&costed("a", "t1", "", Outcome::Solved, Some(1))),
            "t1"
        );
        assert_eq!(
            cluster_key(&costed("a", "t1", "fam", Outcome::Solved, Some(1))),
            "fam"
        );
        // One family holding a solved and a failed task: every resample draws both.
        let one_family = vec![
            costed("lyse", "t1", "fam", Outcome::Solved, Some(1)),
            costed("lyse", "t2", "fam", Outcome::Wrong, Some(1)),
        ];
        let ci = aggregate_arms(&one_family, 3)[0].bootstrap_ci95;
        assert_eq!((ci.low, ci.high), (0.5, 0.5));
        // The same tasks in their own clusters resample independently.
        let two = vec![
            costed("lyse", "t1", "", Outcome::Solved, Some(1)),
            costed("lyse", "t2", "", Outcome::Wrong, Some(1)),
        ];
        let ci = aggregate_arms(&two, 3)[0].bootstrap_ci95;
        assert_eq!((ci.low, ci.high), (0.0, 1.0));
    }

    #[test]
    fn receipt_records_protocol_eager_and_driver_overrides() {
        let mut m = meta(Split::Dev, 0);
        m.protocol = Protocol::V2;
        m.eager = true;
        m.oracle_self_test = Some("5 ok, 0 skipped, 0 broken of 5 task(s)".into());
        m.driver_overrides
            .insert("LYSE_CLAUDE_BIN".into(), "/opt/local/claude".into());
        let r = render_receipt_json(&m, "a", "p");
        assert_eq!(r.get("protocol").and_then(JsonValue::as_str), Some("v2"));
        assert_eq!(r.get("eager").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            r.get_path(&["driver_overrides", "LYSE_CLAUDE_BIN"])
                .and_then(JsonValue::as_str),
            Some("/opt/local/claude")
        );
        assert!(
            r.get("oracle_self_test")
                .and_then(JsonValue::as_str)
                .is_some_and(|s| s.contains("0 broken"))
        );
    }

    #[test]
    fn receipt_and_scorecard_record_jobs_next_to_timing_valid() {
        let mut m = meta(Split::Dev, 0);
        m.jobs = 4;
        m.timing_valid = false;
        let r = render_receipt_json(&m, "a", "p");
        assert_eq!(r.get("jobs").and_then(JsonValue::as_u64), Some(4));
        assert_eq!(
            r.get("timing_valid").and_then(JsonValue::as_bool),
            Some(false)
        );
        let md = render_scorecard_md(&[], &[], &[], &[], &m);
        assert!(md.contains("timing_valid: false, jobs: 4"), "{md}");
    }

    #[test]
    fn receipt_records_claude_effort_or_null() {
        let mut m = meta(Split::Dev, 0);
        let r = render_receipt_json(&m, "a", "p");
        assert_eq!(r.get("claude_effort"), Some(&JsonValue::Null));
        m.claude_effort = Some("low".into());
        let r = render_receipt_json(&m, "a", "p");
        assert_eq!(
            r.get("claude_effort").and_then(JsonValue::as_str),
            Some("low")
        );
    }

    #[test]
    fn receipt_and_scorecard_report_the_same_holdout_run_number() {
        let m = meta(Split::PublicHoldout, 1);
        let receipt = render_receipt_json(&m, "a", "p");
        assert_eq!(
            receipt
                .get("holdout_runs_to_date")
                .and_then(JsonValue::as_u64),
            Some(1)
        );
        let md = render_scorecard_md(&[], &[], &[], &[], &m);
        assert!(md.contains("run #1 to date"), "{md}");
        assert!(matches!(receipt.get("slice_count"), Some(JsonValue::Null)));
    }

    #[test]
    fn receipt_records_the_pinned_slice() {
        let mut m = meta(Split::Private, 0);
        m.slice = Some(SliceSpec {
            count: 12,
            seed: 0xfeed,
            ids_sha256: "ab".repeat(32),
        });
        let r = render_receipt_json(&m, "a", "p");
        assert_eq!(r.get("slice_count").and_then(JsonValue::as_u64), Some(12));
        assert_eq!(
            r.get("slice_seed").and_then(JsonValue::as_u64),
            Some(0xfeed)
        );
        assert_eq!(
            r.get("slice_ids_sha256").and_then(JsonValue::as_str),
            Some("ab".repeat(32).as_str())
        );
    }

    #[test]
    fn per_process_rss_is_reported_per_attempt_and_as_an_arm_maximum() {
        let mk = |pairs: &[(&str, u64)]| {
            let mut r = record(
                "lyse",
                "t1",
                Axis::Accuracy,
                "reconstruct-fn",
                Outcome::Solved,
            );
            r.peak_rss_by_proc_bytes = pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect();
            r
        };
        let a = mk(&[("lysed", 100), ("kuna", 400)]);
        let b = mk(&[("lysed", 300), ("w-native", 50)]);
        let j = a.to_json();
        assert_eq!(
            j.get_path(&["peak_rss_by_proc_bytes", "kuna"])
                .and_then(JsonValue::as_u64),
            Some(400)
        );
        let m = max_rss_by_proc([&a, &b]);
        assert_eq!(
            m.into_iter().collect::<Vec<_>>(),
            vec![
                ("kuna".to_string(), 400),
                ("lysed".to_string(), 300),
                ("w-native".to_string(), 50)
            ]
        );
        let aggs = aggregate_arms(&[a, b], 1);
        assert_eq!(aggs[0].peak_rss_by_proc_max.get("lysed"), Some(&300));
        let md = render_scorecard_md(&aggs, &[], &[], &[], &meta(Split::Dev, 0));
        assert!(md.contains("Peak RSS by Process"), "{md}");
        assert!(md.contains("`kuna`"), "{md}");
    }
}
