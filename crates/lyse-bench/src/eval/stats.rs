//! Statistical analysis for paired multi-arm evaluations:
//! - Deterministic SplitMix64 PRNG
//! - Wilson 95% confidence intervals
//! - Task-cluster bootstrap 95% confidence intervals (10,000 resamples)
//! - Exact two-sided McNemar test p-values
//! - Quantiles (median, p90, mean)
//! - Failure-charged tokens per solved task (no zero-cost failures)

/// Deterministic SplitMix64 PRNG (used for bootstrap resampling and Latin-square arm ordering).
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform integer in `[0, bound)`. Returns 0 when `bound == 0`.
    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        let bound_u64 = bound as u64;
        let zone = u64::MAX - (u64::MAX % bound_u64);
        loop {
            let r = self.next_u64();
            if r < zone {
                return (r % bound_u64) as usize;
            }
        }
    }

    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.next_usize(i + 1);
            slice.swap(i, j);
        }
    }
}

/// Two-sided 95% confidence interval.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Ci95 {
    pub low: f64,
    pub high: f64,
}

/// Summary quantiles for a numeric distribution.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Quantiles {
    pub median: f64,
    pub p90: f64,
    pub mean: f64,
}

/// Standard normal 97.5th percentile (two-sided alpha = 0.05).
const Z_95: f64 = 1.959_963_984_540_054;

/// Default number of task-cluster bootstrap resamples.
pub const DEFAULT_BOOTSTRAP_RESAMPLES: usize = 10_000;

/// Exact Wilson score 95% confidence interval for a binomial proportion.
pub fn wilson_ci95(successes: usize, total: usize) -> Ci95 {
    if total == 0 {
        return Ci95 {
            low: 0.0,
            high: 0.0,
        };
    }
    let n = total as f64;
    let p = (successes.min(total) as f64) / n;
    let z2 = Z_95 * Z_95;
    let denom = 1.0 + z2 / n;
    let center = (p + z2 / (2.0 * n)) / denom;
    let rad = (Z_95 / denom) * ((p * (1.0 - p) / n) + (z2 / (4.0 * n * n))).sqrt();
    let low = if successes == 0 {
        0.0
    } else {
        (center - rad).clamp(0.0, 1.0)
    };
    let high = if successes >= total {
        1.0
    } else {
        (center + rad).clamp(0.0, 1.0)
    };
    Ci95 { low, high }
}

/// Linearly interpolated percentile over an already-sorted ascending slice.
pub fn sorted_percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let clamped = p.clamp(0.0, 1.0);
    let idx = clamped * (sorted.len() - 1) as f64;
    let lo = idx.floor() as usize;
    let hi = idx.ceil() as usize;
    let frac = idx - lo as f64;
    sorted[lo] * (1.0 - frac) + sorted[hi] * frac
}

/// Compute median, p90, and arithmetic mean over finite samples.
pub fn quantiles(values: &[f64]) -> Quantiles {
    let mut finite: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
    if finite.is_empty() {
        return Quantiles {
            median: f64::NAN,
            p90: f64::NAN,
            mean: f64::NAN,
        };
    }
    finite.sort_by(f64::total_cmp);
    let sum: f64 = finite.iter().sum();
    Quantiles {
        median: sorted_percentile(&finite, 0.50),
        p90: sorted_percentile(&finite, 0.90),
        mean: sum / (finite.len() as f64),
    }
}

/// Task-cluster bootstrap 95% CI: resamples entire task clusters (keeping all
/// seeds of each task together) `n_resamples` times with a deterministic
/// SplitMix64 seed.
pub fn task_cluster_bootstrap_ci95<T, F>(
    clusters: &[Vec<T>],
    stat_fn: F,
    n_resamples: usize,
    rng_seed: u64,
) -> Ci95
where
    F: Fn(&[&Vec<T>]) -> f64,
{
    if clusters.is_empty() || n_resamples == 0 {
        return Ci95 {
            low: f64::NAN,
            high: f64::NAN,
        };
    }
    let mut rng = SplitMix64::new(rng_seed);
    let k = clusters.len();
    let mut draw: Vec<&Vec<T>> = Vec::with_capacity(k);
    let mut stats: Vec<f64> = Vec::with_capacity(n_resamples);
    for _ in 0..n_resamples {
        draw.clear();
        for _ in 0..k {
            let idx = rng.next_usize(k);
            draw.push(&clusters[idx]);
        }
        let s = stat_fn(&draw);
        if s.is_finite() {
            stats.push(s);
        }
    }
    if stats.is_empty() {
        return Ci95 {
            low: f64::NAN,
            high: f64::NAN,
        };
    }
    stats.sort_by(f64::total_cmp);
    Ci95 {
        low: sorted_percentile(&stats, 0.025),
        high: sorted_percentile(&stats, 0.975),
    }
}

/// Exact two-sided McNemar test p-value for paired binary outcomes.
///
/// `b`: number of `(task, seed)` pairs where arm A solved and arm B failed.
/// `c`: number of `(task, seed)` pairs where arm A failed and arm B solved.
///
/// Exact binomial tail probability `2 * sum_{i=0..=min(b,c)} C(b+c, i) * 0.5^(b+c)`,
/// clamped to `1.0`.
pub fn mcnemar_exact_p(b: usize, c: usize) -> f64 {
    let n = b + c;
    if n == 0 {
        return 1.0;
    }
    let k = b.min(c);
    // Compute log(n!) table up to n via exact summation of ln(1..=n).
    let mut ln_fact = vec![0.0f64; n + 1];
    for i in 1..=n {
        ln_fact[i] = ln_fact[i - 1] + (i as f64).ln();
    }
    let ln_half_n = -(n as f64) * std::f64::consts::LN_2;
    let mut tail = 0.0f64;
    for i in 0..=k {
        let ln_comb = ln_fact[n] - ln_fact[i] - ln_fact[n - i];
        tail += (ln_comb + ln_half_n).exp();
    }
    (2.0 * tail).clamp(0.0, 1.0)
}

/// Failure-charged tokens per solved attempt:
/// `sum(charged_tokens over ALL attempts) / solved_count`.
/// Returns `f64::INFINITY` when `solved_count == 0`. Never allows zero-cost failures.
pub fn failure_charged_tokens_per_solved(charged_tokens: &[u64], solved: &[bool]) -> f64 {
    let n = charged_tokens.len().min(solved.len());
    let total_tokens: u64 = charged_tokens[..n].iter().sum();
    let solved_count = solved[..n].iter().filter(|&&s| s).count();
    if solved_count == 0 {
        f64::INFINITY
    } else {
        (total_tokens as f64) / (solved_count as f64)
    }
}

/// Mean over flattened cluster values (helper for solve-rate cluster bootstrap).
pub fn cluster_mean(draw: &[&Vec<f64>]) -> f64 {
    let mut sum = 0.0f64;
    let mut n = 0usize;
    for cluster in draw {
        for &v in *cluster {
            if v.is_finite() {
                sum += v;
                n += 1;
            }
        }
    }
    if n == 0 { f64::NAN } else { sum / (n as f64) }
}

/// Paired difference of means `mean(a) - mean(b)` across task clusters.
pub fn paired_cluster_mean_diff(draw: &[&Vec<(f64, f64)>]) -> f64 {
    let mut sum = 0.0f64;
    let mut n = 0usize;
    for cluster in draw {
        for &(a, b) in *cluster {
            if a.is_finite() && b.is_finite() {
                sum += a - b;
                n += 1;
            }
        }
    }
    if n == 0 { f64::NAN } else { sum / (n as f64) }
}

/// Paired difference of medians `median(a) - median(b)` across task clusters.
pub fn paired_cluster_median_diff(draw: &[&Vec<(f64, f64)>]) -> f64 {
    let mut av = Vec::new();
    let mut bv = Vec::new();
    for cluster in draw {
        for &(a, b) in *cluster {
            if a.is_finite() && b.is_finite() {
                av.push(a);
                bv.push(b);
            }
        }
    }
    if av.is_empty() {
        return f64::NAN;
    }
    quantiles(&av).median - quantiles(&bv).median
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wilson_ci_matches_analytical_values() {
        // 8/10 -> p=0.8; z=1.959964; standard Wilson 95% CI is [0.4902, 0.9433]
        let ci = wilson_ci95(8, 10);
        assert!((ci.low - 0.4902).abs() < 1e-3, "low={}", ci.low);
        assert!((ci.high - 0.9433).abs() < 1e-3, "high={}", ci.high);

        // 0/10 -> low == 0.0, high == z^2/(n + z^2) ~= 0.2775
        let z = wilson_ci95(0, 10);
        assert_eq!(z.low, 0.0);
        assert!((z.high - 0.2775).abs() < 1e-3, "high={}", z.high);

        // 10/10 -> low ~= 0.7225, high == 1.0
        let full = wilson_ci95(10, 10);
        assert!((full.low - 0.7225).abs() < 1e-3, "low={}", full.low);
        assert_eq!(full.high, 1.0);

        // Empty
        assert_eq!(
            wilson_ci95(0, 0),
            Ci95 {
                low: 0.0,
                high: 0.0
            }
        );
    }

    #[test]
    fn mcnemar_exact_matches_binomial_values() {
        // b=0, c=0 -> p=1.0
        assert_eq!(mcnemar_exact_p(0, 0), 1.0);
        // b=10, c=0 -> 2 * (0.5)^10 = 2/1024 = 0.001953125
        let p = mcnemar_exact_p(10, 0);
        assert!((p - (2.0 / 1024.0)).abs() < 1e-12, "p={p}");
        // b=5, c=5 -> 1.0 (clamped)
        assert_eq!(mcnemar_exact_p(5, 5), 1.0);
        // b=8, c=1 -> n=9, k=1 -> 2 * (1 + 9) / 512 = 20/512 = 0.0390625
        let p2 = mcnemar_exact_p(8, 1);
        assert!((p2 - (20.0 / 512.0)).abs() < 1e-12, "p2={p2}");
        // Symmetric in b and c
        assert!((mcnemar_exact_p(1, 8) - p2).abs() < 1e-12);
    }

    #[test]
    fn bootstrap_ci_is_deterministic_and_brackets_truth() {
        let clusters: Vec<Vec<f64>> = vec![
            vec![1.0, 1.0, 1.0],
            vec![1.0, 1.0, 1.0],
            vec![1.0, 1.0, 1.0],
            vec![0.0, 0.0, 0.0],
        ];
        let a = task_cluster_bootstrap_ci95(&clusters, cluster_mean, 10_000, 12345);
        let b = task_cluster_bootstrap_ci95(&clusters, cluster_mean, 10_000, 12345);
        assert_eq!(a, b);
        assert!(a.low <= 0.75 && 0.75 <= a.high, "ci={a:?}");
        assert!(a.low >= 0.25 && a.high <= 1.0, "ci={a:?}");
    }

    #[test]
    fn failure_charged_tokens_never_ignores_failed_attempts() {
        // 1 solved (1000 tokens) + 1 failed (50000 tokens) -> 51000 tokens per solved
        let tps = failure_charged_tokens_per_solved(&[1000, 50_000], &[true, false]);
        assert_eq!(tps, 51_000.0);
        // 0 solved -> infinity
        assert!(failure_charged_tokens_per_solved(&[1000, 2000], &[false, false]).is_infinite());
    }

    #[test]
    fn quantiles_exact() {
        let q = quantiles(&[10.0, 20.0, 30.0, 40.0, 50.0]);
        assert_eq!(q.median, 30.0);
        assert_eq!(q.mean, 30.0);
        assert!((q.p90 - 46.0).abs() < 1e-9);
    }
}
