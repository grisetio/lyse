//! Background process-tree RSS and CPU sampler (zero `unsafe`).
//!
//! Samples the backend process tree every 50 ms:
//! - macOS: `ps -A -o pid=,ppid=,rss=,time=` (`rss_method = "ps-tree-sample"`)
//! - Linux: `/proc/<pid>/stat` + `/proc/<pid>/status` (`rss_method = "proc-tree-sample"`)
//!
//! Also provides single-core environment defaults and optional Linux `taskset`
//! wrapping for reproducible Axis 2 latency/RSS measurements.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::util::which;

/// Single-core environment variables applied to every backend process for Axis 2 parity.
pub const SINGLE_CORE_ENV: [(&str, &str); 4] = [
    ("RAYON_NUM_THREADS", "1"),
    ("TOKIO_WORKER_THREADS", "1"),
    ("OMP_NUM_THREADS", "1"),
    ("KUNA_DECODE_JOBS", "1"),
];

/// Summary of one sampled backend run.
#[derive(Debug, Clone)]
pub struct RssSample {
    pub peak_rss_bytes: u64,
    pub backend_cpu_ms: u64,
    pub rss_method: &'static str,
    pub pinned_cpu: Option<u32>,
    #[allow(dead_code)]
    pub samples: u32,
}

impl RssSample {
    pub fn empty(pinned_cpu: Option<u32>) -> Self {
        Self {
            peak_rss_bytes: 0,
            backend_cpu_ms: 0,
            rss_method: default_rss_method(),
            pinned_cpu,
            samples: 0,
        }
    }
}

pub const fn default_rss_method() -> &'static str {
    if cfg!(target_os = "linux") {
        "proc-tree-sample"
    } else if cfg!(target_os = "macos") {
        "ps-tree-sample"
    } else {
        "unavailable"
    }
}

/// Apply [`SINGLE_CORE_ENV`] to a command.
pub fn apply_single_core_env(cmd: &mut Command) {
    for (k, v) in SINGLE_CORE_ENV {
        cmd.env(k, v);
    }
}

/// Build a [`Command`] for `program`, wrapping it in `taskset -c <cpu>` on Linux
/// when `pinned_cpu` is `Some` and `taskset` is on `PATH`.
pub fn command_with_cpu_pin(program: &Path, pinned_cpu: Option<u32>) -> (Command, Option<u32>) {
    #[cfg(target_os = "linux")]
    {
        if let Some(cpu) = pinned_cpu
            && let Some(taskset) = which("taskset")
        {
            let mut cmd = Command::new(taskset);
            cmd.arg("-c").arg(cpu.to_string()).arg(program);
            apply_single_core_env(&mut cmd);
            return (cmd, Some(cpu));
        }
    }
    let _ = (pinned_cpu, which("taskset"));
    let mut cmd = Command::new(program);
    apply_single_core_env(&mut cmd);
    (cmd, None)
}

/// Active background RSS/CPU sampler handle.
pub struct RssSampler {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<RssSample>>,
    pinned_cpu: Option<u32>,
}

impl RssSampler {
    /// Start sampling descendants of `root_pids` every 50 ms.
    pub fn start(root_pids: Vec<u32>, pinned_cpu: Option<u32>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        if root_pids.is_empty() {
            return Self {
                stop,
                handle: None,
                pinned_cpu,
            };
        }
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut peak_rss_bytes = 0u64;
            let mut max_cpu_ms = 0u64;
            let mut samples = 0u32;
            loop {
                if let Some((rss_bytes, cpu_ms)) = sample_tree_once(&root_pids) {
                    peak_rss_bytes = peak_rss_bytes.max(rss_bytes);
                    max_cpu_ms = max_cpu_ms.max(cpu_ms);
                    samples = samples.saturating_add(1);
                }
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            RssSample {
                peak_rss_bytes,
                backend_cpu_ms: max_cpu_ms,
                rss_method: default_rss_method(),
                pinned_cpu,
                samples,
            }
        });
        Self {
            stop,
            handle: Some(handle),
            pinned_cpu,
        }
    }

    /// Stop the sampler thread and return the peak RSS and CPU measurements.
    pub fn stop(mut self) -> RssSample {
        self.stop.store(true, Ordering::Relaxed);
        match self.handle.take() {
            Some(h) => h
                .join()
                .unwrap_or_else(|_| RssSample::empty(self.pinned_cpu)),
            None => RssSample::empty(self.pinned_cpu),
        }
    }
}

impl Drop for RssSampler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ProcEntry {
    ppid: u32,
    rss_bytes: u64,
    cpu_ms: u64,
}

fn sum_descendants(procs: &BTreeMap<u32, ProcEntry>, roots: &[u32]) -> (u64, u64) {
    let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (&pid, entry) in procs {
        children.entry(entry.ppid).or_default().push(pid);
    }
    let mut visited = BTreeSet::new();
    let mut stack: Vec<u32> = roots.to_vec();
    let mut total_rss = 0u64;
    let mut total_cpu = 0u64;
    while let Some(pid) = stack.pop() {
        if !visited.insert(pid) {
            continue;
        }
        if let Some(e) = procs.get(&pid) {
            total_rss = total_rss.saturating_add(e.rss_bytes);
            total_cpu = total_cpu.saturating_add(e.cpu_ms);
        }
        if let Some(kids) = children.get(&pid) {
            stack.extend(kids.iter().copied());
        }
    }
    (total_rss, total_cpu)
}

#[cfg(target_os = "macos")]
fn sample_tree_once(roots: &[u32]) -> Option<(u64, u64)> {
    let out = Command::new("/bin/ps")
        .args(["-A", "-o", "pid=,ppid=,rss=,time="])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let procs = parse_ps_output(&text);
    Some(sum_descendants(&procs, roots))
}

#[cfg(target_os = "linux")]
fn sample_tree_once(roots: &[u32]) -> Option<(u64, u64)> {
    let procs = read_proc_tree();
    Some(sum_descendants(&procs, roots))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn sample_tree_once(_roots: &[u32]) -> Option<(u64, u64)> {
    None
}

/// Parse `ps -A -o pid=,ppid=,rss=,time=` output.
#[cfg(any(test, target_os = "macos"))]
fn parse_ps_output(text: &str) -> BTreeMap<u32, ProcEntry> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(pid_s), Some(ppid_s), Some(rss_s), Some(time_s)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let (Ok(pid), Ok(ppid), Ok(rss_kib)) = (
            pid_s.parse::<u32>(),
            ppid_s.parse::<u32>(),
            rss_s.parse::<u64>(),
        ) else {
            continue;
        };
        let cpu_ms = parse_ps_time_ms(time_s);
        map.insert(
            pid,
            ProcEntry {
                ppid,
                rss_bytes: rss_kib.saturating_mul(1024),
                cpu_ms,
            },
        );
    }
    map
}

/// Parse macOS/BSD `ps` time format: `MM:SS.cc`, `HH:MM:SS`, or `D-HH:MM:SS`.
#[cfg(any(test, target_os = "macos"))]
pub fn parse_ps_time_ms(s: &str) -> u64 {
    let (days, rest) = match s.split_once('-') {
        Some((d, r)) => (d.parse::<u64>().unwrap_or(0), r),
        None => (0, s),
    };
    let parts: Vec<&str> = rest.split(':').collect();
    let (hours, mins, secs_str) = match parts.as_slice() {
        [m, sec] => (0u64, m.parse::<u64>().unwrap_or(0), *sec),
        [h, m, sec] => (
            h.parse::<u64>().unwrap_or(0),
            m.parse::<u64>().unwrap_or(0),
            *sec,
        ),
        _ => return 0,
    };
    let secs_f: f64 = secs_str.parse().unwrap_or(0.0);
    let total_secs = (days * 86_400 + hours * 3_600 + mins * 60) as f64 + secs_f;
    (total_secs * 1000.0).round() as u64
}

#[cfg(target_os = "linux")]
fn read_proc_tree() -> BTreeMap<u32, ProcEntry> {
    let mut map = BTreeMap::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return map;
    };
    for entry in rd.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let base = entry.path();
        let Ok(stat) = std::fs::read_to_string(base.join("stat")) else {
            continue;
        };
        let Some(after_comm) = stat.rfind(") ").map(|i| &stat[i + 2..]) else {
            continue;
        };
        let fields: Vec<&str> = after_comm.split_whitespace().collect();
        // After ') ': field 0=state, 1=ppid, ..., 11=utime, 12=stime
        let ppid = fields
            .get(1)
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let utime = fields
            .get(11)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let stime = fields
            .get(12)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        // Linux USER_HZ is universally 100 ticks/sec => 10 ms/tick.
        let cpu_ms = utime.saturating_add(stime).saturating_mul(10);
        let mut rss_bytes = 0u64;
        if let Ok(status) = std::fs::read_to_string(base.join("status")) {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:")
                    && let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())
                {
                    rss_bytes = kb.saturating_mul(1024);
                    break;
                }
            }
        }
        map.insert(
            pid,
            ProcEntry {
                ppid,
                rss_bytes,
                cpu_ms,
            },
        );
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ps_time_and_tree_sum() {
        assert_eq!(parse_ps_time_ms("0:01.25"), 1250);
        assert_eq!(parse_ps_time_ms("1:02:03"), 3_723_000);
        assert_eq!(parse_ps_time_ms("1-00:00:01"), 86_401_000);

        let ps = "\
  100     1  1024  0:01.00
  101   100  2048  0:02.50
  102   101   512  0:00.50
  200     1  9999  0:09.00
";
        let procs = parse_ps_output(ps);
        let (rss, cpu) = sum_descendants(&procs, &[100]);
        assert_eq!(rss, (1024 + 2048 + 512) * 1024);
        assert_eq!(cpu, 4000);
    }

    #[test]
    fn sampler_measures_current_process() {
        let s = RssSampler::start(vec![std::process::id()], None);
        thread::sleep(Duration::from_millis(80));
        let res = s.stop();
        if res.samples == 0 && cfg!(target_os = "macos") {
            // macOS Nix build sandboxes block `ps -A` via Seatbelt; parser coverage
            // runs unconditionally in `parses_ps_output_and_tree_summation`.
            eprintln!("skipped: ps -A blocked in sandbox");
            return;
        }
        assert!(res.samples >= 1, "samples={}", res.samples);
        assert!(res.peak_rss_bytes > 0, "rss={}", res.peak_rss_bytes);
    }
}
