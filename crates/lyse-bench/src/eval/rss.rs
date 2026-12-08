//! Background process-tree RSS and CPU sampler (zero `unsafe`).
//!
//! Samples two kinds of roots every 20 ms:
//! - inclusive roots (backend daemons such as `lysed`, `lyse-trustd`, or an HTTP
//!   `ghidra-mcp`): the root and all of its descendants;
//! - descendant-only roots (the spawned `claude` / `codex` driver): every
//!   descendant at depth >= 1 (MCP servers, `zword`, `objdump`, `lyse`, ...),
//!   never the driver CLI itself.
//!
//! - macOS: `ps -A -o pid=,ppid=,rss=,time=` (`rss_method = "ps-tree-sample"`)
//! - Linux: `/proc/<pid>/stat` + `/proc/<pid>/status` (`rss_method = "proc-tree-sample"`).
//!   Each process counts `max(VmHWM, VmRSS)`, so a spike between two samples is
//!   still seen.
//!
//! Also provides single-core environment defaults and optional Linux `taskset`
//! wrapping for reproducible Axis 2 latency/RSS measurements.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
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

/// Sampling period of [`RssSampler`].
pub const SAMPLE_PERIOD: Duration = Duration::from_millis(20);

/// Process roots sampled by [`RssSampler`]; roots may be added while it runs.
#[derive(Debug, Default)]
struct Roots {
    inclusive: Vec<u32>,
    descendant_only: Vec<u32>,
}

/// Active background RSS/CPU sampler handle.
pub struct RssSampler {
    stop: Arc<AtomicBool>,
    roots: Arc<Mutex<Roots>>,
    handle: Option<JoinHandle<RssSample>>,
    pinned_cpu: Option<u32>,
}

impl RssSampler {
    /// Start sampling every [`SAMPLE_PERIOD`]. `inclusive_roots` count with all of
    /// their descendants. With `track_descendants`, the thread runs even with no
    /// inclusive root, so roots registered later through
    /// [`RssSampler::add_descendant_root`] are measured.
    pub fn start(
        inclusive_roots: Vec<u32>,
        pinned_cpu: Option<u32>,
        track_descendants: bool,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let roots = Arc::new(Mutex::new(Roots {
            inclusive: inclusive_roots,
            descendant_only: Vec::new(),
        }));
        let run = track_descendants || !lock(&roots).inclusive.is_empty();
        if !run {
            return Self {
                stop,
                roots,
                handle: None,
                pinned_cpu,
            };
        }
        let stop_bg = Arc::clone(&stop);
        let roots_bg = Arc::clone(&roots);
        let handle = thread::spawn(move || {
            let mut peak_rss_bytes = 0u64;
            let mut max_cpu_ms = 0u64;
            let mut samples = 0u32;
            loop {
                let (inclusive, descendant_only) = {
                    let r = lock(&roots_bg);
                    (r.inclusive.clone(), r.descendant_only.clone())
                };
                if (!inclusive.is_empty() || !descendant_only.is_empty())
                    && let Some((rss_bytes, cpu_ms)) =
                        sample_tree_once(&inclusive, &descendant_only)
                {
                    peak_rss_bytes = peak_rss_bytes.max(rss_bytes);
                    max_cpu_ms = max_cpu_ms.max(cpu_ms);
                    samples = samples.saturating_add(1);
                }
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                // `stop` unparks the thread, so shutdown never waits a full period.
                thread::park_timeout(SAMPLE_PERIOD);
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
            roots,
            handle: Some(handle),
            pinned_cpu,
        }
    }

    /// Measure every descendant of `pid` (depth >= 1), but not `pid` itself.
    pub fn add_descendant_root(&self, pid: u32) {
        let mut r = lock(&self.roots);
        if pid != 0 && !r.descendant_only.contains(&pid) {
            r.descendant_only.push(pid);
        }
    }

    /// Measure `pid` and all of its descendants.
    pub fn add_inclusive_root(&self, pid: u32) {
        let mut r = lock(&self.roots);
        if pid != 0 && !r.inclusive.contains(&pid) {
            r.inclusive.push(pid);
        }
    }

    /// Stop the sampler thread and return the peak RSS and CPU measurements.
    pub fn stop(mut self) -> RssSample {
        self.stop.store(true, Ordering::Release);
        match self.handle.take() {
            Some(h) => {
                h.thread().unpark();
                h.join()
                    .unwrap_or_else(|_| RssSample::empty(self.pinned_cpu))
            }
            None => RssSample::empty(self.pinned_cpu),
        }
    }
}

impl Drop for RssSampler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            h.thread().unpark();
            let _ = h.join();
        }
    }
}

fn lock(roots: &Mutex<Roots>) -> std::sync::MutexGuard<'_, Roots> {
    roots
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Debug, Clone, Copy)]
struct ProcEntry {
    ppid: u32,
    rss_bytes: u64,
    cpu_ms: u64,
}

/// Total `(rss_bytes, cpu_ms)` of every process reachable from `inclusive` (roots
/// included) or strictly below a `descendant_only` root. Each process counts once.
fn sum_tree(
    procs: &BTreeMap<u32, ProcEntry>,
    inclusive: &[u32],
    descendant_only: &[u32],
) -> (u64, u64) {
    let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (&pid, entry) in procs {
        children.entry(entry.ppid).or_default().push(pid);
    }
    let mut visited = BTreeSet::new();
    let mut stack: Vec<u32> = inclusive.to_vec();
    for root in descendant_only {
        if let Some(kids) = children.get(root) {
            stack.extend(kids.iter().copied().filter(|k| k != root));
        }
    }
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
fn sample_tree_once(inclusive: &[u32], descendant_only: &[u32]) -> Option<(u64, u64)> {
    let out = Command::new("/bin/ps")
        .args(["-A", "-o", "pid=,ppid=,rss=,time="])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let procs = parse_ps_output(&text);
    Some(sum_tree(&procs, inclusive, descendant_only))
}

#[cfg(target_os = "linux")]
fn sample_tree_once(inclusive: &[u32], descendant_only: &[u32]) -> Option<(u64, u64)> {
    let procs = read_proc_tree();
    Some(sum_tree(&procs, inclusive, descendant_only))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn sample_tree_once(_inclusive: &[u32], _descendant_only: &[u32]) -> Option<(u64, u64)> {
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
        let rss_bytes = std::fs::read_to_string(base.join("status"))
            .map(|status| status_peak_rss_bytes(&status))
            .unwrap_or(0);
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

/// `max(VmHWM, VmRSS)` of a `/proc/<pid>/status` text, in bytes: the process's peak
/// resident set, which a periodic `VmRSS` sample can miss.
#[cfg(any(test, target_os = "linux"))]
fn status_peak_rss_bytes(status: &str) -> u64 {
    let kib = |key: &str| {
        status.lines().find_map(|line| {
            line.strip_prefix(key)?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()
        })
    };
    kib("VmHWM:")
        .into_iter()
        .chain(kib("VmRSS:"))
        .max()
        .unwrap_or(0)
        .saturating_mul(1024)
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
        let (rss, cpu) = sum_tree(&procs, &[100], &[]);
        assert_eq!(rss, (1024 + 2048 + 512) * 1024);
        assert_eq!(cpu, 4000);
        // A descendant-only root counts its subtree but not itself.
        let (rss, cpu) = sum_tree(&procs, &[], &[100]);
        assert_eq!(rss, (2048 + 512) * 1024);
        assert_eq!(cpu, 3000);
        // Overlapping roots count each process once.
        let (rss, _) = sum_tree(&procs, &[101, 200], &[100]);
        assert_eq!(rss, (2048 + 512 + 9999) * 1024);
        assert_eq!(sum_tree(&procs, &[], &[102]), (0, 0));
    }

    #[test]
    fn status_peak_prefers_high_water_mark() {
        let st = "Name:\tx\nVmHWM:\t  2048 kB\nVmRSS:\t  1024 kB\n";
        assert_eq!(status_peak_rss_bytes(st), 2048 * 1024);
        assert_eq!(status_peak_rss_bytes("VmRSS:\t 10 kB\n"), 10 * 1024);
        assert_eq!(status_peak_rss_bytes("Name:\tkthread\n"), 0);
    }

    #[test]
    fn sampler_tracks_descendants_registered_after_start() {
        let s = RssSampler::start(Vec::new(), None, true);
        let mut child = Command::new("/bin/sh")
            .args(["-c", "sleep 2 & wait"])
            .spawn()
            .unwrap();
        s.add_descendant_root(child.id());
        thread::sleep(Duration::from_millis(200));
        let res = s.stop();
        let _ = child.kill();
        let _ = child.wait();
        if res.samples == 0 && cfg!(target_os = "macos") {
            eprintln!("skipped: ps -A blocked in sandbox");
            return;
        }
        assert!(res.samples >= 1, "samples={}", res.samples);
        assert!(res.peak_rss_bytes > 0, "rss={}", res.peak_rss_bytes);
    }

    #[test]
    fn sampler_without_roots_does_not_run() {
        let res = RssSampler::start(Vec::new(), None, false).stop();
        assert_eq!(res.samples, 0);
    }

    #[test]
    fn sampler_measures_current_process() {
        let s = RssSampler::start(vec![std::process::id()], None, false);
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
