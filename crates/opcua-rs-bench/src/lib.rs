//! Shared helpers of the opcua-rs load-test binaries (`bench_server`, `load`):
//! command line flags, latency percentiles and `/proc` sampling of a server process.
//!
//! See `BENCHMARKS.md` at the repository root for the methodology.

pub mod server;

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// `--name value` flags (and bare `--switch` flags, value `"true"`).
#[derive(Debug, Default)]
pub struct Flags {
    values: HashMap<String, String>,
    /// Positional arguments.
    pub positional: Vec<String>,
}

impl Flags {
    /// Parse `args` (without the program name).
    pub fn parse(args: impl IntoIterator<Item = String>) -> Self {
        let mut flags = Flags::default();
        let mut it = args.into_iter().peekable();
        while let Some(a) = it.next() {
            if let Some(name) = a.strip_prefix("--") {
                let value = match it.peek() {
                    Some(v) if !v.starts_with("--") => it.next().unwrap_or_default(),
                    _ => "true".to_string(),
                };
                flags.values.insert(name.to_string(), value);
            } else {
                flags.positional.push(a);
            }
        }
        flags
    }

    /// Value of `--name`, parsed, or `default`.
    pub fn get<T: FromStr>(&self, name: &str, default: T) -> Result<T, String> {
        match self.values.get(name) {
            None => Ok(default),
            Some(v) => v.parse().map_err(|_| format!("invalid value for --{name}: {v}")),
        }
    }

    /// String value of `--name`, or `default`.
    pub fn string(&self, name: &str, default: &str) -> String {
        self.values
            .get(name)
            .cloned()
            .unwrap_or_else(|| default.to_string())
    }

    /// `true` when `--name` was given.
    pub fn has(&self, name: &str) -> bool {
        self.values.contains_key(name)
    }
}

/// Latency samples in microseconds.
#[derive(Debug, Default, Clone)]
pub struct Latencies(pub Vec<u64>);

impl Latencies {
    /// Add another set of samples.
    pub fn merge(&mut self, other: Latencies) {
        self.0.extend(other.0);
    }

    /// The `q`-quantile (0..=1) in milliseconds, `NaN` without samples.
    pub fn quantile_ms(&mut self, q: f64) -> f64 {
        if self.0.is_empty() {
            return f64::NAN;
        }
        self.0.sort_unstable();
        let last = self.0.len() - 1;
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let i = ((last as f64) * q.clamp(0.0, 1.0)).round() as usize;
        #[allow(clippy::cast_precision_loss)]
        self.0.get(i.min(last)).map_or(f64::NAN, |v| *v as f64 / 1000.0)
    }

    /// `p50 / p99 / max` in milliseconds, formatted.
    pub fn summary(&mut self) -> String {
        format!(
            "p50={:.2}ms p99={:.2}ms max={:.2}ms",
            self.quantile_ms(0.5),
            self.quantile_ms(0.99),
            self.quantile_ms(1.0)
        )
    }
}

/// CPU time (user + system, all threads) and memory of a process, from `/proc/<pid>/stat` and
/// `/proc/<pid>/status`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ProcStats {
    /// User + system CPU time in seconds.
    pub cpu_seconds: f64,
    /// Resident set size in KiB.
    pub rss_kib: u64,
    /// Peak resident set size (VmHWM) in KiB.
    pub hwm_kib: u64,
    /// Number of threads.
    pub threads: u64,
}

/// `USER_HZ`: the unit of `utime` / `stime` in `/proc/<pid>/stat` (100 on Linux x86 / arm).
const USER_HZ: f64 = 100.0;

/// Read the statistics of `pid` (`None` if the process does not exist or not on Linux).
pub fn proc_stats(pid: u32) -> Option<ProcStats> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // the command name (field 2) may contain spaces: fields after the last ')'
    let rest = stat.rsplit_once(')')?.1;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // rest starts at field 3 (state): utime = field 14, stime = field 15
    let utime: f64 = fields.get(11)?.parse().ok()?;
    let stime: f64 = fields.get(12)?.parse().ok()?;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let kib = |key: &str| -> u64 {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    };
    Some(ProcStats {
        cpu_seconds: (utime + stime) / USER_HZ,
        rss_kib: kib("VmRSS:"),
        hwm_kib: kib("VmHWM:"),
        threads: kib("Threads:"),
    })
}

/// Samples a process every 100 ms between [`start`](Self::start) and
/// [`stop`](Self::stop): CPU usage over the window and peak RSS.
#[derive(Debug)]
pub struct ProcSampler {
    pid: u32,
    t0: Instant,
    start: ProcStats,
    peak_rss: Arc<AtomicU64>,
    running: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// Result of a [`ProcSampler`].
#[derive(Debug, Clone, Copy)]
pub struct ProcReport {
    /// Average CPU usage over the window, in % of one core.
    pub cpu_percent: f64,
    /// RSS at the start of the window (KiB).
    pub rss_start_kib: u64,
    /// RSS at the end of the window (KiB).
    pub rss_end_kib: u64,
    /// Peak RSS sampled during the window (KiB).
    pub rss_peak_kib: u64,
    /// Threads at the end.
    pub threads: u64,
}

impl std::fmt::Display for ProcReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "server_cpu={:.0}% rss_start={:.1}MiB rss_end={:.1}MiB rss_peak={:.1}MiB threads={}",
            self.cpu_percent,
            mib(self.rss_start_kib),
            mib(self.rss_end_kib),
            mib(self.rss_peak_kib),
            self.threads
        )
    }
}

/// KiB → MiB.
#[allow(clippy::cast_precision_loss)]
pub fn mib(kib: u64) -> f64 {
    kib as f64 / 1024.0
}

impl ProcSampler {
    /// Start sampling `pid` (`None` when the process cannot be read).
    pub fn start(pid: u32) -> Option<Self> {
        let start = proc_stats(pid)?;
        let peak_rss = Arc::new(AtomicU64::new(start.rss_kib));
        let running = Arc::new(AtomicBool::new(true));
        let thread = {
            let (peak_rss, running) = (peak_rss.clone(), running.clone());
            std::thread::spawn(move || {
                while running.load(Ordering::Relaxed) {
                    if let Some(s) = proc_stats(pid) {
                        peak_rss.fetch_max(s.rss_kib, Ordering::Relaxed);
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            })
        };
        Some(Self {
            pid,
            t0: Instant::now(),
            start,
            peak_rss,
            running,
            thread: Some(thread),
        })
    }

    /// Stop sampling and report.
    pub fn stop(mut self) -> ProcReport {
        self.running.store(false, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let secs = self.t0.elapsed().as_secs_f64().max(1e-3);
        let end = proc_stats(self.pid).unwrap_or(self.start);
        ProcReport {
            cpu_percent: (end.cpu_seconds - self.start.cpu_seconds) / secs * 100.0,
            rss_start_kib: self.start.rss_kib,
            rss_end_kib: end.rss_kib,
            rss_peak_kib: self.peak_rss.load(Ordering::Relaxed).max(end.rss_kib),
            threads: end.threads,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn flags() {
        let f = Flags::parse(["read", "--nodes", "100", "--verbose", "--url", "x"].map(String::from));
        assert_eq!(f.positional, vec!["read"]);
        assert_eq!(f.get("nodes", 1usize).unwrap(), 100);
        assert!(f.has("verbose"));
        assert_eq!(f.string("url", ""), "x");
        assert_eq!(f.get("missing", 7u32).unwrap(), 7);
        assert!(f.get::<u32>("url", 0).is_err());
    }

    #[test]
    fn quantiles() {
        let mut l = Latencies((1..=100).map(|v| v * 1000).collect());
        assert!((l.quantile_ms(0.5) - 51.0).abs() < 1.01);
        assert!((l.quantile_ms(1.0) - 100.0).abs() < 1e-9);
        assert!(Latencies::default().quantile_ms(0.5).is_nan());
    }

    #[test]
    fn own_process() {
        let s = proc_stats(std::process::id());
        if cfg!(target_os = "linux") {
            let s = s.unwrap();
            assert!(s.rss_kib > 0 && s.threads >= 1);
        }
    }
}
