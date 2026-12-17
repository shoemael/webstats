use std::sync::Mutex;
use std::time::Instant;

use serde::Serialize;

/// Point-in-time resource usage of the `webstats` server process itself.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ProcessTelemetry {
    /// Seconds elapsed since the `webstats` process started.
    pub uptime_secs: u64,
    /// Current Resident Set Size (working set) in bytes, if available from the OS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rss_bytes: Option<u64>,
    /// Peak Resident Set Size (high-water mark) in bytes, if available from the OS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peak_rss_bytes: Option<u64>,
    /// Cumulative user + kernel CPU time consumed by this process in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_time_ms: Option<u64>,
    /// Recent process CPU utilization percentage (`100.0` = 1 full logical core; `0.0..=N*100.0`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_usage_pct: Option<f64>,
    /// Number of active OS threads in this process, if reported by the OS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threads: Option<u32>,
}

#[derive(Debug)]
struct CpuSampleState {
    last_instant: Instant,
    last_cpu_ms: u64,
    last_pct: f64,
}

/// Lightweight stateful sampler that computes instantaneous CPU % deltas alongside cumulative
/// CPU milliseconds, RSS memory, thread count, and process uptime with zero external crates.
pub struct RuntimeMonitor {
    started_at: Instant,
    cpu_state: Mutex<Option<CpuSampleState>>,
}

impl Default for RuntimeMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeMonitor {
    pub fn new() -> Self {
        let now = Instant::now();
        let initial_cpu = read_os_metrics().cpu_time_ms;
        let initial_state = initial_cpu.map(|ms| CpuSampleState {
            last_instant: now,
            last_cpu_ms: ms,
            last_pct: 0.0,
        });
        Self {
            started_at: now,
            cpu_state: Mutex::new(initial_state),
        }
    }

    pub fn sample(&self) -> ProcessTelemetry {
        let now = Instant::now();
        let uptime_secs = now.duration_since(self.started_at).as_secs();
        let raw = read_os_metrics();

        let cpu_usage_pct = raw.cpu_time_ms.and_then(|cur_ms| {
            let mut guard = self.cpu_state.lock().ok()?;
            match guard.as_mut() {
                Some(prev) => {
                    let wall_secs = now.duration_since(prev.last_instant).as_secs_f64();
                    // Recompute rolling CPU % once at least 250 ms of wall time has elapsed so
                    // back-to-back `/api/health` hits preserve a stable reading.
                    if wall_secs >= 0.25 {
                        let delta_cpu_secs =
                            (cur_ms.saturating_sub(prev.last_cpu_ms)) as f64 / 1000.0;
                        let pct = ((delta_cpu_secs / wall_secs) * 100.0).clamp(0.0, 6400.0);
                        prev.last_instant = now;
                        prev.last_cpu_ms = cur_ms;
                        prev.last_pct = (pct * 100.0).round() / 100.0;
                    }
                    Some(prev.last_pct)
                }
                None => {
                    *guard = Some(CpuSampleState {
                        last_instant: now,
                        last_cpu_ms: cur_ms,
                        last_pct: 0.0,
                    });
                    Some(0.0)
                }
            }
        });

        ProcessTelemetry {
            uptime_secs,
            rss_bytes: raw.rss_bytes,
            peak_rss_bytes: raw.peak_rss_bytes,
            cpu_time_ms: raw.cpu_time_ms,
            cpu_usage_pct,
            threads: raw.threads,
        }
    }
}

#[derive(Default)]
struct RawOsMetrics {
    rss_bytes: Option<u64>,
    peak_rss_bytes: Option<u64>,
    cpu_time_ms: Option<u64>,
    threads: Option<u32>,
}

#[cfg(target_os = "linux")]
fn read_os_metrics() -> RawOsMetrics {
    let mut out = RawOsMetrics::default();

    // `/proc/self/status` and `/proc/self/stat` remain readable by the process's own UID
    // even under systemd's `ProtectProc=invisible` and `ProcSubset=pid` sandboxing.
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                out.rss_bytes = parse_proc_kb_field(rest);
            } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                out.peak_rss_bytes = parse_proc_kb_field(rest);
            } else if let Some(rest) = line.strip_prefix("Threads:") {
                out.threads = rest.trim().parse::<u32>().ok();
            }
        }
    }

    if let Ok(stat) = std::fs::read_to_string("/proc/self/stat")
        && let Some((utime_ticks, stime_ticks, stat_threads)) = parse_proc_self_stat(&stat)
    {
        // Linux `USER_HZ` exported in `/proc/[pid]/stat` is 100 ticks/sec (`10 ms` per tick)
        // across x86_64, aarch64, arm, and riscv64 kernels.
        let total_ticks = utime_ticks.saturating_add(stime_ticks);
        out.cpu_time_ms = Some(total_ticks.saturating_mul(10));
        if out.threads.is_none() && stat_threads > 0 {
            out.threads = Some(stat_threads);
        }
    }

    out
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_kb_field(raw: &str) -> Option<u64> {
    let num_str = raw.split_whitespace().next()?;
    let kb = num_str.parse::<u64>().ok()?;
    Some(kb.saturating_mul(1024))
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_self_stat(stat: &str) -> Option<(u64, u64, u32)> {
    // Format: `pid (comm_which_may_contain_spaces_or_parens) state ppid ...`
    let after_comm = stat.rsplit_once(')')?.1.trim_start();
    let mut fields = after_comm.split_whitespace();
    // Fields after `(comm)`:
    // 0: state (3), 1: ppid (4), ..., 11: utime (14), 12: stime (15), ..., 17: num_threads (20)
    let utime = fields.nth(11)?.parse::<u64>().ok()?;
    let stime = fields.next()?.parse::<u64>().ok()?;
    let threads = fields
        .nth(4)
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    Some((utime, stime, threads))
}

#[cfg(not(target_os = "linux"))]
fn read_os_metrics() -> RawOsMetrics {
    RawOsMetrics::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_proc_status_and_stat_formats_including_spaces_in_comm() {
        assert_eq!(parse_proc_kb_field("    4628 kB"), Some(4_628 * 1024));
        let stat_line = "81959 (webstats (work)) S 1 81959 81959 0 -1 4194560 412 0 1 0 42 23 0 0 20 0 18 0 123456 18432000 1157 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 2 0 0 0 0 0";
        let (utime, stime, threads) = parse_proc_self_stat(stat_line).expect("valid stat");
        assert_eq!(utime, 42);
        assert_eq!(stime, 23);
        assert_eq!(threads, 18);
    }

    #[test]
    fn runtime_monitor_reports_live_memory_and_cpu_telemetry() {
        let mon = RuntimeMonitor::new();
        let sample = mon.sample();
        #[cfg(target_os = "linux")]
        {
            assert!(sample.rss_bytes.unwrap_or(0) > 0);
            assert!(sample.peak_rss_bytes.unwrap_or(0) >= sample.rss_bytes.unwrap_or(0));
            assert!(sample.cpu_time_ms.is_some());
            assert!(sample.cpu_usage_pct.is_some());
        }
    }
}
