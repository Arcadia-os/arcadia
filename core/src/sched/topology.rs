//! CPU topology discovery.
//!
//! The orchestrator partitions the host into two disjoint sets:
//!
//! - **orchestrator CPUs** — one logical CPU per physical socket, reserved for
//!   housekeeping (PID 1 itself, audit log writer, supervisor, network seam).
//!   These CPUs run SCHED_OTHER threads.
//! - **compute CPUs** — every other logical CPU. vCPU worker threads land here
//!   under SCHED_FIFO with `sched_setaffinity` pinning.
//!
//! The split is computed at startup from sysfs/procfs and cached for the
//! lifetime of the daemon. Re-running it after hot-plug events is a future
//! problem — Arcadia explicitly targets bare-metal commodity hardware where
//! CPU hotplug is rare.
//!
//! This module only *parses*; it does not write affinity or cgroup files.
//!
//! ## Caching
//!
//! Topology is discovered once via [`cached`] and stashed in a process-wide
//! `OnceLock`. The first caller pays the sysfs/procfs read; everyone else gets
//! the cached value for free. CPU hotplug invalidation is intentionally not
//! handled — Arcadia targets bare-metal commodity hardware where hotplug is
//! rare, and a stale cache is cheaper than re-parsing per call.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use tracing::{debug, warn};

use crate::error::{Error, Result};

/// Process-wide cached topology. Populated lazily by [`cached`].
static CACHED: OnceLock<Topology> = OnceLock::new();

/// Default sysfs root. Override via [`discover_at`] in tests.
const SYSFS_CPU_ROOT: &str = "/sys/devices/system/cpu";

/// Result of a topology scan. `orchestrator_cpus ∩ compute_cpus = ∅`.
#[derive(Debug, Clone, Default)]
pub struct Topology {
    /// CPUs reserved for the daemon. Always non-empty on success.
    pub orchestrator_cpus: Vec<u32>,
    /// CPUs available for vCPU placement.
    pub compute_cpus:      Vec<u32>,
    /// Map `physical_id -> Vec<logical_cpu>` for socket-aware bookkeeping.
    pub sockets:           Vec<Socket>,
}

#[derive(Debug, Clone)]
pub struct Socket {
    pub physical_id: u32,
    pub logical_cpus: Vec<u32>,
}

/// Return the process-wide cached topology, discovering it on the first call.
///
/// Subsystems that just want "what compute CPUs are available" should use
/// [`compute_cpus`] / [`orchestrator_cpus`] rather than calling [`discover`]
/// directly — the cache means repeated callers don't re-parse sysfs.
pub fn cached() -> Result<&'static Topology> {
    if let Some(t) = CACHED.get() {
        return Ok(t);
    }
    let t = discover()?;
    // `set` races are fine — both racing threads computed the same answer.
    let _ = CACHED.set(t);
    Ok(CACHED.get().expect("cache populated above"))
}

/// Cached compute-CPU list. See [`Topology::compute_cpus`].
pub fn compute_cpus() -> Result<&'static [u32]> {
    Ok(&cached()?.compute_cpus)
}

/// Cached orchestrator-CPU list. See [`Topology::orchestrator_cpus`].
pub fn orchestrator_cpus() -> Result<&'static [u32]> {
    Ok(&cached()?.orchestrator_cpus)
}

/// Discover topology from the live system. Reads:
/// - `/sys/devices/system/cpu/cpu*/online` for each CPU's online flag (cpu0,
///   which is never hotpluggable on mainline kernels, has no `online` file and
///   is treated as online).
/// - `/proc/cpuinfo` for the `processor` ↔ `physical id` mapping.
///
/// Most callers should use [`cached`] instead; this entry point exists for
/// code paths that explicitly want a fresh scan.
pub fn discover() -> Result<Topology> {
    discover_at(Path::new(SYSFS_CPU_ROOT), Path::new("/proc/cpuinfo"))
}

/// Same as [`discover`] but rooted at caller-provided paths. The sysfs root
/// must contain `cpuN/` subdirectories with optional `online` files (matching
/// the real kernel layout). Unit tests use this with fixture directories.
pub fn discover_at(sysfs_cpu_root: &Path, cpuinfo_file: &Path) -> Result<Topology> {
    let online = scan_online_cpus(sysfs_cpu_root)?;
    let cpuinfo = fs::read_to_string(cpuinfo_file).map_err(|e| {
        Error::Sched(format!("read {}: {e}", cpuinfo_file.display()))
    })?;
    let sockets = parse_cpuinfo(&cpuinfo, &online);
    Ok(partition(sockets, &online))
}

/// Legacy entry point preserved for callers that already have an aggregate
/// `online` mask file (e.g. `/sys/devices/system/cpu/online`) and a cpuinfo
/// file. Used by older fixture-based tests.
#[allow(dead_code)]
pub fn discover_from(online_file: &Path, cpuinfo_file: &Path) -> Result<Topology> {
    let online = read_online_cpus(online_file)?;
    let cpuinfo = fs::read_to_string(cpuinfo_file).map_err(Error::from)?;
    let sockets = parse_cpuinfo(&cpuinfo, &online);
    Ok(partition(sockets, &online))
}

/// Walk `<sysfs_cpu_root>/cpu*/` and collect the online CPU indices.
///
/// Per-CPU `online` files are the authoritative source on modern kernels — the
/// aggregate `online` file is a derived view. A missing `cpuN/online` file is
/// interpreted as "online" because cpu0 is non-hotpluggable on most x86_64
/// kernels and therefore exposes no online flag. We *do* require that the
/// `cpuN/` directory itself exists (i.e. the CPU is at least present).
pub(crate) fn scan_online_cpus(sysfs_cpu_root: &Path) -> Result<Vec<u32>> {
    let read_dir = fs::read_dir(sysfs_cpu_root).map_err(|e| {
        Error::Sched(format!("read {}: {e}", sysfs_cpu_root.display()))
    })?;

    let mut online = Vec::new();
    for entry in read_dir {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                warn!(error = %e, "topology: skipping unreadable cpu* entry");
                continue;
            }
        };
        let name = entry.file_name();
        let name = match name.to_str() { Some(s) => s, None => continue };
        // Match `cpuN` where N parses as an integer. The sysfs directory also
        // contains `cpufreq`, `cpuidle`, etc. — those must not be treated as
        // logical CPUs.
        let Some(rest) = name.strip_prefix("cpu") else { continue };
        let Ok(idx) = rest.parse::<u32>() else { continue };

        let online_file = entry.path().join("online");
        match fs::read_to_string(&online_file) {
            Ok(flag) => {
                // The kernel writes '0' or '1' followed by a newline.
                match flag.trim() {
                    "1" => online.push(idx),
                    "0" => {} // offline — explicitly skip
                    other => {
                        warn!(cpu = idx, value = other, "topology: unexpected online flag");
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // No per-CPU file → cpu0-style non-hotpluggable. Treat as online.
                online.push(idx);
            }
            Err(e) => {
                warn!(cpu = idx, error = %e, "topology: read {} failed", online_file.display());
            }
        }
    }

    if online.is_empty() {
        return Err(Error::Sched(format!(
            "no online cpus found under {}",
            sysfs_cpu_root.display()
        )));
    }
    online.sort_unstable();
    online.dedup();
    Ok(online)
}

fn read_online_cpus(path: &Path) -> Result<Vec<u32>> {
    let raw = fs::read_to_string(path).map_err(|e| {
        Error::Sched(format!("read {}: {e}", path.display()))
    })?;
    parse_cpu_range(raw.trim())
}

/// Parse the comma-separated range list the kernel exposes:
/// `"0-3,6,8-11"` -> `[0, 1, 2, 3, 6, 8, 9, 10, 11]`.
pub(crate) fn parse_cpu_range(s: &str) -> Result<Vec<u32>> {
    let mut out = Vec::new();
    for part in s.split(',').filter(|p| !p.is_empty()) {
        if let Some((a, b)) = part.split_once('-') {
            let start: u32 = a.parse().map_err(|e| {
                Error::Sched(format!("parse cpu range start {a:?}: {e}"))
            })?;
            let end: u32 = b.parse().map_err(|e| {
                Error::Sched(format!("parse cpu range end {b:?}: {e}"))
            })?;
            if end < start {
                return Err(Error::Sched(format!("cpu range {part:?} is backwards")));
            }
            for cpu in start..=end { out.push(cpu); }
        } else {
            let cpu: u32 = part.parse().map_err(|e| {
                Error::Sched(format!("parse cpu {part:?}: {e}"))
            })?;
            out.push(cpu);
        }
    }
    Ok(out)
}

/// Parse `processor` and `physical id` records out of /proc/cpuinfo.
///
/// Treats CPUs not present in `online` as offline (excluded). Hosts without
/// `physical id` (containers, some VMs) get a single synthetic socket 0.
pub(crate) fn parse_cpuinfo(cpuinfo: &str, online: &[u32]) -> Vec<Socket> {
    let online_set: std::collections::BTreeSet<u32> = online.iter().copied().collect();
    let mut by_socket: std::collections::BTreeMap<u32, Vec<u32>> = Default::default();

    let mut cur_processor: Option<u32> = None;
    let mut cur_physical:  Option<u32> = None;
    let mut record_complete = false;

    for line in cpuinfo.lines() {
        if line.trim().is_empty() {
            if let Some(p) = cur_processor {
                if online_set.contains(&p) {
                    let socket = cur_physical.unwrap_or(0);
                    by_socket.entry(socket).or_default().push(p);
                }
            }
            cur_processor = None;
            cur_physical  = None;
            record_complete = false;
            continue;
        }
        let Some((key, val)) = line.split_once(':') else { continue };
        let key = key.trim();
        let val = val.trim();
        match key {
            "processor"  => cur_processor = val.parse().ok(),
            "physical id" => cur_physical = val.parse().ok(),
            _ => {}
        }
        record_complete = true;
    }
    // Flush trailing record (cpuinfo doesn't always end with a blank line).
    if record_complete {
        if let Some(p) = cur_processor {
            if online_set.contains(&p) {
                let socket = cur_physical.unwrap_or(0);
                by_socket.entry(socket).or_default().push(p);
            }
        }
    }

    by_socket
        .into_iter()
        .map(|(physical_id, mut logical_cpus)| {
            logical_cpus.sort_unstable();
            logical_cpus.dedup();
            Socket { physical_id, logical_cpus }
        })
        .collect()
}

/// Carve out orchestrator vs compute CPU sets from a socket list.
///
/// Rule: take the **lowest-numbered** logical CPU on every socket as
/// orchestrator. The rest of that socket joins `compute_cpus`. This matches
/// what `isolcpus` admins do by hand for low-jitter workloads.
fn partition(sockets: Vec<Socket>, online: &[u32]) -> Topology {
    if sockets.is_empty() {
        // No /proc/cpuinfo parse worked — synthesise a single socket from the
        // online mask and warn loudly.
        warn!("topology: no sockets parsed; falling back to single synthetic socket");
        let mut all: Vec<u32> = online.to_vec();
        all.sort_unstable();
        all.dedup();
        let mut orch = Vec::new();
        let mut comp = Vec::new();
        if let Some(&first) = all.first() {
            orch.push(first);
            comp.extend(all.iter().skip(1).copied());
        }
        return Topology {
            orchestrator_cpus: orch,
            compute_cpus:      comp,
            sockets:           vec![Socket { physical_id: 0, logical_cpus: all }],
        };
    }

    let mut orchestrator = Vec::new();
    let mut compute      = Vec::new();
    for s in &sockets {
        if let Some((&head, tail)) = s.logical_cpus.split_first() {
            orchestrator.push(head);
            compute.extend(tail.iter().copied());
        }
    }
    orchestrator.sort_unstable();
    orchestrator.dedup();
    compute.sort_unstable();
    compute.dedup();

    // Last-ditch safety: if a 1-CPU host gives us an empty compute set, share
    // the only CPU. This makes --userspace work on tiny CI runners.
    if compute.is_empty() && !orchestrator.is_empty() {
        warn!(
            cpu = orchestrator[0],
            "topology: only one online CPU; sharing it between orchestrator and compute"
        );
        compute = orchestrator.clone();
    }

    debug!(?orchestrator, ?compute, "topology partitioned");
    Topology { orchestrator_cpus: orchestrator, compute_cpus: compute, sockets }
}

/// Convenience: the path each CPU's `online` flag lives at.
#[allow(dead_code)]
pub(crate) fn cpu_online_path(cpu: u32) -> PathBuf {
    PathBuf::from(format!("/sys/devices/system/cpu/cpu{cpu}/online"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn parses_kernel_range_list() {
        assert_eq!(parse_cpu_range("0-3").unwrap(), vec![0, 1, 2, 3]);
        assert_eq!(parse_cpu_range("0-3,6,8-9").unwrap(), vec![0, 1, 2, 3, 6, 8, 9]);
        assert_eq!(parse_cpu_range("7").unwrap(), vec![7]);
        assert!(parse_cpu_range("5-2").is_err());
        assert!(parse_cpu_range("abc").is_err());
    }

    #[test]
    fn partitions_single_socket() {
        let online = vec![0u32, 1, 2, 3];
        let cpuinfo = (0..4)
            .map(|p| format!("processor : {p}\nphysical id : 0\n\n"))
            .collect::<String>();
        let sockets = parse_cpuinfo(&cpuinfo, &online);
        let topo = partition(sockets, &online);
        assert_eq!(topo.orchestrator_cpus, vec![0]);
        assert_eq!(topo.compute_cpus, vec![1, 2, 3]);
        assert_eq!(topo.sockets.len(), 1);
    }

    #[test]
    fn partitions_two_sockets() {
        let online = vec![0u32, 1, 2, 3, 4, 5, 6, 7];
        let mut text = String::new();
        for p in 0..4 {
            text.push_str(&format!("processor : {p}\nphysical id : 0\n\n"));
        }
        for p in 4..8 {
            text.push_str(&format!("processor : {p}\nphysical id : 1\n\n"));
        }
        let sockets = parse_cpuinfo(&text, &online);
        let topo = partition(sockets, &online);
        assert_eq!(topo.orchestrator_cpus, vec![0, 4]);
        assert_eq!(topo.compute_cpus, vec![1, 2, 3, 5, 6, 7]);
        assert_eq!(topo.sockets.len(), 2);
    }

    #[test]
    fn discover_from_fixture_files() {
        let mut online = NamedTempFile::new().unwrap();
        writeln!(online, "0-3").unwrap();
        let mut cpuinfo = NamedTempFile::new().unwrap();
        for p in 0..4 {
            writeln!(cpuinfo, "processor : {p}").unwrap();
            writeln!(cpuinfo, "physical id : 0").unwrap();
            writeln!(cpuinfo).unwrap();
        }
        let topo = discover_from(online.path(), cpuinfo.path()).unwrap();
        assert_eq!(topo.orchestrator_cpus, vec![0]);
        assert_eq!(topo.compute_cpus, vec![1, 2, 3]);
    }

    #[test]
    fn single_cpu_host_shares_safely() {
        let online = vec![0u32];
        let cpuinfo = "processor : 0\nphysical id : 0\n\n";
        let sockets = parse_cpuinfo(cpuinfo, &online);
        let topo = partition(sockets, &online);
        assert_eq!(topo.orchestrator_cpus, vec![0]);
        assert_eq!(topo.compute_cpus, vec![0]);
    }

    #[test]
    fn scan_online_cpus_treats_missing_flag_as_online() {
        // Mirror the real kernel layout: cpu0 has no `online` file (non-
        // hotpluggable), cpu1..3 have `online` = 1, cpu4 is explicitly offline.
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("cpu0")).unwrap();
        for cpu in 1..=3 {
            let dir = root.path().join(format!("cpu{cpu}"));
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("online"), "1\n").unwrap();
        }
        let cpu4 = root.path().join("cpu4");
        std::fs::create_dir(&cpu4).unwrap();
        std::fs::write(cpu4.join("online"), "0\n").unwrap();
        // Decoy directories that must NOT be parsed as CPUs.
        std::fs::create_dir(root.path().join("cpufreq")).unwrap();
        std::fs::create_dir(root.path().join("cpuidle")).unwrap();

        let online = scan_online_cpus(root.path()).unwrap();
        assert_eq!(online, vec![0, 1, 2, 3]);
    }

    #[test]
    fn discover_at_partitions_per_cpu_sysfs() {
        // End-to-end: fixture sysfs root + matching cpuinfo → expected split.
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("cpu0")).unwrap();
        for cpu in 1..=3 {
            let dir = root.path().join(format!("cpu{cpu}"));
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("online"), "1\n").unwrap();
        }
        let mut cpuinfo = NamedTempFile::new().unwrap();
        for p in 0..4 {
            writeln!(cpuinfo, "processor : {p}").unwrap();
            writeln!(cpuinfo, "physical id : 0").unwrap();
            writeln!(cpuinfo).unwrap();
        }
        let topo = discover_at(root.path(), cpuinfo.path()).unwrap();
        assert_eq!(topo.orchestrator_cpus, vec![0]);
        assert_eq!(topo.compute_cpus, vec![1, 2, 3]);
    }

    #[test]
    fn scan_online_cpus_errors_when_empty() {
        let root = tempfile::tempdir().unwrap();
        let r = scan_online_cpus(root.path());
        assert!(matches!(r, Err(Error::Sched(_))));
    }

    #[test]
    fn missing_physical_id_collapses_to_socket_zero() {
        // Containers / some VMs strip "physical id"; we should still produce a
        // sane topology rather than failing.
        let online = vec![0u32, 1];
        let cpuinfo = "processor : 0\n\nprocessor : 1\n\n";
        let sockets = parse_cpuinfo(cpuinfo, &online);
        let topo = partition(sockets, &online);
        assert_eq!(topo.sockets.len(), 1);
        assert_eq!(topo.orchestrator_cpus, vec![0]);
        assert_eq!(topo.compute_cpus, vec![1]);
    }
}
