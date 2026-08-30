//! vCPU thread placement (Phase 4).
//!
//! Once a hypervisor is running, its vCPU threads are ordinary OS threads that
//! the kernel is free to migrate onto any CPU — including the ones reserved for
//! the orchestrator's housekeeping. That destroys the latency isolation the
//! [`crate::sched`] bootstrap set up. This module pins each vCPU thread onto a
//! dedicated compute CPU and promotes it to `SCHED_FIFO`, closing the loop
//! between "we reserved these CPUs" and "the guest actually runs on them".
//!
//! ## How we find vCPU threads
//!
//! Cloud Hypervisor names its vCPU threads `vcpu0`, `vcpu1`, … We read
//! `/proc/<pid>/task/*/comm` and match that prefix. Parsing `comm` (rather than
//! the REST `vm.info`) keeps placement independent of the API version and works
//! for any hypervisor that follows the same naming convention.
//!
//! ## Assignment policy
//!
//! vCPUs are laid out round-robin across the compute CPU set from the cached
//! [`sched::Plan`]. With N compute CPUs and M vCPUs, vCPU `i` lands on compute
//! CPU `i % N`. When M > N the guest is oversubscribed and we log it — the
//! operator asked for more vCPUs than dedicated cores, which is legal but
//! defeats strict isolation.

use tracing::{info, warn};

use super::VmId;
use crate::error::{Error, Result};
use crate::sched;

/// One vCPU→CPU→tid binding decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    /// vCPU index as named by the hypervisor (`vcpu0` → 0).
    pub vcpu: u32,
    /// Kernel thread id of that vCPU thread.
    pub tid:  i32,
    /// Compute CPU the vCPU is pinned to.
    pub cpu:  u32,
}

/// Outcome of placing one VM's vCPU threads.
#[derive(Debug, Default)]
pub struct PlacementReport {
    /// The bindings applied, in vcpu order.
    pub bindings:  Vec<Binding>,
    /// How many of the bindings were promoted to SCHED_FIFO (the rest stayed
    /// SCHED_OTHER because the process lacked `CAP_SYS_NICE`).
    pub fifo_count: usize,
}

/// Pin and promote the vCPU threads of the hypervisor process `pid` for `vm`.
///
/// Reads the compute CPU set + FIFO priority from the cached [`sched::Plan`]. If
/// no plan is cached (bootstrap hasn't run — e.g. a unit test), placement is a
/// no-op returning an empty report rather than an error, so callers don't have
/// to special-case it.
///
/// # Errors
/// [`Error::Kvm`] if the process's task directory can't be read, or
/// [`Error::Sched`] propagated from a pin/promote syscall that failed for a
/// reason other than missing privilege.
pub fn place_vcpus(vm: VmId, pid: u32) -> Result<PlacementReport> {
    let Some(plan) = sched::plan() else {
        warn!(vm = vm.0, "no sched plan cached; skipping vCPU placement");
        return Ok(PlacementReport::default());
    };
    if plan.compute_cpus.is_empty() {
        warn!(vm = vm.0, "sched plan has no compute CPUs; skipping vCPU placement");
        return Ok(PlacementReport::default());
    }

    let mut vcpus = discover_vcpu_threads(pid)?;
    vcpus.sort_unstable_by_key(|(idx, _)| *idx);
    if vcpus.is_empty() {
        warn!(vm = vm.0, pid, "no vcpu* threads found for hypervisor; nothing to place");
        return Ok(PlacementReport::default());
    }

    let n = plan.compute_cpus.len();
    if vcpus.len() > n {
        warn!(
            vm = vm.0,
            vcpus = vcpus.len(),
            compute_cpus = n,
            "guest oversubscribed: more vCPUs than dedicated compute CPUs; pinning round-robin"
        );
    }

    let mut report = PlacementReport::default();
    for (vcpu, tid) in vcpus {
        let cpu = plan.compute_cpus[(vcpu as usize) % n];
        sched::pin_thread(tid, cpu)?;
        let promoted = sched::promote_thread_to_fifo(tid, plan.vcpu_rt_priority)?;
        if promoted {
            report.fifo_count += 1;
        }
        report.bindings.push(Binding { vcpu, tid, cpu });
    }

    info!(
        vm = vm.0,
        pid,
        placed = report.bindings.len(),
        fifo = report.fifo_count,
        "vCPU threads pinned to compute CPUs"
    );
    Ok(report)
}

/// Read `/proc/<pid>/task/*/comm` and return `(vcpu_index, tid)` for every
/// thread whose comm matches `vcpu<N>`.
#[cfg(target_os = "linux")]
fn discover_vcpu_threads(pid: u32) -> Result<Vec<(u32, i32)>> {
    let task_dir = format!("/proc/{pid}/task");
    let entries = std::fs::read_dir(&task_dir)
        .map_err(|e| Error::Kvm(format!("read {task_dir}: {e}")))?;

    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| Error::Kvm(format!("iterate {task_dir}: {e}")))?;
        let Ok(tid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let comm_path = entry.path().join("comm");
        // A thread can exit between read_dir and here; a missing comm is not an
        // error, just a thread that's gone.
        let Ok(comm) = std::fs::read_to_string(&comm_path) else { continue };
        if let Some(idx) = parse_vcpu_comm(comm.trim()) {
            out.push((idx, tid));
        }
    }
    Ok(out)
}

#[cfg(not(target_os = "linux"))]
fn discover_vcpu_threads(_pid: u32) -> Result<Vec<(u32, i32)>> {
    // No procfs elsewhere; placement is a Linux-only concern.
    Ok(Vec::new())
}

/// Parse a `vcpu<N>` thread name into its index. Returns `None` for any other
/// thread name (the hypervisor's main/API/signal threads).
fn parse_vcpu_comm(comm: &str) -> Option<u32> {
    comm.strip_prefix("vcpu").and_then(|n| n.parse::<u32>().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vcpu_thread_names() {
        assert_eq!(parse_vcpu_comm("vcpu0"), Some(0));
        assert_eq!(parse_vcpu_comm("vcpu15"), Some(15));
    }

    #[test]
    fn ignores_non_vcpu_threads() {
        assert_eq!(parse_vcpu_comm("cloud-hypervis"), None);
        assert_eq!(parse_vcpu_comm("vmm"), None);
        assert_eq!(parse_vcpu_comm("vcpu"), None); // no index
        assert_eq!(parse_vcpu_comm("vcpux"), None); // non-numeric
        assert_eq!(parse_vcpu_comm("virtio-vsock"), None);
    }

    /// Placement with no cached plan is a no-op, not an error — unit tests and
    /// pre-bootstrap callers rely on this.
    #[test]
    fn no_plan_is_a_noop() {
        // `sched::plan()` is None in the unit-test process (bootstrap not run),
        // so this must return an empty report regardless of pid.
        if sched::plan().is_none() {
            let report = place_vcpus(VmId(1), std::process::id()).unwrap();
            assert!(report.bindings.is_empty());
            assert_eq!(report.fifo_count, 0);
        }
    }
}
