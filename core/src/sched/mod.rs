//! Ring 0 CPU scheduling: cgroup v2 + `sched_setaffinity` + SCHED_FIFO.
//!
//! The Month-2 deliverable lives here. Three jobs:
//!
//! 1. Stand up an `arcadia.slice` cgroup v2 unit owning the compute CPU set.
//! 2. Pin each vCPU worker thread to a dedicated CPU via `sched_setaffinity`.
//! 3. Promote those threads to `SCHED_FIFO` so housekeeping can't preempt them.
//!
//! Why this design — we picked cgroup v2 over a custom Rust-for-Linux scheduler
//! because v2 already carries `cpuset`, `cpu`, `memory`, *and* `net_cls` under
//! the same unified hierarchy. That means Month-3's egress lockdown (Partner
//! 2's smoltcp + firewall) reuses the same slice path without redesign.
//!
//! ## Failure policy
//!
//! Every function returns `Result<_>`. The caller — typically [`bootstrap`] —
//! decides loud-vs-quiet. PID-1 mode treats any cgroup write failure as fatal;
//! `--userspace` mode logs and degrades. The split is centralised in
//! [`bootstrap`] so subsystems don't each invent their own policy.
//!
//! ## Subsystem layout
//!
//! - [`cgroup`]: parse `/proc/mounts`, create the slice, write controllers.
//! - [`topology`]: split logical CPUs into orchestrator vs compute sets.
//! - [`pin_current_thread`] / [`try_promote_to_fifo`]: per-thread placement.
//! - [`bench`]: real wake-from-condvar latency p50/p99 microbench.
//! - [`Plan`]: the cached, immutable result of [`bootstrap`].

use std::sync::OnceLock;
use std::time::Instant;

use tracing::{info, warn};

use crate::{config::SchedConfig, error::{Error, Result}, metrics};

pub mod bench;
pub mod cgroup;
pub mod topology;

/// Immutable snapshot of what `bootstrap` decided. Stored in a `OnceLock` so
/// downstream subsystems (KVM placement, IPC dispatch) can read it without
/// threading the plan through every function signature.
#[derive(Debug, Clone)]
pub struct Plan {
    pub slice_name:        String,
    pub orchestrator_cpus: Vec<u32>,
    pub compute_cpus:      Vec<u32>,
    pub vcpu_rt_priority:  i32,
    /// `true` if the cgroup v2 hierarchy was found and writes succeeded. In
    /// `--userspace` mode this can be `false` and the daemon still runs —
    /// pinning + FIFO promotion are independent of cgroup membership.
    pub cgroup_active:     bool,
}

static PLAN: OnceLock<Plan> = OnceLock::new();

/// Read the cached plan, if `bootstrap` has run. Returns `None` in tests or
/// before bootstrap completes.
pub fn plan() -> Option<&'static Plan> { PLAN.get() }

/// Validate config, discover topology, set up the cgroup hierarchy, and stash
/// the result for later use.
///
/// `userspace` controls the failure policy:
/// - `false` (PID 1): any cgroup error returns `Error::Sched` and aborts boot.
/// - `true` (dev / CI): cgroup errors log and continue with `cgroup_active=false`.
pub fn bootstrap(cfg: &SchedConfig, userspace: bool) -> Result<()> {
    // Initialise metrics early so any subsystem started under bootstrap can
    // record into them. `init` is idempotent.
    metrics::init();

    // SCHED_FIFO priority must land in the kernel's `[1, 99]` band. We check
    // *before* touching cgroups so a typo in daemon.toml fails fast.
    if !(1..=99).contains(&cfg.vcpu_rt_priority) {
        return Err(Error::Sched(format!(
            "vcpu_rt_priority {} out of SCHED_FIFO range [1, 99]",
            cfg.vcpu_rt_priority
        )));
    }

    // Resolve CPU sets. When daemon.toml leaves `compute_cpus` empty (the
    // default — see decision log in KERNEL_ROADMAP), we discover from sysfs.
    let (orchestrator_cpus, compute_cpus) = resolve_cpu_sets(cfg)?;

    let cgroup_active = match install_cgroup(cfg, &compute_cpus) {
        Ok(()) => true,
        Err(e) if userspace => {
            warn!(error = %e, "cgroup install failed; continuing in userspace mode without cgroup membership");
            false
        }
        Err(e) => return Err(e),
    };

    let plan = Plan {
        slice_name:        cfg.slice_name.clone(),
        orchestrator_cpus: orchestrator_cpus.clone(),
        compute_cpus:      compute_cpus.clone(),
        vcpu_rt_priority:  cfg.vcpu_rt_priority,
        cgroup_active,
    };
    // `set` returns Err if already initialised — that only happens in tests
    // that call bootstrap twice. Silently overwrite-by-leak isn't worth the
    // unsafe; the second caller just sees the first plan, which is fine.
    let _ = PLAN.set(plan);

    info!(
        slice = %cfg.slice_name,
        ?orchestrator_cpus,
        ?compute_cpus,
        cgroup_active,
        "sched bootstrap complete"
    );
    Ok(())
}

fn resolve_cpu_sets(cfg: &SchedConfig) -> Result<(Vec<u32>, Vec<u32>)> {
    if !cfg.compute_cpus.is_empty() {
        // Operator pinned a CPU layout in daemon.toml. Trust it but sanity-check
        // that orchestrator/compute are disjoint.
        let intersect: Vec<u32> = cfg
            .orchestrator_cpus
            .iter()
            .copied()
            .filter(|c| cfg.compute_cpus.contains(c))
            .collect();
        if !intersect.is_empty() {
            return Err(Error::Sched(format!(
                "orchestrator and compute cpu sets overlap on {intersect:?}"
            )));
        }
        return Ok((cfg.orchestrator_cpus.clone(), cfg.compute_cpus.clone()));
    }

    // No operator hint — discover from sysfs/procfs. Going through the cache
    // means bench/KVM placement callers later in the boot path don't re-parse
    // sysfs to answer the same question.
    let topo = topology::cached()?;
    Ok((topo.orchestrator_cpus.clone(), topo.compute_cpus.clone()))
}

fn install_cgroup(cfg: &SchedConfig, compute_cpus: &[u32]) -> Result<()> {
    let cg = cgroup::detect()?;
    let slice = cgroup::ensure_slice(&cg, &cfg.slice_name)?;
    cgroup::set_cpus(&slice, compute_cpus)?;
    // Cap weight at 100 (the kernel default) for now — Mike's expected load
    // model has Arcadia as the only workload on these CPUs. We'll lower it
    // once shared-tenancy lands.
    cgroup::set_cpu_weight(&slice, 100)?;
    Ok(())
}

/// Pin the calling thread to a single CPU. Used by vCPU worker threads.
pub fn pin_current_thread(cpu: u32) -> Result<()> { pin_thread(0, cpu) }

/// Pin an arbitrary thread (by kernel tid) to a single CPU.
///
/// `tid` of `0` targets the calling thread; a non-zero tid targets another
/// thread — the mechanism [`crate::kvm::placement`] uses to pin a hypervisor's
/// vCPU threads, which live in a different process. `sched_setaffinity` works
/// cross-process as long as the caller has permission (PID 1 always does).
pub fn pin_thread(tid: i32, cpu: u32) -> Result<()> {
    use nix::sched::{CpuSet, sched_setaffinity};
    use nix::unistd::Pid;

    let mut set = CpuSet::new();
    set.set(cpu as usize).map_err(Error::from)?;
    sched_setaffinity(Pid::from_raw(tid), &set).map_err(Error::from)?;
    Ok(())
}

/// Promote the calling thread to SCHED_FIFO at `priority` (1–99).
///
/// Best-effort: returns `Ok(false)` when the process lacks `CAP_SYS_NICE` so
/// the dev path keeps working without root. `Ok(true)` means promotion stuck.
///
/// On non-Linux targets this is a compile-time no-op returning `Ok(false)`.
#[cfg(target_os = "linux")]
pub fn try_promote_to_fifo(priority: i32) -> Result<bool> { promote_thread_to_fifo(0, priority) }

#[cfg(not(target_os = "linux"))]
pub fn try_promote_to_fifo(_priority: i32) -> Result<bool> { Ok(false) }

/// Promote an arbitrary thread (by kernel tid) to SCHED_FIFO at `priority`.
///
/// `tid` of `0` targets the calling thread; a non-zero tid targets another
/// thread, which is how [`crate::kvm::placement`] promotes a hypervisor's vCPU
/// threads. Same best-effort `EPERM` → `Ok(false)` contract as
/// [`try_promote_to_fifo`].
#[cfg(target_os = "linux")]
pub fn promote_thread_to_fifo(tid: i32, priority: i32) -> Result<bool> {
    if !(1..=99).contains(&priority) {
        return Err(Error::Sched(format!(
            "SCHED_FIFO priority {priority} out of [1, 99]"
        )));
    }

    // `sched_param` is a `repr(C)` struct in libc; populating `sched_priority`
    // and zeroing the rest matches the kernel ABI.
    let mut param: libc::sched_param = unsafe { std::mem::zeroed() };
    param.sched_priority = priority;

    // SAFETY: `sched_setscheduler` is a pure syscall wrapper. The `&param`
    // pointer must outlive the call (it does — it's stack-local), and `tid`
    // names the target thread (0 = calling thread). No aliasing concerns.
    let t0 = Instant::now();
    let rc = unsafe { libc::sched_setscheduler(tid, libc::SCHED_FIFO, &param) };
    let elapsed_us = t0.elapsed().as_micros() as f64;
    if let Some(m) = metrics::metrics() {
        m.sched.fifo_promotion_us.observe(elapsed_us);
    }
    if rc == 0 {
        if let Some(m) = metrics::metrics() {
            m.sched.fifo_threads.inc();
        }
        return Ok(true);
    }

    // SAFETY: `__errno_location` returns a thread-local pointer that's always
    // valid for the lifetime of the thread.
    let errno = unsafe { *libc::__errno_location() };
    match errno {
        libc::EPERM => {
            warn!(priority, tid, "SCHED_FIFO promotion denied (need CAP_SYS_NICE); continuing as SCHED_OTHER");
            Ok(false)
        }
        _ => Err(Error::Sched(format!(
            "sched_setscheduler(SCHED_FIFO, {priority}) on tid={tid} failed: errno={errno}"
        ))),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn promote_thread_to_fifo(_tid: i32, _priority: i32) -> Result<bool> { Ok(false) }

/// Report the current thread's scheduling policy. Mostly useful in tests and
/// the bench output. Returns the raw `int` policy value from `sched_getscheduler`.
#[cfg(target_os = "linux")]
pub fn current_policy() -> Result<i32> {
    // SAFETY: `sched_getscheduler(0)` queries the calling thread; no pointer
    // arguments and no allocation. Cannot violate any safety invariant.
    let rc = unsafe { libc::sched_getscheduler(0) };
    if rc < 0 {
        // SAFETY: see try_promote_to_fifo's errno usage.
        let errno = unsafe { *libc::__errno_location() };
        return Err(Error::Sched(format!("sched_getscheduler: errno={errno}")));
    }
    Ok(rc)
}

#[cfg(not(target_os = "linux"))]
pub fn current_policy() -> Result<i32> { Ok(0) }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SchedConfig;

    #[test]
    fn invalid_priority_rejected() {
        let cfg = SchedConfig { vcpu_rt_priority: 0, ..SchedConfig::default() };
        assert!(bootstrap(&cfg, true).is_err());
        let cfg = SchedConfig { vcpu_rt_priority: 100, ..SchedConfig::default() };
        assert!(bootstrap(&cfg, true).is_err());
    }

    #[test]
    fn overlapping_sets_rejected() {
        let cfg = SchedConfig {
            orchestrator_cpus: vec![0, 1],
            compute_cpus:      vec![1, 2],
            ..SchedConfig::default()
        };
        let r = resolve_cpu_sets(&cfg);
        assert!(matches!(r, Err(Error::Sched(_))));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn promotion_returns_false_without_caps() {
        // CI runs as a normal user. We don't assert the exact return — only
        // that the call doesn't error out: it either succeeds (CI as root) or
        // returns Ok(false). Anything else is a real bug.
        let r = try_promote_to_fifo(50).unwrap();
        // Best-effort assertion: policy reads back as either SCHED_FIFO or
        // SCHED_OTHER, never garbage.
        let policy = current_policy().unwrap();
        if r {
            assert_eq!(policy, libc::SCHED_FIFO);
        } else {
            assert!(matches!(policy, libc::SCHED_OTHER | libc::SCHED_BATCH | libc::SCHED_IDLE));
        }
    }

    /// Integration smoke for Phase 1.5: spawn a fresh thread, promote *that*
    /// thread, and confirm `sched_getscheduler` reflects the change without
    /// disturbing the test runner's main thread. Tagged `#[ignore]` so CI
    /// without `CAP_SYS_NICE` doesn't fail the unit run; invoke manually with
    /// `cargo test -- --ignored fifo_spawned_thread_smoke`.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore]
    fn fifo_spawned_thread_smoke() {
        use std::sync::mpsc;
        use std::thread;

        let (tx, rx) = mpsc::channel::<(bool, i32)>();
        let handle = thread::Builder::new()
            .name("sched-fifo-smoke".into())
            .spawn(move || {
                let promoted = try_promote_to_fifo(50).expect("try_promote_to_fifo errored");
                let policy   = current_policy().expect("sched_getscheduler errored");
                tx.send((promoted, policy)).unwrap();
            })
            .expect("spawn smoke thread");
        handle.join().expect("smoke thread panicked");

        let (promoted, policy) = rx.recv().expect("smoke thread didn't report");
        if promoted {
            // Root or CAP_SYS_NICE present — kernel must report the worker as FIFO.
            assert_eq!(policy, libc::SCHED_FIFO,
                "promoted=true but policy={policy} (expected SCHED_FIFO={})",
                libc::SCHED_FIFO);
        } else {
            // Unprivileged path — policy must remain on a non-RT class.
            assert!(matches!(policy, libc::SCHED_OTHER | libc::SCHED_BATCH | libc::SCHED_IDLE),
                "promoted=false but policy={policy}");
        }
    }
}
