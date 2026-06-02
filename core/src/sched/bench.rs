//! Scheduler microbenchmark: wake-from-condvar latency under N pinned workers.
//!
//! Methodology — for each arm (baseline / arcadia):
//! 1. Spawn `workers` worker threads. Arcadia arm pins each to a distinct
//!    compute CPU and promotes to SCHED_FIFO (best-effort). Baseline does
//!    neither, modelling a vanilla server workload.
//! 2. Each worker owns a private `WakePair` (mutex + condvar + last-wake slot).
//! 3. Main thread loops `iterations` times. Per iteration it picks a worker
//!    round-robin, records `t0`, notifies the pair, and spins waiting for the
//!    worker to publish `t1`. The delta is appended to the per-worker sample
//!    vector.
//! 4. Per-worker and aggregate (all samples merged) percentiles are reported.
//!
//! Why round-robin rather than fan-out: we want **wake-from-cv latency per
//! thread**, not throughput. Notifying all workers at once would conflate the
//! kernel's wake-up-many path with single-thread RT scheduling, which is the
//! number Mike's report cares about for vCPU latency.
//!
//! Why per-worker samples too: a single SCHED_FIFO worker with the rest as
//! SCHED_OTHER would hide tail problems if we only reported aggregate p99.
//! Per-worker output lets the reader spot a single bad CPU (cache/NUMA).
//!
//! Run with: `arcadia-init bench sched --iterations 100000 --workers 4`.

use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Instant;

use tracing::{info, warn};

use crate::sched::{self, topology};

/// Entry point invoked by the `bench sched` subcommand.
pub async fn run(iterations: u64, workers: u32) -> anyhow::Result<()> {
    if iterations == 0 {
        anyhow::bail!("bench sched: iterations must be > 0");
    }
    if workers == 0 {
        anyhow::bail!("bench sched: workers must be > 0");
    }
    tokio::task::spawn_blocking(move || run_blocking(iterations, workers))
        .await
        .map_err(|e| anyhow::anyhow!("bench task join: {e}"))?
}

fn run_blocking(iterations: u64, workers: u32) -> anyhow::Result<()> {
    // Resolve the set of compute CPUs we'll pin to. Prefer the cached plan
    // from `bootstrap`; fall back to live topology discovery so
    // `cargo run -- bench sched` works without a full daemon boot.
    let compute_cpus = pick_compute_cpus(workers);

    info!(
        iterations,
        workers,
        compute_cpus = ?compute_cpus,
        "sched bench: starting wake-from-condvar microbench"
    );

    let baseline = measure(BenchArm {
        label:      "baseline",
        pin_cpus:   None,
        fifo_prio:  None,
        iterations,
        workers,
    })?;
    print_summary(&baseline);

    let arcadia = measure(BenchArm {
        label:      "arcadia",
        pin_cpus:   Some(compute_cpus),
        fifo_prio:  Some(sched::plan().map(|p| p.vcpu_rt_priority).unwrap_or(50)),
        iterations,
        workers,
    })?;
    print_summary(&arcadia);

    print_comparison(&baseline, &arcadia);
    Ok(())
}

/// Resolve the compute CPU list. Length is capped to `workers`; if the host
/// has fewer compute CPUs than workers, CPUs are reused round-robin (and we
/// warn — the operator probably wanted `--workers` lower).
fn pick_compute_cpus(workers: u32) -> Vec<u32> {
    let all: Vec<u32> = if let Some(plan) = sched::plan() {
        plan.compute_cpus.clone()
    } else {
        match topology::compute_cpus() {
            Ok(cpus) => cpus.to_vec(),
            Err(e) => {
                warn!(error = %e, "bench: topology discovery failed; running unpinned");
                Vec::new()
            }
        }
    };

    if all.is_empty() {
        return Vec::new();
    }
    if (all.len() as u32) < workers {
        warn!(
            workers,
            available = all.len(),
            "bench: fewer compute CPUs than workers; reusing CPUs round-robin"
        );
    }
    (0..workers).map(|i| all[(i as usize) % all.len()]).collect()
}

struct BenchArm {
    label:      &'static str,
    pin_cpus:   Option<Vec<u32>>,
    fifo_prio:  Option<i32>,
    iterations: u64,
    workers:    u32,
}

#[derive(Debug)]
struct Summary {
    label:      &'static str,
    workers:    u32,
    /// Per-worker sample vectors (nanoseconds). `per_worker.len() == workers`.
    per_worker: Vec<Vec<u64>>,
    /// `(fifo_active, pinned_to)` reported by each worker after setup.
    statuses:   Vec<WorkerStatus>,
}

/// Per-worker rendezvous. The worker waits on the condvar; the main thread
/// bumps the generation and notifies. The worker publishes its wake timestamp
/// to `last_wake` so the main thread can read it without re-acquiring `mtx`.
struct WakePair {
    mtx:       Mutex<WakeState>,
    cv:        Condvar,
    last_wake: Mutex<Option<Instant>>,
}

#[derive(Default)]
struct WakeState {
    generation: u64,
    stop:       bool,
}

fn measure(arm: BenchArm) -> anyhow::Result<Summary> {
    let pairs: Vec<Arc<WakePair>> = (0..arm.workers)
        .map(|_| Arc::new(WakePair {
            mtx:       Mutex::new(WakeState::default()),
            cv:        Condvar::new(),
            last_wake: Mutex::new(None),
        }))
        .collect();

    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<WorkerStatus>(arm.workers as usize);
    let mut handles = Vec::with_capacity(arm.workers as usize);
    for (idx, pair) in pairs.iter().enumerate() {
        let pair = Arc::clone(pair);
        let tx = ready_tx.clone();
        let pin_cpu = arm.pin_cpus.as_ref().and_then(|v| v.get(idx).copied());
        let fifo_prio = arm.fifo_prio;
        let label = arm.label;
        let handle = thread::Builder::new()
            .name(format!("bench-{label}-{idx}"))
            .spawn(move || worker_loop(pair, pin_cpu, fifo_prio, tx))?;
        handles.push(handle);
    }
    drop(ready_tx);

    let mut statuses = Vec::with_capacity(arm.workers as usize);
    for _ in 0..arm.workers {
        let st = ready_rx
            .recv()
            .map_err(|e| anyhow::anyhow!("worker setup hung: {e}"))?;
        statuses.push(st);
    }

    // Warm the cache: cycle each worker enough times that allocation, page
    // faults, and scheduler bookkeeping don't pollute the measured samples.
    for _ in 0..1024 {
        for pair in &pairs {
            wake_once(pair);
            // Drain last_wake so the warm phase doesn't leak ghost timestamps.
            let _ = pair.last_wake.lock().unwrap().take();
        }
    }

    let mut per_worker = vec![Vec::with_capacity(arm.iterations as usize); arm.workers as usize];
    for i in 0..arm.iterations {
        let w = (i % arm.workers as u64) as usize;
        let pair = &pairs[w];
        let t0 = Instant::now();
        wake_once(pair);

        // Tight spin on the publish slot. A condvar back-channel would itself
        // be measured; the spin is bounded by the actual wake latency.
        let t1 = loop {
            if let Some(t) = pair.last_wake.lock().unwrap().take() {
                break t;
            }
            std::hint::spin_loop();
        };
        per_worker[w].push(t1.duration_since(t0).as_nanos() as u64);
    }

    // Tear down workers.
    for pair in &pairs {
        let mut st = pair.mtx.lock().unwrap();
        st.stop = true;
        st.generation += 1;
        pair.cv.notify_one();
    }
    for handle in handles {
        handle.join().map_err(|_| anyhow::anyhow!("bench worker panicked"))?;
    }

    Ok(Summary {
        label:   arm.label,
        workers: arm.workers,
        per_worker,
        statuses,
    })
}

#[derive(Debug, Clone, Copy)]
struct WorkerStatus {
    fifo_active: bool,
    pinned_to:   Option<u32>,
}

fn worker_loop(
    pair: Arc<WakePair>,
    pin_cpu: Option<u32>,
    fifo_prio: Option<i32>,
    ready: std::sync::mpsc::SyncSender<WorkerStatus>,
) {
    let mut pinned_to = None;
    if let Some(cpu) = pin_cpu {
        match sched::pin_current_thread(cpu) {
            Ok(()) => pinned_to = Some(cpu),
            Err(e) => warn!(cpu, error = %e, "bench worker: pin failed"),
        }
    }

    let mut fifo_active = false;
    if let Some(p) = fifo_prio {
        match sched::try_promote_to_fifo(p) {
            Ok(true)  => fifo_active = true,
            Ok(false) => {}
            Err(e)    => warn!(error = %e, "bench worker: SCHED_FIFO promotion errored"),
        }
    }

    let _ = ready.send(WorkerStatus { fifo_active, pinned_to });

    let mut last_gen = 0u64;
    loop {
        let mut st = pair.mtx.lock().unwrap();
        while !st.stop && st.generation == last_gen {
            st = pair.cv.wait(st).unwrap();
        }
        if st.stop {
            return;
        }
        last_gen = st.generation;
        drop(st);
        *pair.last_wake.lock().unwrap() = Some(Instant::now());
    }
}

fn wake_once(pair: &WakePair) {
    let mut st = pair.mtx.lock().unwrap();
    st.generation += 1;
    pair.cv.notify_one();
}

fn percentile(samples: &mut [u64], pct: f64) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    if !samples.is_sorted() {
        samples.sort_unstable();
    }
    let rank = ((pct / 100.0) * (samples.len() as f64 - 1.0)).round() as usize;
    samples[rank.min(samples.len() - 1)]
}

fn print_summary(s: &Summary) {
    // Per-worker lines first — useful for spotting one bad CPU.
    for (idx, samples) in s.per_worker.iter().enumerate() {
        let mut samples = samples.clone();
        samples.sort_unstable();
        let count = samples.len();
        let p50  = percentile(&mut samples, 50.0);
        let p90  = percentile(&mut samples, 90.0);
        let p99  = percentile(&mut samples, 99.0);
        let p999 = percentile(&mut samples, 99.9);
        let status = s.statuses.get(idx).copied().unwrap_or(WorkerStatus { fifo_active: false, pinned_to: None });
        info!(
            arm = s.label,
            worker = idx,
            n = count,
            fifo = status.fifo_active,
            pinned_to = ?status.pinned_to,
            p50_ns = p50,
            p90_ns = p90,
            p99_ns = p99,
            p999_ns = p999,
            "sched bench worker"
        );
    }

    // Aggregate across all workers.
    let mut all: Vec<u64> = s.per_worker.iter().flatten().copied().collect();
    all.sort_unstable();
    let count = all.len();
    let min   = *all.first().unwrap_or(&0);
    let max   = *all.last().unwrap_or(&0);
    let p50   = percentile(&mut all, 50.0);
    let p90   = percentile(&mut all, 90.0);
    let p99   = percentile(&mut all, 99.0);
    let p999  = percentile(&mut all, 99.9);
    let sum:  u64 = all.iter().sum();
    let mean = if count == 0 { 0 } else { sum / count as u64 };
    let fifo_workers = s.statuses.iter().filter(|s| s.fifo_active).count();

    info!(
        arm = s.label,
        workers = s.workers,
        n = count,
        fifo_workers,
        min_ns = min,
        p50_ns = p50,
        p90_ns = p90,
        p99_ns = p99,
        p999_ns = p999,
        max_ns = max,
        mean_ns = mean,
        "sched bench arm aggregate"
    );

    // Prometheus-style stdout dump. Mike's dashboards scrape this format
    // straight out of the WhatsApp report copy-paste.
    let arm = s.label;
    println!("# HELP sched_wake_latency_ns Wake-from-condvar latency (ns).");
    println!("# TYPE sched_wake_latency_ns summary");
    println!("sched_wake_latency_ns{{arm=\"{arm}\",quantile=\"0.5\"}} {p50}");
    println!("sched_wake_latency_ns{{arm=\"{arm}\",quantile=\"0.9\"}} {p90}");
    println!("sched_wake_latency_ns{{arm=\"{arm}\",quantile=\"0.99\"}} {p99}");
    println!("sched_wake_latency_ns{{arm=\"{arm}\",quantile=\"0.999\"}} {p999}");
    println!("sched_wake_latency_ns_sum{{arm=\"{arm}\"}} {sum}");
    println!("sched_wake_latency_ns_count{{arm=\"{arm}\"}} {count}");
}

fn print_comparison(baseline: &Summary, arcadia: &Summary) {
    let mut b: Vec<u64> = baseline.per_worker.iter().flatten().copied().collect();
    let mut a: Vec<u64> = arcadia.per_worker.iter().flatten().copied().collect();
    b.sort_unstable();
    a.sort_unstable();
    let b50 = percentile(&mut b, 50.0);
    let a50 = percentile(&mut a, 50.0);
    let b99 = percentile(&mut b, 99.0);
    let a99 = percentile(&mut a, 99.0);

    let ratio = |b: u64, a: u64| if a == 0 { 0.0 } else { b as f64 / a as f64 };
    info!(
        baseline_p50_ns = b50,
        arcadia_p50_ns  = a50,
        baseline_p99_ns = b99,
        arcadia_p99_ns  = a99,
        speedup_p50 = format!("{:.2}x", ratio(b50, a50)),
        speedup_p99 = format!("{:.2}x", ratio(b99, a99)),
        "sched bench comparison"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_basics() {
        let mut s = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        assert_eq!(percentile(&mut s, 50.0), 6);
        assert_eq!(percentile(&mut s, 100.0), 10);
        assert_eq!(percentile(&mut s, 0.0), 1);
    }

    #[test]
    fn percentile_empty_is_zero() {
        let mut s: Vec<u64> = vec![];
        assert_eq!(percentile(&mut s, 99.0), 0);
    }

    #[tokio::test]
    async fn smoke_runs_few_iterations_single_worker() {
        run(64, 1).await.unwrap();
    }

    #[tokio::test]
    async fn smoke_runs_few_iterations_two_workers() {
        run(64, 2).await.unwrap();
    }

    #[tokio::test]
    async fn rejects_zero_workers() {
        let r = run(64, 0).await;
        assert!(r.is_err());
    }
}
