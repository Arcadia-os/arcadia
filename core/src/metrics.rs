//! Process-wide Prometheus registry + per-subsystem metric handles.
//!
//! Every kernel-side phase contributes at least one gauge (steady state) and
//! one histogram (latency) — see KERNEL_ROADMAP "Cross-cutting work / Metrics".
//! The registry itself is stashed in a `OnceLock` so subsystems can grab their
//! handle without threading a Registry through every constructor.
//!
//! The HTTP scrape exposer lands once Phase 3 (vsock listener) is in — until
//! then metrics are observable via `Registry::encode`-able programmatic dump
//! and via the `tracing` info logs that subsystems already emit.

use std::sync::OnceLock;

use parking_lot::Mutex;
use prometheus_client::metrics::{gauge::Gauge, histogram::Histogram};
use prometheus_client::registry::Registry;

/// All Arcadia metric handles. Cheap to clone (each field is a refcounted
/// `Gauge`/`Histogram`) so subsystems can stash a copy.
#[derive(Clone)]
pub struct Metrics {
    pub sched: SchedMetrics,
}

#[derive(Clone)]
pub struct SchedMetrics {
    /// Worker threads currently running under SCHED_FIFO (Arcadia's RT path).
    pub fifo_threads:           Gauge,
    /// `try_promote_to_fifo` latency in microseconds. Buckets cover the 100ns
    /// (cached fast path) to 1ms (heavily contended kernel mutex) range.
    pub fifo_promotion_us:      Histogram,
}

/// Hold the registry behind a Mutex so subsystems can register additional
/// metric families later (e.g. per-VM gauges added at runtime). The Mutex is
/// only ever held briefly during `register_*` calls.
static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
static METRICS:  OnceLock<Metrics>         = OnceLock::new();

/// Initialise the registry and all metric handles. Safe to call more than
/// once — subsequent calls reuse the first registration.
pub fn init() -> &'static Metrics {
    METRICS.get_or_init(|| {
        let mut reg = Registry::default();

        let fifo_threads = Gauge::default();
        reg.register(
            "arcadia_sched_fifo_threads",
            "Worker threads currently running under SCHED_FIFO",
            fifo_threads.clone(),
        );

        // Buckets in microseconds. The promotion syscall is cheap on the happy
        // path (<10µs) but can spike when the kernel takes the RT-throttle
        // lock — extend the tail to 10ms so we don't lose visibility.
        let fifo_promotion_us = Histogram::new(
            [1.0, 5.0, 10.0, 50.0, 100.0, 500.0, 1_000.0, 5_000.0, 10_000.0].into_iter(),
        );
        reg.register(
            "arcadia_sched_fifo_promotion_us",
            "Latency of sched_setscheduler(SCHED_FIFO) calls, in microseconds",
            fifo_promotion_us.clone(),
        );

        REGISTRY.set(Mutex::new(reg))
            .map_err(|_| ())
            .expect("metrics::init called twice with a populated REGISTRY");

        Metrics {
            sched: SchedMetrics { fifo_threads, fifo_promotion_us },
        }
    })
}

/// Borrow the global metric handles. Returns `None` if [`init`] hasn't run —
/// callers in tests can use this to skip metric recording cleanly.
pub fn metrics() -> Option<&'static Metrics> {
    METRICS.get()
}

/// Render the current registry to OpenMetrics text. Used by the eventual
/// `127.0.0.1:9090/metrics` exposer; exposed today so the bench output and
/// dev-time `cargo run -- ... debug-metrics` can print the snapshot.
pub fn encode() -> String {
    let Some(reg) = REGISTRY.get() else { return String::new() };
    let mut buf = String::new();
    let _ = prometheus_client::encoding::text::encode(&mut buf, &reg.lock());
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_is_idempotent_and_encodes() {
        let m1 = init();
        let m2 = init();
        // Same handles — registry not duplicated.
        m1.sched.fifo_threads.inc();
        assert_eq!(m2.sched.fifo_threads.get(), 1);

        let dump = encode();
        assert!(dump.contains("arcadia_sched_fifo_threads"));
        assert!(dump.contains("arcadia_sched_fifo_promotion_us"));
    }
}
