//! Process-wide Prometheus registry + per-subsystem metric handles.
//!
//! Every kernel-side phase contributes at least one gauge (steady state) and
//! one histogram (latency) — see KERNEL_ROADMAP "Cross-cutting work / Metrics".
//! The registry itself is stashed in a `OnceLock` so subsystems can grab their
//! handle without threading a Registry through every constructor.
//!
//! Metrics are observable three ways: the [`exposer`] serves OpenMetrics text
//! over a localhost-only HTTP endpoint (`127.0.0.1:9090/metrics`, spawned by the
//! supervisor); [`encode`] returns the same snapshot programmatically (used by
//! benches); and subsystems also emit `tracing` info logs.

use std::sync::OnceLock;

use parking_lot::Mutex;
use prometheus_client::metrics::{gauge::Gauge, histogram::Histogram};
use prometheus_client::registry::Registry;

/// All Arcadia metric handles. Cheap to clone (each field is a refcounted
/// `Gauge`/`Histogram`) so subsystems can stash a copy.
#[derive(Clone)]
pub struct Metrics {
    pub sched:    SchedMetrics,
    pub zerocopy: ZeroCopyMetrics,
    pub ipc:      IpcMetrics,
}

#[derive(Clone)]
pub struct SchedMetrics {
    /// Worker threads currently running under SCHED_FIFO (Arcadia's RT path).
    pub fifo_threads:           Gauge,
    /// `try_promote_to_fifo` latency in microseconds. Buckets cover the 100ns
    /// (cached fast path) to 1ms (heavily contended kernel mutex) range.
    pub fifo_promotion_us:      Histogram,
}

/// Zero-copy IPC pipeline metrics (Phase 2). One steady-state gauge + one
/// latency histogram, per the roadmap's per-phase instrumentation rule.
#[derive(Clone)]
pub struct ZeroCopyMetrics {
    /// Frames currently in flight (enqueued but not yet drained) across the
    /// service's channel — the live backpressure signal.
    pub queue_depth:  Gauge,
    /// `send` enqueue latency in microseconds (how long a producer waited for
    /// channel capacity). Spikes here mean the consumer is falling behind.
    pub send_us:      Histogram,
}

/// vsock IPC metrics (Phases 3–4). Steady-state connection count + per-request
/// round-trip latency.
#[derive(Clone)]
pub struct IpcMetrics {
    /// Guest sessions currently connected over vsock.
    pub active_sessions: Gauge,
    /// Request→response round-trip latency in microseconds (e.g. Ping→Pong).
    pub request_us:      Histogram,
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

        // --- zero-copy pipeline ---
        let zc_queue_depth = Gauge::default();
        reg.register(
            "arcadia_zerocopy_queue_depth",
            "Frames enqueued but not yet drained in the zero-copy service channel",
            zc_queue_depth.clone(),
        );
        // Sub-microsecond happy path (in-process channel) out to 10ms when the
        // consumer stalls and the producer blocks on backpressure.
        let zc_send_us = Histogram::new(
            [0.5, 1.0, 5.0, 10.0, 50.0, 100.0, 500.0, 1_000.0, 10_000.0].into_iter(),
        );
        reg.register(
            "arcadia_zerocopy_send_us",
            "Zero-copy send enqueue latency, in microseconds",
            zc_send_us.clone(),
        );

        // --- vsock IPC ---
        let ipc_active = Gauge::default();
        reg.register(
            "arcadia_ipc_active_sessions",
            "Guest sessions currently connected over vsock",
            ipc_active.clone(),
        );
        // vsock RTT is dominated by the guest turnaround; buckets span a fast
        // localhost round-trip (~10µs) to a slow/loaded guest (~100ms).
        let ipc_request_us = Histogram::new(
            [10.0, 50.0, 100.0, 500.0, 1_000.0, 5_000.0, 20_000.0, 100_000.0].into_iter(),
        );
        reg.register(
            "arcadia_ipc_request_us",
            "vsock request→response round-trip latency, in microseconds",
            ipc_request_us.clone(),
        );

        REGISTRY.set(Mutex::new(reg))
            .map_err(|_| ())
            .expect("metrics::init called twice with a populated REGISTRY");

        Metrics {
            sched:    SchedMetrics { fifo_threads, fifo_promotion_us },
            zerocopy: ZeroCopyMetrics { queue_depth: zc_queue_depth, send_us: zc_send_us },
            ipc:      IpcMetrics { active_sessions: ipc_active, request_us: ipc_request_us },
        }
    })
}

/// Borrow the global metric handles. Returns `None` if [`init`] hasn't run —
/// callers in tests can use this to skip metric recording cleanly.
pub fn metrics() -> Option<&'static Metrics> {
    METRICS.get()
}

/// Render the current registry to OpenMetrics text. Used by the [`exposer`]
/// HTTP endpoint and by benches to print a snapshot.
pub fn encode() -> String {
    let Some(reg) = REGISTRY.get() else { return String::new() };
    let mut buf = String::new();
    let _ = prometheus_client::encoding::text::encode(&mut buf, &reg.lock());
    buf
}

/// Localhost-only HTTP `/metrics` exposer for Prometheus scrapes.
///
/// Hand-rolled over `tokio::net::TcpListener` rather than pulling
/// `axum`/`hyper`: the scrape contract is a single fixed-shape `GET /metrics`
/// response, and the same minimal-deps reasoning that keeps `kvm::ch::unix_http`
/// hand-written applies here. Binds `127.0.0.1` only — metrics must never be
/// reachable off-host (they leak workload timing).
pub mod exposer {
    use std::net::{Ipv4Addr, SocketAddr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tracing::{debug, info, warn};

    /// Default scrape port (matches the team's Prometheus config + Mike's
    /// dashboards, per the roadmap).
    pub const DEFAULT_PORT: u16 = 9090;

    /// Bind the localhost `/metrics` endpoint and serve scrapes until the task
    /// is dropped/aborted. Returns the bound address on success so the caller
    /// can log it (useful when `port` is 0 for an ephemeral test bind).
    ///
    /// # Errors
    /// [`crate::error::Error::Io`] if the localhost bind fails (e.g. port busy).
    pub async fn serve(port: u16) -> crate::error::Result<()> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let listener = TcpListener::bind(addr).await.map_err(crate::error::Error::Io)?;
        let local = listener.local_addr().map_err(crate::error::Error::Io)?;
        info!(%local, "metrics: serving OpenMetrics on http://{local}/metrics");
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    debug!(%peer, "metrics: scrape connection");
                    // One request per connection; handle inline (scrapes are
                    // infrequent and cheap, no need to spawn).
                    if let Err(e) = handle(stream).await {
                        debug!(error = %e, "metrics: scrape connection error");
                    }
                }
                Err(e) => warn!(error = %e, "metrics: accept failed"),
            }
        }
    }

    /// Read the request line, answer `GET /metrics` with the encoded registry;
    /// everything else gets a 404. We don't parse headers — a Prometheus scrape
    /// is a bare `GET /metrics HTTP/1.1`, and we only need the request target.
    async fn handle(mut stream: TcpStream) -> std::io::Result<()> {
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).await?;
        let head = String::from_utf8_lossy(&buf[..n]);
        let target = head.split_whitespace().nth(1).unwrap_or("");

        let response = if target == "/metrics" {
            let body = super::encode();
            format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: application/openmetrics-text; version=1.0.0; charset=utf-8\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len(),
            )
        } else {
            let body = "not found: try /metrics\n";
            format!(
                "HTTP/1.1 404 Not Found\r\n\
                 Content-Type: text/plain\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len(),
            )
        };
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_is_idempotent_and_encodes_all_families() {
        let m1 = init();
        let m2 = init();
        // Same handles — registry not duplicated.
        m1.sched.fifo_threads.inc();
        assert_eq!(m2.sched.fifo_threads.get(), 1);

        let dump = encode();
        // Every phase's gauge + histogram is registered.
        for name in [
            "arcadia_sched_fifo_threads",
            "arcadia_sched_fifo_promotion_us",
            "arcadia_zerocopy_queue_depth",
            "arcadia_zerocopy_send_us",
            "arcadia_ipc_active_sessions",
            "arcadia_ipc_request_us",
        ] {
            assert!(dump.contains(name), "missing metric family: {name}");
        }
    }

    #[tokio::test]
    async fn exposer_serves_metrics_over_http() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        init();
        // Port 0 → ephemeral bind so the test never collides with a real 9090.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        // Re-serve on the concrete port via a tiny inline accept (mirrors
        // `exposer::serve` without the infinite loop tying up the test).
        drop(listener);
        let task = tokio::spawn(exposer::serve(addr.port()));
        // Give the listener a moment to bind.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        conn.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
        let mut resp = Vec::new();
        conn.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "bad status line: {text:?}");
        assert!(text.contains("arcadia_sched_fifo_threads"));

        task.abort();
    }
}
