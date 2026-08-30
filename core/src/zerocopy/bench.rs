//! Zero-copy pipeline micro-benchmark.
//!
//! Methodology:
//! - Build a [`LoopbackChannel`] with `cfg.queue_depth = 4096`.
//! - Spawn a producer that pushes N frames of `frame_size = 4096` bytes
//!   NicToGpu, tagging each frame with the producer-side timestamp in the
//!   first 16 bytes of payload.
//! - Spawn a consumer that drains the channel, parsing the timestamp back out
//!   and computing latency.
//! - Report throughput (frames/sec, GiB/sec) and p50/p99 latency.

use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes};
use tokio::sync::oneshot;
use tracing::info;

use crate::config::{ZeroCopyConfig, ZeroCopyKind};
use crate::zerocopy::{Direction, Frame, LoopbackChannel, ZeroCopyChannel};

const FRAME_SIZE:    usize = 4096;
const QUEUE_DEPTH:   usize = 4096;
const TIMESTAMP_LEN: usize = 16;

pub async fn run(iterations: u64) -> anyhow::Result<()> {
    if iterations == 0 {
        anyhow::bail!("bench zerocopy: iterations must be > 0");
    }
    let cfg = ZeroCopyConfig {
        primary:     ZeroCopyKind::Loopback,
        fallback:    None,
        queue_depth: QUEUE_DEPTH,
    };
    let channel = LoopbackChannel::new(&cfg);

    let (lat_tx, lat_rx) = oneshot::channel::<Vec<u64>>();
    let consumer = {
        let channel = channel.clone();
        tokio::spawn(async move {
            let mut samples = Vec::with_capacity(iterations as usize);
            let mut received = 0u64;
            while received < iterations {
                let (_dir, frame) = channel.recv().await.expect("recv");
                let now_ns = elapsed_ns_since_start();
                let sent_ns = read_ts(frame.bytes());
                samples.push(now_ns.saturating_sub(sent_ns));
                received += 1;
            }
            let _ = lat_tx.send(samples);
        })
    };

    let start = Instant::now();
    let producer = {
        let channel = channel.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; FRAME_SIZE];
            for _ in 0..iterations {
                let ts = elapsed_ns_since_start();
                write_ts(&mut buf, ts);
                // `Bytes::copy_from_slice` here is the userspace analogue of
                // the NIC handing the kernel a freshly-DMA'd buffer. The cost
                // is one memcpy per iteration; we count it because the AF_XDP
                // path will avoid it and we want a believable comparison.
                let frame = Frame::from_bytes(Bytes::copy_from_slice(&buf));
                channel.send(Direction::NicToGpu, frame).await.expect("send");
            }
        })
    };

    producer.await.expect("producer panicked");
    consumer.await.expect("consumer panicked");
    let elapsed = start.elapsed();
    let mut samples = lat_rx.await.expect("lat_rx");
    samples.sort_unstable();

    let total_bytes = iterations.saturating_mul(FRAME_SIZE as u64);
    let throughput_frames_per_s = throughput_per_s(iterations as f64, elapsed);
    let throughput_gib_per_s    = throughput_per_s(total_bytes as f64, elapsed) / (1024.0 * 1024.0 * 1024.0);
    let p50  = percentile(&samples, 50.0);
    let p99  = percentile(&samples, 99.0);
    let p999 = percentile(&samples, 99.9);

    info!(
        backend = ?ZeroCopyKind::Loopback,
        iterations,
        elapsed_ms = elapsed.as_millis() as u64,
        throughput_frames_per_s,
        throughput_gib_per_s,
        p50_ns = p50,
        p99_ns = p99,
        p999_ns = p999,
        "zerocopy bench result"
    );

    // Prometheus-style stdout dump for Mike's report copy-paste.
    println!("# HELP zerocopy_latency_ns Loopback frame ts→drain latency (ns).");
    println!("# TYPE zerocopy_latency_ns summary");
    println!("zerocopy_latency_ns{{quantile=\"0.5\"}} {p50}");
    println!("zerocopy_latency_ns{{quantile=\"0.99\"}} {p99}");
    println!("zerocopy_latency_ns{{quantile=\"0.999\"}} {p999}");
    println!("zerocopy_throughput_frames_per_s {throughput_frames_per_s}");
    println!("zerocopy_throughput_gib_per_s {throughput_gib_per_s}");

    // Drop sanity check: drain reported exactly `iterations` samples.
    assert_eq!(samples.len() as u64, iterations, "frame loss in loopback bench");
    Ok(())
}

fn throughput_per_s(count: f64, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64().max(1e-9);
    count / secs
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() { return 0; }
    let rank = ((pct / 100.0) * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted[rank.min(sorted.len() - 1)]
}

/// Monotonic nanoseconds-since-process-start. We avoid `Instant::now` -> `u64`
/// conversion gymnastics by anchoring on a single per-process anchor.
fn elapsed_ns_since_start() -> u64 {
    use std::sync::OnceLock;
    static ANCHOR: OnceLock<Instant> = OnceLock::new();
    let anchor = ANCHOR.get_or_init(Instant::now);
    anchor.elapsed().as_nanos() as u64
}

fn write_ts(buf: &mut [u8], ts: u64) {
    let mut head = &mut buf[..TIMESTAMP_LEN];
    head.put_u64_le(ts);
    head.put_u64_le(0); // reserved; useful when AF_XDP adds a seq number.
}

fn read_ts(b: &Bytes) -> u64 {
    if b.len() < TIMESTAMP_LEN { return 0; }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&b[..8]);
    u64::from_le_bytes(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn smoke_runs_few_iterations() {
        run(256).await.unwrap();
    }

    #[test]
    fn percentile_handles_extremes() {
        let s = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        assert_eq!(percentile(&s, 0.0), 1);
        assert_eq!(percentile(&s, 100.0), 10);
    }
}
